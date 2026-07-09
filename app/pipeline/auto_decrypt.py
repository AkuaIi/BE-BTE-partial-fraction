from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

from app.auth.database import get_user_by_id
from app.auth.models import Role
from app.decrypt_helpers import request_targets, run_request_decrypt
from app.requests import database as rdb
from app.storage import audit as audit_db
from app.storage import notifications as notify_db
from app.storage import users_query
from app.websocket_hub import hub
from core.file_crypto import BatchFilePackage, is_per_file_package

if TYPE_CHECKING:
    from app.auth.models import UserRecord


async def notify_admins_robust_blame(
    request_id: int,
    request_code: str,
    blamed_parties: list[int],
    *,
    actor: UserRecord | None = None,
    spare_parties_used: list[int] | None = None,
    substitutions: list[dict] | None = None,
) -> None:
    """Ghi audit + thông báo Admin khi robust loại party hoặc dùng khóa dự phòng."""
    spare_parties_used = spare_parties_used or []
    substitutions = substitutions or []
    if not blamed_parties and not spare_parties_used:
        return
    details = {
        "request_code": request_code,
        "blamed_parties": blamed_parties,
        "spare_parties_used": spare_parties_used,
        "substitutions": substitutions,
    }
    if blamed_parties and spare_parties_used:
        msg = (
            f"{request_code}: robust loại party {blamed_parties}; "
            f"đã trám bằng dự phòng party {spare_parties_used}."
        )
    elif blamed_parties:
        msg = f"{request_code}: party {blamed_parties} gửi share không hợp lệ."
    else:
        msg = f"{request_code}: dùng khóa dự phòng party {spare_parties_used} khi giải mã."
    details["message"] = msg
    audit_db.log_audit(
        "decrypt.robust_blame",
        actor_id=actor.id if actor else None,
        actor_username=actor.username if actor else "system",
        actor_role=actor.role.value if actor else "system",
        target_type="decrypt_request",
        target_id=str(request_id),
        details=details,
    )
    admin_ids = users_query.list_user_ids_by_role(Role.ADMIN)
    for aid in admin_ids:
        notify_db.create_notification(
            aid,
            "robust_blame",
            "Robust BTE — pool dự phòng",
            msg,
            {
                "request_id": request_id,
                "request_code": request_code,
                "blamed_parties": blamed_parties,
                "spare_parties_used": spare_parties_used,
            },
        )
    await hub.broadcast_users(
        admin_ids,
        "robust_blame",
        {
            "request_id": request_id,
            "request_code": request_code,
            "blamed_parties": blamed_parties,
            "spare_parties_used": spare_parties_used,
        },
    )


async def try_auto_decrypt(request_id: int) -> bool:
    """Tự động giải mã khi đủ điều kiện (BE có sbk / BTE đủ t share)."""
    req = rdb.get_request_by_id(request_id)
    if not req or req.status == "completed":
        return False
    if req.status != "ready":
        return False

    pkg = BatchFilePackage.from_dict(json.loads(Path(req.package_path).read_text(encoding="utf-8")))
    try:
        result = run_request_decrypt(req, pkg)
    except Exception:
        return False

    if result.blamed_parties or result.spare_parties_used:
        await notify_admins_robust_blame(
            request_id,
            req.request_code,
            result.blamed_parties,
            spare_parties_used=result.spare_parties_used,
            substitutions=result.substitutions,
        )

    zip_path = Path(req.package_path).parent / f"{req.request_code}_decrypted.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name, data in result.files:
            zf.writestr(Path(name).name, data)
    rdb.mark_completed(request_id, str(zip_path))

    owner = get_user_by_id(req.user_id)
    uname = owner.username if owner else str(req.user_id)
    targets = request_targets(req, pkg)
    audit_db.log_audit(
        "decrypt.auto_completed",
        actor_id=None,
        actor_username="system",
        actor_role="system",
        target_type="decrypt_request",
        target_id=str(request_id),
        details={
            "request_code": req.request_code,
            "user": uname,
            "files": targets,
            "per_file": is_per_file_package(pkg),
            "blamed_parties": result.blamed_parties,
            "spare_parties_used": result.spare_parties_used,
            "substitutions": result.substitutions,
            "robust": True,
        },
    )
    notify_db.create_notification(
        req.user_id,
        "decrypt_ready",
        "File đã sẵn sàng tải",
        f"Yêu cầu {req.request_code} đã được giải mã tự động (đủ {req.t_required} validator).",
        {"request_id": request_id, "request_code": req.request_code},
    )
    await hub.send_to_user(
        req.user_id,
        "decrypt_ready",
        {"request_id": request_id, "request_code": req.request_code},
    )
    return True


async def notify_validators_new_request(request_id: int, session_id: str | None, mode: str) -> None:
    req = rdb.get_request_by_id(request_id)
    if not req:
        return
    owner = get_user_by_id(req.user_id)
    uname = owner.username if owner else str(req.user_id)

    validator_ids = users_query.list_user_ids_by_role(Role.VALIDATOR)
    for vid in validator_ids:
        notify_db.create_notification(
            vid,
            "decrypt_request",
            "Yêu cầu giải mã mới",
            f"{uname} gửi yêu cầu {req.request_code} ({mode.upper()}).",
            {"request_id": request_id, "request_code": req.request_code, "session_id": session_id},
        )
    await hub.broadcast_users(
        validator_ids,
        "decrypt_request",
        {"request_id": request_id, "request_code": req.request_code, "mode": mode},
    )

    admin_ids = users_query.list_user_ids_by_role(Role.ADMIN)
    for aid in admin_ids:
        notify_db.create_notification(
            aid,
            "decrypt_request",
            "Yêu cầu giải mã mới",
            f"{uname} — {req.request_code} ({mode.upper()}).",
            {"request_id": request_id, "request_code": req.request_code},
        )
    await hub.broadcast_users(
        admin_ids,
        "decrypt_request",
        {"request_id": request_id, "request_code": req.request_code, "mode": mode},
    )
