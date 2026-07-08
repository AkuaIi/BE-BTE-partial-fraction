from __future__ import annotations

import json
import zipfile
from pathlib import Path

from app.auth.database import get_user_by_id
from app.auth.models import Role
from app.requests import database as rdb
from app.storage import audit as audit_db
from app.storage import notifications as notify_db
from app.storage import users_query
from app.websocket_hub import hub
from core.file_crypto import (
    BatchFilePackage,
    batch_decrypt_files,
    threshold_decrypt_from_shares,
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
        if req.mode == "be":
            if not req.sbk:
                return False
            decrypted = batch_decrypt_files(pkg, sk=None, sbk=req.sbk)
        else:
            shares = rdb.list_shares(req.id)
            t_need = req.t_required or pkg.public_keys.get("t", 3)
            if len(shares) < t_need:
                return False
            ids = [s["party_id"] for s in shares]
            share_strings = [s["share"] for s in shares]
            decrypted = threshold_decrypt_from_shares(pkg, ids, share_strings)
    except Exception:
        return False

    zip_path = Path(req.package_path).parent / f"{req.request_code}_decrypted.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name, data in decrypted:
            zf.writestr(Path(name).name, data)
    rdb.mark_completed(request_id, str(zip_path))

    owner = get_user_by_id(req.user_id)
    uname = owner.username if owner else str(req.user_id)
    audit_db.log_audit(
        "decrypt.auto_completed",
        actor_id=None,
        actor_username="system",
        actor_role="system",
        target_type="decrypt_request",
        target_id=str(request_id),
        details={"request_code": req.request_code, "user": uname},
    )
    notify_db.create_notification(
        req.user_id,
        "decrypt_ready",
        "File đã sẵn sàng tải",
        f"Yêu cầu {req.request_code} đã được giải mã tự động.",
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
