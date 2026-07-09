from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.auth.database import get_user_by_id, get_user_by_username, update_validator_party_key
from app.auth.deps import require_permission
from app.auth.models import Role, UserRecord
from app.auth.rbac import Permission
from app.security.envelope import seal_json_for_validator
from app.storage import audit as audit_db
from app.storage import notifications as notify_db
from app.storage import share_deliveries as delivery_db
from app.storage import validation_keys as vk_db
from app.requests import database as rdb
from app.websocket_hub import hub
from core.batch_threshold import BTEPartyKey

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _session_mtime(session_id: str) -> Optional[str]:
    from app.main import DATA_DIR

    best: Optional[float] = None
    for suffix in ("_session.json", "_secret.json", "_encrypted.json"):
        path = DATA_DIR / f"{session_id}{suffix}"
        if path.is_file():
            best = max(best or 0, path.stat().st_mtime)
    if best is None:
        return None
    return datetime.fromtimestamp(best, tz=timezone.utc).isoformat()


class AssignFromSessionBody(BaseModel):
    request_id: Optional[int] = None
    validator_username: Optional[str] = Field(default=None, min_length=1)
    user_id: Optional[int] = None
    session_id: Optional[str] = None
    party_id: Optional[int] = Field(default=None, ge=1)


class DistributeShareBody(BaseModel):
    request_id: Optional[int] = None
    validator_username: Optional[str] = Field(default=None, min_length=1)
    user_id: Optional[int] = None
    session_id: Optional[str] = None
    party_id: Optional[int] = Field(default=None, ge=1)


@router.get("/sessions")
async def list_crypto_sessions(
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    from app.main import discover_session_ids, restore_session

    out = []
    seen: set[str] = set()

    def _append(sid: str, sess: dict) -> None:
        if sid in seen:
            return
        seen.add(sid)
        parties = []
        if sess.get("mode") == "bte" and sess.get("secret"):
            for p in sess["secret"].get("parties", []):
                parties.append({"party_id": p.get("party_id")})
        open_codes = [
            r.request_code
            for r in rdb.list_open_bte_requests()
            if (r.session_id or "").strip() == sid
        ]
        out.append(
            {
                "session_id": sid,
                "mode": sess.get("mode"),
                "ell": sess.get("public", {}).get("ell"),
                "n": sess.get("public", {}).get("n"),
                "t": sess.get("public", {}).get("t"),
                "has_package": bool(sess.get("package_path")),
                "parties": parties,
                "open_requests": open_codes,
                "has_open_request": bool(open_codes),
                "updated_at": _session_mtime(sid),
            }
        )

    for sid in discover_session_ids():
        sess = restore_session(sid)
        if sess:
            _append(sid, sess)

    return {"sessions": out}


@router.get("/bte-assign-queue")
async def bte_assign_queue(
    admin: UserRecord = Depends(require_permission(Permission.ASSIGN_PARTY_KEY)),
):
    """Yêu cầu BTE đang mở + session liên quan — Admin chọn đúng session cần cấp share."""
    from app.main import restore_session

    open_reqs = rdb.list_open_bte_requests()
    queue = []
    for req in open_reqs:
        sid = (req.session_id or "").strip()
        user = get_user_by_id(req.user_id)
        sess = restore_session(sid) if sid else None
        deliveries = delivery_db.list_deliveries_for_session(sid) if sid else []
        deliveries = [
            d for d in deliveries
            if d.request_id is None or d.request_id == req.id
        ]
        delivery_summary = []
        for d in deliveries:
            v = get_user_by_id(d.validator_id)
            delivery_summary.append(
                {
                    "party_id": d.party_id,
                    "validator_id": d.validator_id,
                    "validator_username": v.username if v else None,
                    "status": d.status,
                    "request_id": d.request_id,
                }
            )
        queue.append(
            {
                "request_id": req.id,
                "request_code": req.request_code,
                "status": req.status,
                "username": user.username if user else "?",
                "user_id": req.user_id,
                "session_id": sid,
                "session_exists": bool(sess and sess.get("mode") == "bte"),
                "has_package": bool(sess and sess.get("package_path")),
                "share_count": rdb.count_shares(req.id),
                "validator_approval_count": rdb.count_validator_approvals(req.id),
                "t_required": req.t_required,
                "n_parties": req.n_parties,
                "created_at": req.created_at,
                "note": req.note,
                "deliveries": delivery_summary,
            }
        )

    sessions = []
    seen: set[str] = set()
    for req in open_reqs:
        sid = (req.session_id or "").strip()
        if not sid or sid in seen:
            continue
        sess = restore_session(sid)
        if not sess or sess.get("mode") != "bte":
            continue
        seen.add(sid)
        parties = [{"party_id": p.get("party_id")} for p in sess["secret"].get("parties", [])]
        open_codes = [r.request_code for r in open_reqs if (r.session_id or "").strip() == sid]
        sessions.append(
            {
                "session_id": sid,
                "mode": "bte",
                "ell": sess.get("public", {}).get("ell"),
                "n": sess.get("public", {}).get("n"),
                "t": sess.get("public", {}).get("t"),
                "has_package": bool(sess.get("package_path")),
                "parties": parties,
                "open_requests": open_codes,
                "has_open_request": bool(open_codes),
                "updated_at": _session_mtime(sid),
            }
        )

    sessions.sort(key=lambda s: s.get("updated_at") or "", reverse=True)

    return {"queue": queue, "sessions": sessions}


def _resolve_assign_target(body: AssignFromSessionBody) -> tuple[int, str, int, int]:
    if not body.request_id:
        raise HTTPException(400, "Thiếu request_id — chọn project ở danh sách trên")

    validator = None
    if body.validator_username and body.validator_username.strip():
        validator = get_user_by_username(body.validator_username.strip())
    elif body.user_id:
        validator = get_user_by_id(body.user_id)

    if not validator or validator.role != Role.VALIDATOR:
        label = (body.validator_username or "").strip() or f"id={body.user_id}"
        raise HTTPException(400, f"Không tìm thấy validator '{label}'")
    if not validator.party_id:
        raise HTTPException(400, f"Validator '{validator.username}' chưa có party_id — sửa trong tab Người dùng")

    req = rdb.get_request_by_id(body.request_id)
    if not req or req.mode != "bte":
        raise HTTPException(400, "Yêu cầu BTE không hợp lệ")
    if req.status in rdb.TERMINAL_STATUSES:
        raise HTTPException(400, "Yêu cầu đã kết thúc")

    session_id = (body.session_id or req.session_id or "").strip()
    if not session_id:
        raise HTTPException(400, "Yêu cầu thiếu session_id")

    party_id = body.party_id or validator.party_id
    return validator.id, session_id, party_id, req.id


def _distribute_party_share(
    admin: UserRecord,
    user_id: int,
    session_id: str,
    party_id: int,
    request_id: Optional[int] = None,
) -> dict:
    from app.main import restore_session

    validator = get_user_by_id(user_id)
    if not validator or validator.role != Role.VALIDATOR:
        raise HTTPException(400, "user_id phải là validator")
    vk = vk_db.get_validation_key(user_id)
    if not vk:
        raise HTTPException(
            400,
            f"Validator chưa được cấp validation key — vào tab Người dùng → «Cấp key» "
            "(hoặc validator tự tạo trên dashboard) rồi thử lại",
        )

    sess = restore_session(session_id)
    if not sess or sess.get("mode") != "bte":
        raise HTTPException(400, "Session BTE không tồn tại — tạo lại session BTE hoặc khởi động lại server")

    from app.decrypt_helpers import build_per_file_delivery_payload
    from core.file_crypto import BatchFilePackage, is_per_file_package

    party_payload: dict
    if request_id:
        req = rdb.get_request_by_id(request_id)
        if req and req.package_path:
            pkg = BatchFilePackage.from_dict(json.loads(Path(req.package_path).read_text(encoding="utf-8")))
            if is_per_file_package(pkg):
                party_payload = build_per_file_delivery_payload(session_id, party_id, request_id)
            else:
                pmap = {p["party_id"]: p for p in sess["secret"].get("parties", [])}
                if party_id not in pmap:
                    raise HTTPException(400, f"Party {party_id} không có trong session")
                party_payload = BTEPartyKey.from_dict(pmap[party_id]).to_dict()
        else:
            pmap = {p["party_id"]: p for p in sess["secret"].get("parties", [])}
            if party_id not in pmap:
                raise HTTPException(400, f"Party {party_id} không có trong session")
            party_payload = BTEPartyKey.from_dict(pmap[party_id]).to_dict()
    else:
        pmap = {p["party_id"]: p for p in sess["secret"].get("parties", [])}
        if party_id not in pmap:
            raise HTTPException(400, f"Party {party_id} không có trong session")
        party_payload = BTEPartyKey.from_dict(pmap[party_id]).to_dict()

    encrypted = seal_json_for_validator(vk.public_key_pem, party_payload)
    delivery = delivery_db.create_delivery(
        session_id=session_id,
        party_id=party_id,
        validator_id=user_id,
        encrypted_payload=encrypted,
        created_by=admin.id,
        request_id=request_id,
    )
    update_validator_party_key(user_id, party_id, None)

    audit_db.log_audit(
        "share.distribute",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="share_delivery",
        target_id=str(delivery.id),
        details={
            "validator_id": user_id,
            "validator": validator.username,
            "session_id": session_id,
            "party_id": party_id,
            "request_id": request_id,
            "key_fingerprint": vk.key_fingerprint,
        },
    )
    project = ""
    if request_id:
        req = rdb.get_request_by_id(request_id)
        project = f" cho project {req.request_code}" if req else ""
    notify_db.create_notification(
        user_id,
        "share_delivery",
        "BTE share đã được cấp",
        f"Admin cấp share{project} — party {party_id} (mã hóa bằng validation key của bạn).",
        {
            "delivery_id": delivery.id,
            "session_id": session_id,
            "party_id": party_id,
            "request_id": request_id,
        },
    )

    return {
        "ok": True,
        "delivery_id": delivery.id,
        "user_id": user_id,
        "validator_username": validator.username,
        "party_id": party_id,
        "session_id": session_id,
        "request_id": request_id,
        "encrypted": True,
    }


@router.post("/assign-party-from-session")
async def assign_party_from_session(
    body: AssignFromSessionBody,
    admin: UserRecord = Depends(require_permission(Permission.ASSIGN_PARTY_KEY)),
):
    """Cấp BTE share cho validator theo username — gắn với project (request_code)."""
    user_id, session_id, party_id, request_id = _resolve_assign_target(body)
    result = _distribute_party_share(admin, user_id, session_id, party_id, request_id)
    req = rdb.get_request_by_id(request_id)
    await hub.send_to_user(
        user_id,
        "share_delivery",
        {
            "delivery_id": result["delivery_id"],
            "session_id": session_id,
            "party_id": party_id,
            "request_id": request_id,
            "request_code": req.request_code if req else None,
        },
    )
    return result


@router.post("/distribute-share")
async def distribute_share(
    body: DistributeShareBody,
    admin: UserRecord = Depends(require_permission(Permission.ASSIGN_PARTY_KEY)),
):
    assign_body = AssignFromSessionBody(
        request_id=body.request_id,
        validator_username=body.validator_username,
        session_id=body.session_id,
        user_id=body.user_id,
        party_id=body.party_id,
    )
    user_id, session_id, party_id, request_id = _resolve_assign_target(assign_body)
    result = _distribute_party_share(admin, user_id, session_id, party_id, request_id)
    req = rdb.get_request_by_id(request_id)
    await hub.send_to_user(
        user_id,
        "share_delivery",
        {
            "delivery_id": result["delivery_id"],
            "session_id": session_id,
            "party_id": party_id,
            "request_id": request_id,
            "request_code": req.request_code if req else None,
        },
    )
    return result


@router.get("/validation-keys")
async def list_validation_keys(
    _: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    keys = vk_db.list_validator_keys()
    out = []
    for k in keys:
        u = get_user_by_id(k.user_id)
        share_count = vk_db.count_validator_profile_shares(k.user_id)
        out.append(
            {
                "user_id": k.user_id,
                "username": u.username if u else None,
                "party_id": u.party_id if u else None,
                "key_fingerprint": k.key_fingerprint,
                "algorithm": k.algorithm,
                "created_at": k.created_at,
                "profile_share_count": share_count,
                "can_revoke": share_count == 0,
            }
        )
    return {"validation_keys": out}


@router.post("/validators/{user_id}/validation-key")
async def provision_validator_validation_key(
    user_id: int,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(404, "Không tìm thấy user")
    if target.role != Role.VALIDATOR:
        raise HTTPException(400, "Chỉ validator mới cần validation key")
    if vk_db.get_validation_key(user_id):
        raise HTTPException(400, "Validator đã được cấp validation key")
    vk, _ = vk_db.provision_validator_keypair(user_id)
    audit_db.log_audit(
        "validation_key.provisioned",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="validation_key",
        target_id=str(user_id),
        details={"username": target.username, "fingerprint": vk.key_fingerprint},
    )
    return {
        "ok": True,
        "username": target.username,
        "validation_key_fingerprint": vk.key_fingerprint,
    }


@router.delete("/validators/{user_id}/validation-key")
async def revoke_validator_validation_key(
    user_id: int,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(404, "Không tìm thấy user")
    if target.role != Role.VALIDATOR:
        raise HTTPException(400, "Chỉ validator mới có validation key")
    try:
        ok = vk_db.revoke_validator_key(user_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not ok:
        raise HTTPException(404, "Validator chưa được cấp validation key")
    audit_db.log_audit(
        "validation_key.revoked",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="validation_key",
        target_id=str(user_id),
        details={"username": target.username},
    )
    return {"ok": True, "user_id": user_id, "username": target.username}


# --- Crypto profiles (BTE cố định, MSK wipe) ---

class CreateProfileBody(BaseModel):
    label: str = Field(default="BTE Profile", max_length=120)
    n: int = Field(ge=2, le=20)
    t: int = Field(ge=1, le=20)
    ell_max: int = Field(default=20, ge=1, le=100)


class AssignProfileShareBody(BaseModel):
    validator_username: str = Field(min_length=1)
    party_id: int = Field(ge=1, le=20)


@router.get("/crypto-profiles")
async def list_crypto_profiles(
    _: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    from app.storage import crypto_profiles as cp_db

    profiles = []
    for p in cp_db.list_profiles():
        row = p.to_public_dict()
        row["shares_assigned"] = cp_db.count_profile_shares(p.id)
        row["shares"] = cp_db.list_profile_shares(p.id)
        profiles.append(row)
    return {"profiles": profiles}


@router.post("/crypto-profiles")
async def create_crypto_profile(
    body: CreateProfileBody,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    from app.storage import crypto_profiles as cp_db

    if body.t > body.n:
        raise HTTPException(400, "t không được lớn hơn n")
    try:
        profile = cp_db.create_bte_profile(
            label=body.label,
            n=body.n,
            t=body.t,
            ell_max=body.ell_max,
            created_by=admin.id,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit_db.log_audit(
        "crypto_profile.created",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="crypto_profile",
        target_id=profile.id,
        details={"n": body.n, "t": body.t, "ell_max": body.ell_max},
    )
    return {"profile": profile.to_public_dict()}


@router.post("/crypto-profiles/{profile_id}/assign-share")
async def assign_profile_share(
    profile_id: str,
    body: AssignProfileShareBody,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    from app.storage import crypto_profiles as cp_db

    target = get_user_by_username(body.validator_username)
    if not target:
        raise HTTPException(404, "Không tìm thấy validator")
    if target.role != Role.VALIDATOR:
        raise HTTPException(400, "Tài khoản không phải validator")
    vk = vk_db.get_validation_key(target.id)
    if not vk:
        raise HTTPException(
            400,
            f"Validator chưa được cấp validation key — vào tab Người dùng → «Cấp key» "
            "(hoặc validator tự tạo trên dashboard) rồi thử lại",
        )
    try:
        result = cp_db.distribute_profile_share(
            profile_id,
            validator_id=target.id,
            party_id=body.party_id,
            public_key_pem=vk.public_key_pem,
            created_by=admin.id,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    await hub.send_to_user(
        target.id,
        "profile_share_assigned",
        {"profile_id": profile_id, "party_id": body.party_id},
    )
    audit_db.log_audit(
        "crypto_profile.share_assigned",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="crypto_profile",
        target_id=profile_id,
        details={"validator": target.username, "party_id": body.party_id},
    )
    if result.get("msk_auto_wiped"):
        audit_db.log_audit(
            "crypto_profile.msk_wiped",
            actor_id=admin.id,
            actor_username=admin.username,
            actor_role=admin.role.value,
            target_type="crypto_profile",
            target_id=profile_id,
            details={"auto": True, "reason": "Đủ N mảnh validator — MSK xóa tự động"},
        )
    return result


@router.get("/crypto-profiles/shares")
async def list_all_assigned_shares(
    _: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    from app.storage import crypto_profiles as cp_db

    items = []
    for row in cp_db.list_all_profile_shares():
        items.append(
            {
                "id": row["id"],
                "profile_id": row["profile_id"],
                "profile_label": row.get("profile_label"),
                "validator_id": row["validator_id"],
                "validator_username": row["username"],
                "party_id": row["party_id"],
                "created_at": row["created_at"],
                "n": row["n"],
                "t": row["t"],
                "msk_wiped": bool(row["msk_wiped"]),
                "can_revoke": not bool(row["msk_wiped"]),
            }
        )
    return {"shares": items}


@router.delete("/crypto-profiles/shares/{share_id}")
async def revoke_assigned_share(
    share_id: int,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    from app.storage import crypto_profiles as cp_db

    try:
        result = cp_db.revoke_profile_share(share_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    await hub.send_to_user(
        int(result["validator_id"]),
        "profile_share_revoked",
        {
            "share_id": share_id,
            "profile_id": result["profile_id"],
        },
    )
    audit_db.log_audit(
        "crypto_profile.share_revoked",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="profile_share",
        target_id=str(share_id),
        details=result,
    )
    return result


@router.delete("/crypto-profiles/{profile_id}")
async def delete_crypto_profile(
    profile_id: str,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    from app.storage import crypto_profiles as cp_db

    shares = cp_db.list_profile_shares(profile_id)
    try:
        ok = cp_db.delete_profile(profile_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not ok:
        raise HTTPException(404, "Không tìm thấy profile")
    for s in shares:
        await hub.send_to_user(
            int(s["validator_id"]),
            "profile_share_revoked",
            {"profile_id": profile_id, "deleted_profile": True},
        )
    audit_db.log_audit(
        "crypto_profile.deleted",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="crypto_profile",
        target_id=profile_id,
        details={"revoked_shares": len(shares)},
    )
    return {"ok": True, "profile_id": profile_id, "revoked_shares": len(shares)}


@router.post("/crypto-profiles/{profile_id}/wipe-msk")
async def wipe_profile_msk(
    profile_id: str,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    """MSK tự xóa khi cấp đủ N mảnh — endpoint giữ để tương thích, không cần gọi thủ công."""
    from app.storage import crypto_profiles as cp_db

    profile = cp_db.get_profile(profile_id)
    if not profile:
        raise HTTPException(404, "Không tìm thấy profile")
    if profile.msk_wiped:
        return {"ok": True, "profile_id": profile_id, "msk_wiped": True, "already_wiped": True}
    shares = cp_db.count_profile_shares(profile_id)
    raise HTTPException(
        400,
        f"MSK sẽ tự xóa khi cấp đủ mảnh ({shares}/{profile.n}). "
        "Tiếp tục cấp mảnh cho validator — không cần xóa MSK thủ công.",
    )
