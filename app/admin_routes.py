from __future__ import annotations

from datetime import datetime, timezone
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
            "Validator chưa đăng ký validation public key — yêu cầu validator đăng ký trước",
        )

    sess = restore_session(session_id)
    if not sess or sess.get("mode") != "bte":
        raise HTTPException(400, "Session BTE không tồn tại — tạo lại session BTE hoặc khởi động lại server")
    pmap = {p["party_id"]: p for p in sess["secret"].get("parties", [])}
    if party_id not in pmap:
        raise HTTPException(400, f"Party {party_id} không có trong session")

    party = BTEPartyKey.from_dict(pmap[party_id])
    encrypted = seal_json_for_validator(vk.public_key_pem, party.to_dict())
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
        out.append(
            {
                "user_id": k.user_id,
                "username": u.username if u else None,
                "party_id": u.party_id if u else None,
                "key_fingerprint": k.key_fingerprint,
                "algorithm": k.algorithm,
                "created_at": k.created_at,
            }
        )
    return {"validation_keys": out}
