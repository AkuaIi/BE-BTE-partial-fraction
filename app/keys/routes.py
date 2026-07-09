from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.auth.database import get_user_by_id
from app.auth.deps import get_current_user, require_permission
from app.auth.models import Role, UserRecord
from app.auth.rbac import Permission
from app.security.envelope import public_key_fingerprint
from app.requests import database as rdb
from app.storage import audit as audit_db
from app.storage import notifications as notify_db
from app.storage import share_deliveries as delivery_db
from app.storage import validation_keys as vk_db

router = APIRouter(prefix="/api/keys", tags=["keys"])


class RegisterValidationKeyBody(BaseModel):
    public_key_pem: str = Field(min_length=64)


class UnsealDeliveryBody(BaseModel):
    delivery_id: int
    private_key_pem: str = Field(min_length=64)


@router.post("/validation/register")
async def register_validation_key(
    body: RegisterValidationKeyBody,
    user: UserRecord = Depends(get_current_user),
):
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator đăng ký validation key")
    try:
        fp = public_key_fingerprint(body.public_key_pem)
    except Exception as exc:
        raise HTTPException(400, f"Public key không hợp lệ: {exc}") from exc
    vk = vk_db.upsert_validation_key(user.id, body.public_key_pem)
    audit_db.log_audit(
        "validation_key.registered",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role.value,
        target_type="validation_key",
        target_id=str(user.id),
        details={"fingerprint": fp},
    )
    return {"ok": True, "validation_key": vk.to_dict()}


@router.get("/validation/me")
async def my_validation_key(user: UserRecord = Depends(get_current_user)):
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    vk = vk_db.get_validation_key(user.id)
    if not vk:
        return {"has_key": False}
    return {"has_key": True, "validation_key": vk.to_dict()}


@router.get("/deliveries")
async def list_my_deliveries(user: UserRecord = Depends(get_current_user)):
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    items = delivery_db.list_deliveries_for_validator(user.id)
    out = []
    for d in items:
        row = {k: v for k, v in d.to_dict().items() if k != "encrypted_payload"}
        row["has_payload"] = bool(d.encrypted_payload)
        req = None
        if d.request_id:
            req = rdb.get_request_by_id(d.request_id)
        if not req and d.session_id:
            req = rdb.get_latest_bte_request_for_session(d.session_id)
        if req:
            owner = get_user_by_id(req.user_id)
            row["project_code"] = req.request_code
            row["request_id"] = req.id
            row["request_status"] = req.status
            row["owner_username"] = owner.username if owner else None
            row["request_note"] = req.note
            row["share_count"] = rdb.count_shares(req.id)
            row["validator_approval_count"] = rdb.count_validator_approvals(req.id)
            row["t_required"] = req.t_required
            row["n_parties"] = req.n_parties
            row["request_created_at"] = req.created_at
            row["approved_by_me"] = rdb.has_share_from_validator(req.id, user.id)
        else:
            row["project_code"] = None
            row["request_id"] = d.request_id
        out.append(row)
    return {"deliveries": out}


@router.delete("/deliveries/{delivery_id}")
async def revoke_my_delivery(
    delivery_id: int,
    user: UserRecord = Depends(get_current_user),
):
    """Validator gỡ share khỏi danh sách (khi không còn project gắn)."""
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    if not delivery_db.revoke_delivery(delivery_id, user.id):
        raise HTTPException(404, "Không tìm thấy share")
    audit_db.log_audit(
        "share_delivery.revoked",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role.value,
        target_type="share_delivery",
        target_id=str(delivery_id),
        details={},
    )
    return {"ok": True, "delivery_id": delivery_id}


@router.get("/deliveries/{delivery_id}")
async def get_delivery_payload(
    delivery_id: int,
    user: UserRecord = Depends(get_current_user),
):
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    deliveries = delivery_db.list_deliveries_for_validator(user.id)
    match = next((d for d in deliveries if d.id == delivery_id), None)
    if not match:
        raise HTTPException(404, "Không tìm thấy delivery")
    return {"delivery": match.to_dict()}


@router.get("/validation/demo-private")
async def demo_validator_private(user: UserRecord = Depends(get_current_user)):
    """Demo: trả private key cho tài khoản validator mặc định (chỉ môi trường học tập)."""
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    if user.username != "validator":
        raise HTTPException(
            403,
            "Tài khoản này dùng validation key riêng — đăng ký hoặc nhập private key trên dashboard",
        )
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent.parent / "data" / "demo_validator_private.pem"
    if not path.exists():
        raise HTTPException(404, "Chưa có demo private key — khởi động lại server")
    return {"private_key_pem": path.read_text(encoding="utf-8")}


@router.get("/validation/private")
async def my_validation_private_key(user: UserRecord = Depends(get_current_user)):
    """Demo flow: validator lấy private key đã được Admin sinh cho chính tài khoản đó."""
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    private_pem = vk_db.get_validator_private_key(user.id)
    if not private_pem and user.username == "validator":
        from pathlib import Path

        path = Path(__file__).resolve().parent.parent.parent / "data" / "demo_validator_private.pem"
        if path.exists():
            private_pem = path.read_text(encoding="utf-8")
    if not private_pem:
        raise HTTPException(404, "Chưa có private key — Admin tạo lại validation key cho validator này")
    return {"private_key_pem": private_pem}


@router.get("/profile-shares")
async def list_my_profile_shares(user: UserRecord = Depends(get_current_user)):
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    from app.storage import crypto_profiles as cp_db

    items = []
    for row in cp_db.list_validator_profile_shares(user.id):
        pid = row["profile_id"]
        stats = rdb.profile_request_stats(pid, user.id)
        items.append(
            {
                "id": row["id"],
                "profile_id": pid,
                "party_id": row["party_id"],
                "label": row.get("label"),
                "n": row.get("n"),
                "t": row.get("t"),
                "ell_max": row.get("ell_max"),
                "msk_wiped": bool(row.get("msk_wiped")),
                "created_at": row["created_at"],
                "has_payload": bool(row.get("encrypted_payload")),
                "project_stats": stats,
            }
        )
    return {"profile_shares": items}


@router.get("/profile-shares/{profile_id}/projects")
async def list_profile_projects(
    profile_id: str,
    user: UserRecord = Depends(get_current_user),
):
    """Project (yêu cầu giải mã) của user dưới profile mà validator giữ mảnh."""
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    from app.storage import crypto_profiles as cp_db

    pid = profile_id.strip()
    row = cp_db.get_validator_profile_share(pid, user.id)
    if not row:
        raise HTTPException(404, "Bạn không có mảnh cho profile này")

    projects = []
    for req in rdb.list_bte_requests_for_profile(pid):
        owner = get_user_by_id(req.user_id)
        approved_by_me = rdb.has_share_from_validator(req.id, user.id)
        share_count = rdb.count_shares(req.id)
        validator_approvals = rdb.count_validator_approvals(req.id)
        share_pool = rdb.share_pool_summary(req.id)
        projects.append(
            {
                "request_id": req.id,
                "request_code": req.request_code,
                "status": req.status,
                "owner_username": owner.username if owner else None,
                "note": req.note,
                "created_at": req.created_at,
                "t_required": req.t_required,
                "n_parties": req.n_parties,
                "share_count": share_count,
                "validator_approval_count": validator_approvals,
                "share_pool": share_pool,
                "approved_by_me": approved_by_me,
                "profile_id": pid,
                "can_approve": (
                    not approved_by_me
                    and req.status in rdb.ACTIVE_STATUSES
                ),
            }
        )
    prof = cp_db.get_profile(pid)
    return {
        "profile_id": pid,
        "party_id": row["party_id"],
        "label": prof.label if prof else pid,
        "projects": projects,
    }


@router.get("/profile-shares/{profile_id}")
async def get_profile_share_payload(
    profile_id: str,
    user: UserRecord = Depends(get_current_user),
):
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    from app.storage import crypto_profiles as cp_db

    row = cp_db.get_validator_profile_share(profile_id.strip(), user.id)
    if not row:
        raise HTTPException(404, "Không tìm thấy mảnh profile")
    return {
        "profile_id": profile_id,
        "party_id": row["party_id"],
        "encrypted_payload": row["encrypted_payload"],
    }


@router.get("/notifications")
async def list_my_notifications(
    unread_only: bool = False,
    user: UserRecord = Depends(get_current_user),
):
    return {"notifications": notify_db.list_notifications(user.id, unread_only=unread_only)}


@router.post("/notifications/{notification_id}/read")
async def read_notification(
    notification_id: int,
    user: UserRecord = Depends(get_current_user),
):
    notify_db.mark_read(notification_id, user.id)
    return {"ok": True}
