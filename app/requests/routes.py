from __future__ import annotations

import json
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.auth.database import get_user_by_id
from app.auth.deps import get_current_user, require_permission
from app.auth.models import Role, UserRecord
from app.auth.rbac import Permission
from app.pipeline.auto_decrypt import notify_validators_new_request, try_auto_decrypt
from app.package_resolver import resolve_encrypted_package_path, resolve_session_secret
from app.requests import database as rdb
from app.storage import audit as audit_db
from app.storage import batches as batch_db
from app.storage import notifications as notify_db
from app.storage import share_deliveries as delivery_db
from app.websocket_hub import hub
from core.batch_encryption import BEKeys, pre_dec
from core.batch_threshold import BTEPartyKey
from core.file_crypto import (
    BatchFilePackage,
    all_batch_ciphertexts,
    batch_decrypt_files,
    threshold_decrypt_from_shares,
)

router = APIRouter(prefix="/api/requests", tags=["requests"])


class CreateRequestBody(BaseModel):
    session_id: str
    note: Optional[str] = Field(default=None, max_length=500)


class ApproveRequestBody(BaseModel):
    party_key_json: Optional[str] = None


class CloseRequestBody(BaseModel):
    note: Optional[str] = Field(default=None, max_length=500)


def _ensure_request_active(req: rdb.DecryptRequest) -> None:
    if req.status in rdb.TERMINAL_STATUSES:
        raise HTTPException(400, f"Yêu cầu đã kết thúc ({req.status})")


def _load_pkg(req: rdb.DecryptRequest) -> BatchFilePackage:
    path = Path(req.package_path)
    if not path.exists():
        raise HTTPException(404, "Gói mã hóa của yêu cầu không còn")
    return BatchFilePackage.from_dict(json.loads(path.read_text(encoding="utf-8")))


def _party_from_user_or_body(
    user: UserRecord, party_key_json: Optional[str] = None
) -> BTEPartyKey:
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    raw = party_key_json or user.party_key_json
    if not raw:
        raise HTTPException(
            400,
            "Chưa có party key — mở khóa delivery (validation key) hoặc nhờ admin cấp share mã hóa",
        )
    party = BTEPartyKey.from_dict(json.loads(raw))
    if user.party_id and party.party_id != user.party_id:
        raise HTTPException(400, "party_key không khớp party_id")
    return party


def _request_public(req: rdb.DecryptRequest, viewer: UserRecord | None = None) -> dict:
    d = req.to_dict(share_count=rdb.count_shares(req.id))
    d["shares"] = rdb.list_shares(req.id)
    owner = get_user_by_id(req.user_id)
    d["owner_username"] = owner.username if owner else None
    d["project_code"] = req.request_code
    return d


async def _audit_actor(user: UserRecord, action: str, target_type: str, target_id: str, details: dict):
    audit_db.log_audit(
        action,
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role.value,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )


def _parse_package_bytes(raw: bytes) -> tuple[BatchFilePackage, dict]:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "File không phải JSON hợp lệ") from exc
    if not data.get("mode") or not data.get("files"):
        raise HTTPException(400, "Gói mã hóa thiếu mode hoặc files")
    try:
        pkg = BatchFilePackage.from_dict(data)
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(400, f"Gói mã hóa không hợp lệ: {exc}") from exc
    return pkg, data


async def _create_request_from_package(
    user: UserRecord,
    raw: bytes,
    session_id: str | None,
    note: str | None,
) -> rdb.DecryptRequest:
    pkg, data = _parse_package_bytes(raw)
    sid = (session_id or data.get("session_id") or "").strip()
    if not sid:
        raise HTTPException(
            400,
            "Thiếu session_id — nhập Session ID hoặc dùng gói đã tải từ hệ thống (có gắn session_id)",
        )
    t_req = pkg.public_keys.get("t") if pkg.mode == "bte" else None
    n_par = pkg.public_keys.get("n") if pkg.mode == "bte" else None
    with tempfile.NamedTemporaryFile(delete=False, suffix=".json") as tmp:
        tmp.write(raw)
        tmp_path = Path(tmp.name)
    try:
        req = rdb.create_request(
            user_id=user.id,
            mode=pkg.mode,
            package_src=tmp_path,
            session_id=sid,
            t_required=t_req,
            n_parties=n_par,
            note=note,
        )
    finally:
        tmp_path.unlink(missing_ok=True)

    await _audit_actor(
        user,
        "decrypt.request_created",
        "decrypt_request",
        str(req.id),
        {"request_code": req.request_code, "mode": pkg.mode, "session_id": sid, "via": "upload"},
    )

    try:
        await notify_validators_new_request(req.id, sid, pkg.mode)
        await hub.send_to_user(
            user.id,
            "request_submitted",
            {"request_id": req.id, "request_code": req.request_code},
        )
    except Exception:
        pass

    result = rdb.get_request_by_id(req.id)
    assert result
    return result


@router.post("")
async def create_decrypt_request(
    body: CreateRequestBody,
    user: UserRecord = Depends(require_permission(Permission.ENCRYPT)),
):
    sid = body.session_id.strip()
    if not sid:
        raise HTTPException(400, "Thiếu session_id")
    pkg_path = resolve_encrypted_package_path(sid)
    pkg = BatchFilePackage.from_dict(json.loads(pkg_path.read_text(encoding="utf-8")))
    t_req = pkg.public_keys.get("t") if pkg.mode == "bte" else None
    n_par = pkg.public_keys.get("n") if pkg.mode == "bte" else None
    req = rdb.create_request(
        user_id=user.id,
        mode=pkg.mode,
        package_src=pkg_path,
        session_id=sid,
        t_required=t_req,
        n_parties=n_par,
        note=body.note,
    )

    await _audit_actor(
        user,
        "decrypt.request_created",
        "decrypt_request",
        str(req.id),
        {"request_code": req.request_code, "mode": pkg.mode, "session_id": sid},
    )

    try:
        await notify_validators_new_request(req.id, sid, pkg.mode)
        await hub.send_to_user(
            user.id,
            "request_submitted",
            {"request_id": req.id, "request_code": req.request_code},
        )
    except Exception:
        pass

    req = rdb.get_request_by_id(req.id)
    assert req
    return {"ok": True, "request": _request_public(req)}


@router.post("/submit")
async def submit_decrypt_request(
    encrypted_package: UploadFile = File(...),
    session_id: Optional[str] = Form(None),
    note: Optional[str] = Form(None),
    user: UserRecord = Depends(require_permission(Permission.ENCRYPT)),
):
    """User upload gói mã hóa đã tải về trước đó → gửi yêu cầu giải mã."""
    raw = await encrypted_package.read()
    if not raw:
        raise HTTPException(400, "File trống")
    req = await _create_request_from_package(user, raw, session_id, note)
    return {"ok": True, "request": _request_public(req)}


@router.delete("/purge-all")
async def purge_all_requests(
    user: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    """Admin: xóa toàn bộ yêu cầu giải mã (dọn demo)."""
    count = rdb.purge_all_requests()
    await _audit_actor(
        user,
        "decrypt.requests_purged",
        "decrypt_request",
        "*",
        {"deleted": count},
    )
    try:
        from app.auth.database import list_users

        await hub.broadcast_users(
            [u.id for u in list_users()],
            "request_deleted",
            {"purged": True, "deleted": count},
        )
    except Exception:
        pass
    return {"ok": True, "deleted": count}


@router.get("")
async def list_requests(user: UserRecord = Depends(get_current_user)):
    if user.role == Role.ADMIN:
        items = rdb.list_all_requests()
    elif user.role == Role.USER:
        items = rdb.list_requests_for_user(user.id)
    else:
        items = rdb.list_bte_requests_for_validator(user.id)
    return {"requests": [_request_public(r) for r in items]}


@router.get("/{request_id}")
async def get_request(request_id: int, user: UserRecord = Depends(get_current_user)):
    req = rdb.get_request_by_id(request_id)
    if not req:
        raise HTTPException(404, "Không tìm thấy yêu cầu")
    if user.role == Role.USER and req.user_id != user.id:
        raise HTTPException(403, "Không phải yêu cầu của bạn")
    return _request_public(req)


@router.delete("/{request_ref}")
async def delete_request_endpoint(
    request_ref: str,
    user: UserRecord = Depends(get_current_user),
):
    req = rdb.resolve_request_ref(request_ref)
    if not req:
        raise HTTPException(404, "Không tìm thấy yêu cầu")
    request_id = req.id
    if user.role == Role.USER:
        if req.user_id != user.id:
            raise HTTPException(403, "Không phải yêu cầu của bạn")
    elif user.role == Role.VALIDATOR:
        if req.mode != "bte":
            raise HTTPException(403, "Validator chỉ xóa yêu cầu BTE")
        delivery = None
        if req.session_id:
            delivery = delivery_db.get_delivery_for_validator(
                req.session_id, user.id, request_id=req.id
            )
        if not delivery and not rdb.has_share_from_validator(request_id, user.id):
            raise HTTPException(403, "Chỉ xóa yêu cầu bạn được cấp share hoặc đã phê duyệt")
    elif user.role != Role.ADMIN:
        raise HTTPException(403, "Không có quyền xóa")

    if not rdb.delete_request(request_id):
        raise HTTPException(500, "Không xóa được yêu cầu")
    await _audit_actor(
        user,
        "decrypt.request_deleted",
        "decrypt_request",
        str(request_id),
        {"request_code": req.request_code},
    )
    try:
        notify_ids = {req.user_id, user.id}
        await hub.broadcast_users(
            list(notify_ids),
            "request_deleted",
            {"request_id": request_id, "request_code": req.request_code},
        )
    except Exception:
        pass
    return {"ok": True, "deleted_id": request_id, "request_code": req.request_code}


@router.post("/{request_id}/cancel")
async def cancel_request(
    request_id: int,
    body: CloseRequestBody = CloseRequestBody(),
    user: UserRecord = Depends(get_current_user),
):
    req = rdb.get_request_by_id(request_id)
    if not req:
        raise HTTPException(404, "Không tìm thấy yêu cầu")
    _ensure_request_active(req)
    if user.role == Role.USER:
        if req.user_id != user.id:
            raise HTTPException(403, "Không phải yêu cầu của bạn")
    elif user.role != Role.ADMIN:
        raise HTTPException(403, "Chỉ User (yêu cầu của mình) hoặc Admin được hủy")
    updated = rdb.close_request(request_id, "cancelled", body.note)
    assert updated
    await _audit_actor(
        user,
        "decrypt.request_cancelled",
        "decrypt_request",
        str(request_id),
        {"request_code": req.request_code, "note": body.note},
    )
    await hub.send_to_user(
        req.user_id,
        "request_cancelled",
        {"request_id": request_id, "request_code": req.request_code, "note": body.note},
    )
    return {"ok": True, "request": _request_public(updated)}


@router.post("/{request_id}/reject")
async def reject_request(
    request_id: int,
    body: CloseRequestBody = CloseRequestBody(),
    user: UserRecord = Depends(get_current_user),
):
    req = rdb.get_request_by_id(request_id)
    if not req:
        raise HTTPException(404, "Không tìm thấy yêu cầu")
    _ensure_request_active(req)
    if user.role == Role.ADMIN:
        pass
    elif user.role == Role.VALIDATOR:
        if req.mode != "bte":
            raise HTTPException(403, "Validator chỉ từ chối yêu cầu BTE")
    else:
        raise HTTPException(403, "Chỉ Admin hoặc Validator được từ chối")
    updated = rdb.close_request(request_id, "rejected", body.note)
    assert updated
    await _audit_actor(
        user,
        "decrypt.request_rejected",
        "decrypt_request",
        str(request_id),
        {"request_code": req.request_code, "note": body.note},
    )
    await hub.send_to_user(
        req.user_id,
        "request_rejected",
        {
            "request_id": request_id,
            "request_code": req.request_code,
            "note": updated.note,
        },
    )
    return {"ok": True, "request": _request_public(updated)}


@router.post("/{request_id}/fulfill-be")
async def fulfill_be_request(
    request_id: int,
    user: UserRecord = Depends(require_permission(Permission.PREDEC)),
):
    req = rdb.get_request_by_id(request_id)
    if not req or req.mode != "be":
        raise HTTPException(400, "Yêu cầu BE không hợp lệ")
    _ensure_request_active(req)
    if user.role == Role.VALIDATOR:
        raise HTTPException(403, "Validator không xử lý BE sbk")
    if not req.session_id:
        raise HTTPException(400, "Yêu cầu thiếu session_id")
    secret = resolve_session_secret(req.session_id)
    pkg = _load_pkg(req)
    sk = BEKeys.from_dict(secret)
    cts = all_batch_ciphertexts(pkg)
    sbk = pre_dec(sk, cts)
    if not sbk:
        raise HTTPException(400, "PreDec thất bại")
    rdb.set_sbk(request_id, sbk)
    await _audit_actor(
        user,
        "decrypt.be_fulfilled",
        "decrypt_request",
        str(request_id),
        {"request_code": req.request_code},
    )
    req = rdb.get_request_by_id(request_id)
    assert req
    await try_auto_decrypt(request_id)
    req = rdb.get_request_by_id(request_id)
    assert req
    return {"ok": True, "request": _request_public(req)}


async def _submit_validator_share(
    request_id: int,
    user: UserRecord,
    party_key_json: Optional[str],
    via: str,
) -> dict:
    from core.batch_threshold import pre_dec_share

    req = rdb.get_request_by_id(request_id)
    if not req or req.mode != "bte":
        raise HTTPException(400, "Chỉ BTE mới nộp share")
    _ensure_request_active(req)
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator")
    if rdb.has_share_from_validator(request_id, user.id):
        raise HTTPException(400, "Bạn đã phê duyệt yêu cầu này")

    if not req.session_id:
        raise HTTPException(400, "Yêu cầu thiếu session_id")
    delivery = delivery_db.get_delivery_for_validator(req.session_id, user.id, request_id=req.id)
    if not delivery:
        raise HTTPException(400, "Chưa được Admin cấp BTE share cho project này")

    party = _party_from_user_or_body(user, party_key_json)
    pkg = _load_pkg(req)
    ek_sum = BEKeys.from_dict(pkg.public_keys["ek"]).ek_sum
    cts = all_batch_ciphertexts(pkg)
    share = pre_dec_share(ek_sum, party, cts)
    if not share:
        raise HTTPException(400, "Không tạo được share")

    rdb.add_share(request_id, party.party_id, user.id, share)
    rdb.recompute_bte_status(req)
    req = rdb.get_request_by_id(request_id)
    assert req

    if req.session_id:
        delivery = delivery_db.get_delivery_for_validator(req.session_id, user.id, request_id=req.id)
        if delivery:
            delivery_db.mark_delivery_delivered(delivery.id)

    await _audit_actor(
        user,
        "decrypt.validator_approved",
        "decrypt_request",
        str(request_id),
        {
            "request_code": req.request_code,
            "party_id": party.party_id,
            "via": via,
        },
    )

    notify_db.create_notification(
        req.user_id,
        "share_received",
        "Validator đã phê duyệt",
        f"Party {party.party_id} đã nộp share cho {req.request_code}.",
        {"request_id": request_id, "party_id": party.party_id},
    )
    await hub.send_to_user(
        req.user_id,
        "share_received",
        {"request_id": request_id, "party_id": party.party_id},
    )

    await try_auto_decrypt(request_id)
    req = rdb.get_request_by_id(request_id)
    assert req
    return {"ok": True, "request": _request_public(req)}


@router.post("/{request_id}/approve")
async def approve_request(
    request_id: int,
    body: ApproveRequestBody,
    user: UserRecord = Depends(require_permission(Permission.PREDEC)),
):
    """Validator phê duyệt 1-click — party key gửi tạm (đã giải mã từ delivery), server không lưu party key."""
    return await _submit_validator_share(request_id, user, body.party_key_json, via="approve")


@router.post("/{request_id}/submit-share")
async def submit_share(
    request_id: int,
    user: UserRecord = Depends(require_permission(Permission.PREDEC)),
):
    return await _submit_validator_share(request_id, user, None, via="submit-share")


@router.post("/{request_id}/decrypt")
async def decrypt_request(
    request_id: int,
    user: UserRecord = Depends(require_permission(Permission.DECRYPT)),
):
    req = rdb.get_request_by_id(request_id)
    if not req:
        raise HTTPException(404)
    if user.role == Role.USER and req.user_id != user.id:
        raise HTTPException(403, "Không phải yêu cầu của bạn")
    if req.status == "completed" and req.decrypt_zip_path:
        return {
            "ok": True,
            "download_url": f"/api/requests/{request_id}/download",
            "request": _request_public(req),
        }
    pkg = _load_pkg(req)
    try:
        if req.mode == "be":
            if not req.sbk:
                raise HTTPException(400, "Chưa có sbk — admin cần xử lý yêu cầu trước")
            decrypted = batch_decrypt_files(pkg, sk=None, sbk=req.sbk)
        else:
            shares = rdb.list_shares(req.id)
            t_need = req.t_required or pkg.public_keys.get("t", 3)
            if len(shares) < t_need:
                raise HTTPException(
                    400,
                    f"Chưa đủ share (có {len(shares)}, cần t={t_need})",
                )
            ids = [s["party_id"] for s in shares]
            share_strings = [s["share"] for s in shares]
            decrypted = threshold_decrypt_from_shares(pkg, ids, share_strings)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc

    zip_path = Path(req.package_path).parent / f"{req.request_code}_decrypted.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name, data in decrypted:
            zf.writestr(Path(name).name, data)
    rdb.mark_completed(request_id, str(zip_path))
    await _audit_actor(
        user,
        "decrypt.completed",
        "decrypt_request",
        str(request_id),
        {"request_code": req.request_code},
    )
    req = rdb.get_request_by_id(request_id)
    assert req
    return {
        "ok": True,
        "files": [{"name": n, "size": len(d)} for n, d in decrypted],
        "download_url": f"/api/requests/{request_id}/download",
        "request": _request_public(req),
    }


@router.get("/{request_id}/download")
async def download_request(
    request_id: int,
    user: UserRecord = Depends(require_permission(Permission.DECRYPT)),
):
    req = rdb.get_request_by_id(request_id)
    if not req or not req.decrypt_zip_path:
        raise HTTPException(404, "Chưa có file giải mã")
    if user.role == Role.USER and req.user_id != user.id:
        raise HTTPException(403)
    path = Path(req.decrypt_zip_path)
    if not path.exists():
        raise HTTPException(404)
    return FileResponse(path, filename=f"{req.request_code}_decrypted.zip")
