"""Mô tả nhật ký kiểm toán bằng tiếng Việt — theo hành vi người dùng."""

from __future__ import annotations

from typing import Any

_ACTION_LABELS: dict[str, str] = {
    "auth.login": "Đăng nhập",
    "auth.register": "Đăng ký tài khoản",
    "user.updated": "Cập nhật người dùng",
    "user.deactivated": "Vô hiệu hóa người dùng",
    "crypto.setup": "Thiết lập mã hóa",
    "crypto.encrypt": "Mã hóa file",
    "crypto_profile.created": "Tạo BTE profile",
    "crypto_profile.share_assigned": "Cấp mảnh BTE",
    "crypto_profile.share_revoked": "Thu hồi mảnh BTE",
    "crypto_profile.msk_wiped": "Xóa MSK profile",
    "crypto_profile.deleted": "Xóa profile",
    "validation_key.provisioned": "Cấp validation key",
    "validation_key.revoked": "Thu hồi validation key",
    "validation_key.registered": "Validator đăng ký validation key",
    "share.distribute": "Cấp share delivery",
    "share_delivery.revoked": "Validator thu hồi delivery",
    "decrypt.request_created": "Tạo yêu cầu giải mã",
    "decrypt.request_deleted": "Xóa yêu cầu",
    "decrypt.request_cancelled": "Hủy yêu cầu",
    "decrypt.request_rejected": "Từ chối yêu cầu",
    "decrypt.requests_purged": "Dọn yêu cầu",
    "decrypt.be_fulfilled": "Admin tạo sbk (BE)",
    "decrypt.validator_approved": "Validator phê duyệt (cũ)",
    "decrypt.validator_share_prepared": "Validator tạo khóa PreDec",
    "decrypt.validator_share_sent": "Validator gửi khóa PreDec",
    "decrypt.completed": "Giải mã hoàn tất",
    "decrypt.auto_completed": "Tự động giải mã",
    "decrypt.robust_blame": "Robust BTE — kiểm tra share",
}


def _files_label(files: Any) -> str:
    if not files:
        return ""
    if isinstance(files, list):
        if not files:
            return ""
        if isinstance(files[0], int):
            return ", ".join(f"#{x}" for x in files)
        return ", ".join(str(x) for x in files)
    return str(files)


def format_audit_log_vi(entry: dict[str, Any]) -> dict[str, str]:
    action = str(entry.get("action") or "")
    details = entry.get("details") or {}
    if not isinstance(details, dict):
        details = {}
    actor = entry.get("actor_username") or "hệ thống"
    role = entry.get("actor_role") or ""
    target_type = entry.get("target_type") or ""
    target_id = entry.get("target_id") or ""
    code = details.get("request_code") or (
        f"REQ-?" if target_type == "decrypt_request" and target_id else ""
    )

    label = _ACTION_LABELS.get(action, action.replace(".", " · "))
    summary = ""
    extra = ""

    if action == "auth.login":
        summary = f"{actor} ({role}) đăng nhập vào hệ thống"
    elif action == "auth.register":
        summary = f"{actor} đăng ký tài khoản mới"
        if details.get("email"):
            extra = f"Email: {details['email']}"
    elif action == "crypto.encrypt":
        n = details.get("file_count", "?")
        mode = (details.get("mode") or "bte").upper()
        pid = details.get("profile_id")
        names = details.get("filenames")
        summary = f"User {actor} mã hóa {n} file ({mode})"
        if pid:
            extra = f"Profile {pid}"
        if names:
            extra = (extra + " · " if extra else "") + f"File: {_files_label(names[:5])}"
    elif action == "decrypt.request_created":
        mode = (details.get("mode") or "bte").upper()
        summary = f"User {actor} gửi yêu cầu giải mã {code or target_id} ({mode})"
        if details.get("profile_id"):
            extra = f"Profile {details['profile_id']}"
        elif details.get("session_id"):
            extra = f"Session {str(details['session_id'])[:12]}…"
        fl = _files_label(details.get("selected_files"))
        if fl:
            extra = (extra + " · " if extra else "") + f"File cần giải mã: {fl}"
    elif action in ("decrypt.validator_share_prepared",):
        party = details.get("party_id", "?")
        summary = f"Validator {actor} (party {party}) tạo khóa PreDec cho {code}"
        fl = _files_label(details.get("files"))
        if fl:
            extra = f"File: {fl}"
    elif action in ("decrypt.validator_share_sent", "decrypt.validator_approved"):
        party = details.get("party_id", "?")
        tier = details.get("pool_tier")
        tier_txt = (
            " (hàng dự phòng)"
            if tier == "spare"
            else " (nhóm chính)" if tier == "primary" else ""
        )
        summary = f"Validator {actor} (party {party}) gửi khóa PreDec{tier_txt} — {code}"
        pool = details.get("share_pool") or {}
        if pool:
            extra = (
                f"Pool chính {pool.get('primary_validators', 0)}"
                f" · dự phòng {pool.get('spare_validators', 0)}"
            )
        fl = _files_label(details.get("files"))
        if fl:
            extra = (extra + " · " if extra else "") + f"File: {fl}"
    elif action == "decrypt.completed":
        summary = f"Giải mã xong {code} — user có thể tải file"
        blamed = details.get("blamed_parties") or []
        spare = details.get("spare_parties_used") or []
        if blamed or spare:
            parts = []
            if blamed:
                parts.append(f"robust loại party {blamed}")
            if spare:
                parts.append(f"dùng dự phòng party {spare}")
            extra = "; ".join(parts)
    elif action == "decrypt.auto_completed":
        user = details.get("user", "?")
        summary = f"Hệ thống tự giải mã {code} cho user {user} (đủ validator chính)"
        blamed = details.get("blamed_parties") or []
        spare = details.get("spare_parties_used") or []
        subs = details.get("substitutions") or []
        if blamed:
            extra = f"Robust loại party {blamed}"
        if spare:
            extra = (extra + " · " if extra else "") + f"Trám dự phòng party {spare}"
        if subs:
            extra = (extra + " · " if extra else "") + f"Thay thế: {subs}"
    elif action == "decrypt.robust_blame":
        msg = details.get("message")
        summary = msg or f"Robust kiểm tra {code}"
        blamed = details.get("blamed_parties") or []
        spare = details.get("spare_parties_used") or []
        if blamed and spare:
            extra = f"Loại party {blamed} → trám party {spare}"
        elif blamed:
            extra = f"Party vi phạm: {blamed}"
    elif action == "decrypt.request_rejected":
        summary = f"Validator/Admin {actor} từ chối {code}"
        if details.get("note"):
            extra = f"Lý do: {details['note']}"
    elif action == "decrypt.request_cancelled":
        summary = f"User {actor} hủy {code}"
        if details.get("note"):
            extra = f"Lý do: {details['note']}"
    elif action == "decrypt.request_deleted":
        summary = f"{actor} xóa yêu cầu {code or target_id}"
    elif action == "crypto_profile.share_assigned":
        summary = f"Admin {actor} cấp mảnh party {details.get('party_id', '?')} cho validator {details.get('validator', '?')}"
        extra = f"Profile {target_id}"
    elif action == "crypto_profile.share_revoked":
        summary = f"Admin {actor} thu hồi mảnh BTE"
        if details.get("validator_username"):
            extra = f"Validator {details['validator_username']} · party {details.get('party_id', '?')}"
    elif action == "crypto_profile.msk_wiped":
        if details.get("auto"):
            summary = f"Hệ thống tự xóa MSK profile {target_id} — đủ {details.get('reason', 'N mảnh')}"
        else:
            summary = f"Admin {actor} xóa MSK — profile {target_id} sẵn sàng cho user"
    elif action == "validation_key.provisioned":
        summary = f"Admin {actor} cấp validation key cho {details.get('username', target_id)}"
    elif action == "validation_key.revoked":
        summary = f"Admin {actor} thu hồi validation key của {details.get('username', target_id)}"
    else:
        summary = f"{actor} ({role}) — {label}"
        if target_type and target_id:
            extra = f"{target_type} #{target_id}"

    return {
        "action_label": label,
        "summary": summary,
        "extra": extra,
    }
