from __future__ import annotations

import json
from pathlib import Path

from fastapi import HTTPException

from app.storage import batches as batch_db


def resolve_encrypted_package_path(session_id: str) -> Path:
    """Tìm encrypted_batch.json từ RAM, DB hoặc file — không phụ thuộc hoàn toàn _sessions."""
    from app.main import DATA_DIR, restore_session

    sid = (session_id or "").strip()
    if not sid:
        raise HTTPException(400, "Thiếu session_id")

    sess = restore_session(sid)

    if sess and sess.get("package_path"):
        p = Path(sess["package_path"])
        if p.is_file():
            return p

    batch = batch_db.get_batch_by_session(sid)
    if batch:
        p = Path(batch.package_path)
        if p.is_file():
            if sess is not None:
                sess["package_path"] = str(p)
            return p

    fallback = DATA_DIR / f"{sid}_encrypted.json"
    if fallback.is_file():
        if sess is not None:
            sess["package_path"] = str(fallback)
        return fallback

    raise HTTPException(400, "Session chưa có gói mã hóa — hãy Enc trước")


def resolve_session_secret(session_id: str) -> dict:
    """Lấy secret key từ RAM hoặc file data/{session_id}_secret.json."""
    from app.main import DATA_DIR, restore_session

    sid = (session_id or "").strip()
    if not sid:
        raise HTTPException(400, "Thiếu session_id")

    sess = restore_session(sid)
    if sess and sess.get("secret"):
        return sess["secret"]

    secret_path = DATA_DIR / f"{sid}_secret.json"
    if secret_path.is_file():
        secret = json.loads(secret_path.read_text(encoding="utf-8"))
        if sess is not None:
            sess["secret"] = secret
        return secret

    raise HTTPException(
        400,
        "Session đã hết — Setup lại hoặc dùng Bước 3 PreDec thủ công với secret_key.json đã tải",
    )

