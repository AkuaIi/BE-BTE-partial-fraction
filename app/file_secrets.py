"""Lưu secret key từng file (per-file encryption) — chỉ admin/server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from core.batch_encryption import BEKeys
from core.batch_threshold import BTEPartyKey, BTESecretBundle

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _path(session_id: str) -> Path:
    return DATA_DIR / f"{session_id.strip()}_file_secrets.json"


def save_file_secrets(session_id: str, mode: str, files: list[dict]) -> Path:
    payload = {
        "version": 1,
        "session_id": session_id.strip(),
        "mode": mode,
        "files": files,
    }
    path = _path(session_id)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def load_file_secrets(session_id: str) -> Optional[dict]:
    path = _path(session_id)
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def get_file_record(session_id: str, file_index: int) -> Optional[dict]:
    data = load_file_secrets(session_id)
    if not data:
        return None
    for item in data.get("files", []):
        if int(item.get("index", 0)) == int(file_index):
            return item
    return None


def get_be_secret(session_id: str, file_index: int) -> Optional[BEKeys]:
    rec = get_file_record(session_id, file_index)
    if not rec:
        return None
    secret = rec.get("secret")
    if not secret:
        return None
    return BEKeys.from_dict(secret)


def get_bte_party(session_id: str, file_index: int, party_id: int) -> Optional[BTEPartyKey]:
    rec = get_file_record(session_id, file_index)
    if not rec:
        return None
    secret = rec.get("secret") or {}
    for p in secret.get("parties", []):
        if int(p.get("party_id", 0)) == int(party_id):
            return BTEPartyKey.from_dict(p)
    return None


def get_bte_secret_bundle(session_id: str, file_index: int) -> Optional[BTESecretBundle]:
    rec = get_file_record(session_id, file_index)
    if not rec:
        return None
    secret = rec.get("secret") or {}
    if not secret.get("parties"):
        return None
    return BTESecretBundle(
        parties=[BTEPartyKey.from_dict(p) for p in secret["parties"]],
        ek=BEKeys.from_dict(secret["ek"]),
    )
