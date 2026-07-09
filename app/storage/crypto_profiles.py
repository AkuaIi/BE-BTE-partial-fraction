"""Crypto profile — khóa BTE cố định (N, t), MSK xóa sau khi cấp mảnh."""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.auth import database as auth_db
from core.batch_encryption import BEKeys
from core.batch_threshold import BTEPartyKey, BTEPublic, BTESecretBundle, threshold_setup

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "profiles"
DATA_DIR.mkdir(parents=True, exist_ok=True)

ELL_MAX_DEFAULT = 32


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect() -> sqlite3.Connection:
    path = auth_db.DB_PATH
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_crypto_profiles_schema() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS crypto_profiles (
                id TEXT PRIMARY KEY,
                mode TEXT NOT NULL CHECK(mode IN ('bte')),
                label TEXT,
                n INTEGER NOT NULL,
                t INTEGER NOT NULL,
                ell_max INTEGER NOT NULL DEFAULT 32,
                public_json TEXT NOT NULL,
                msk_wiped INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                created_by INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS validator_profile_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_id TEXT NOT NULL,
                validator_id INTEGER NOT NULL,
                party_id INTEGER NOT NULL,
                encrypted_payload TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_by INTEGER NOT NULL,
                UNIQUE(profile_id, validator_id),
                FOREIGN KEY(profile_id) REFERENCES crypto_profiles(id)
            )
            """
        )
        conn.commit()


def _new_profile_id() -> str:
    return f"BTE-{os.urandom(4).hex().upper()}"


def _secret_path(profile_id: str) -> Path:
    return DATA_DIR / f"{profile_id}_secret.json"


@dataclass
class CryptoProfile:
    id: str
    mode: str
    label: Optional[str]
    n: int
    t: int
    ell_max: int
    public: BTEPublic
    msk_wiped: bool
    created_at: str
    created_by: int

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "mode": self.mode,
            "label": self.label or self.id,
            "n": self.n,
            "t": self.t,
            "ell_max": self.ell_max,
            "msk_wiped": self.msk_wiped,
            "ready": self.msk_wiped,
            "public_keys": {
                "ek": self.public.ek.to_dict(),
                "n": self.public.n,
                "t": self.public.t,
                "vk": self.public.vk,
            },
            "created_at": self.created_at,
        }


def _row_to_profile(row: sqlite3.Row) -> CryptoProfile:
    pub_data = json.loads(row["public_json"])
    ek = BEKeys.from_dict(pub_data["ek"])
    public = BTEPublic(
        ell=1,
        n=int(pub_data["n"]),
        t=int(pub_data["t"]),
        ek=ek,
        vk=pub_data.get("vk", []),
    )
    return CryptoProfile(
        id=row["id"],
        mode=row["mode"],
        label=row["label"],
        n=int(row["n"]),
        t=int(row["t"]),
        ell_max=int(row["ell_max"]),
        public=public,
        msk_wiped=bool(row["msk_wiped"]),
        created_at=row["created_at"],
        created_by=int(row["created_by"]),
    )


def create_bte_profile(
    *,
    n: int,
    t: int,
    created_by: int,
    label: str | None = None,
    ell_max: int = ELL_MAX_DEFAULT,
) -> CryptoProfile:
    if t > n:
        raise ValueError("t phải <= n")
    pub, secret = threshold_setup(1, n, t)
    pid = _new_profile_id()
    public_json = json.dumps(pub.to_dict())
    now = _now()
    secret_payload = {
        "ek": secret.ek.to_dict(),
        "parties": [p.to_dict() for p in secret.parties],
    }
    _secret_path(pid).write_text(json.dumps(secret_payload, indent=2), encoding="utf-8")
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO crypto_profiles
                (id, mode, label, n, t, ell_max, public_json, msk_wiped, created_at, created_by)
            VALUES (?, 'bte', ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (pid, label, n, t, ell_max, public_json, now, created_by),
        )
        conn.commit()
    row = get_profile_row(pid)
    assert row
    return _row_to_profile(row)


def get_profile_row(profile_id: str) -> Optional[sqlite3.Row]:
    with _connect() as conn:
        return conn.execute(
            "SELECT * FROM crypto_profiles WHERE id = ?",
            (profile_id.strip(),),
        ).fetchone()


def get_profile(profile_id: str) -> Optional[CryptoProfile]:
    row = get_profile_row(profile_id)
    return _row_to_profile(row) if row else None


def list_profiles(*, ready_only: bool = False) -> list[CryptoProfile]:
    with _connect() as conn:
        if ready_only:
            rows = conn.execute(
                "SELECT * FROM crypto_profiles WHERE msk_wiped = 1 ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM crypto_profiles ORDER BY created_at DESC"
            ).fetchall()
    return [_row_to_profile(r) for r in rows]


def load_secret_bundle(profile_id: str) -> Optional[BTESecretBundle]:
    path = _secret_path(profile_id)
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return BTESecretBundle(
        parties=[BTEPartyKey.from_dict(p) for p in data["parties"]],
        ek=BEKeys.from_dict(data["ek"]),
    )


def get_party_from_secret(profile_id: str, party_id: int) -> Optional[BTEPartyKey]:
    bundle = load_secret_bundle(profile_id)
    if not bundle:
        return None
    for p in bundle.parties:
        if p.party_id == party_id:
            return p
    return None


def count_profile_shares(profile_id: str) -> int:
    with _connect() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM validator_profile_shares WHERE profile_id = ?",
            (profile_id,),
        ).fetchone()
    return int(row["c"])


def list_profile_shares(profile_id: str) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT vps.*, u.username
            FROM validator_profile_shares vps
            INNER JOIN users u ON u.id = vps.validator_id
            WHERE vps.profile_id = ?
            ORDER BY vps.party_id
            """,
            (profile_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def assign_profile_share(
    profile_id: str,
    validator_id: int,
    party_id: int,
    encrypted_payload: str,
    created_by: int,
) -> int:
    now = _now()
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO validator_profile_shares
                (profile_id, validator_id, party_id, encrypted_payload, created_at, created_by)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(profile_id, validator_id) DO UPDATE SET
                party_id = excluded.party_id,
                encrypted_payload = excluded.encrypted_payload,
                created_at = excluded.created_at,
                created_by = excluded.created_by
            """,
            (profile_id, validator_id, party_id, encrypted_payload, now, created_by),
        )
        conn.commit()
        return int(cur.lastrowid)


def get_validator_profile_share(profile_id: str, validator_id: int) -> Optional[dict]:
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT * FROM validator_profile_shares
            WHERE profile_id = ? AND validator_id = ?
            """,
            (profile_id, validator_id),
        ).fetchone()
    return dict(row) if row else None


def list_validator_profile_shares(validator_id: int) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT vps.*, cp.label, cp.n, cp.t, cp.ell_max, cp.msk_wiped
            FROM validator_profile_shares vps
            INNER JOIN crypto_profiles cp ON cp.id = vps.profile_id
            WHERE vps.validator_id = ?
            ORDER BY vps.created_at DESC
            """,
            (validator_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def distribute_profile_share(
    profile_id: str,
    *,
    validator_id: int,
    party_id: int,
    public_key_pem: str,
    created_by: int,
) -> dict:
    """Lấy mảnh từ MSK profile, mã hóa bằng validation key validator, lưu cố định."""
    profile = get_profile(profile_id)
    if not profile:
        raise ValueError("Profile không tồn tại")
    if profile.msk_wiped:
        raise ValueError("MSK đã xóa — không thể cấp mảnh mới")
    party = get_party_from_secret(profile_id, party_id)
    if not party:
        raise ValueError(f"Party {party_id} không có trong profile")
    if party_id > profile.n:
        raise ValueError(f"party_id phải từ 1 đến {profile.n}")

    from app.security.envelope import seal_json_for_validator
    from app.requests import database as rdb

    encrypted = seal_json_for_validator(public_key_pem, party.to_dict())
    share_id = assign_profile_share(
        profile_id,
        validator_id,
        party_id,
        encrypted,
        created_by,
    )
    rdb.invalidate_bte_request_shares_for_profile(profile_id)
    msk_auto_wiped = maybe_auto_wipe_profile_msk(profile_id)
    prof = get_profile(profile_id)
    return {
        "ok": True,
        "share_id": share_id,
        "profile_id": profile_id,
        "validator_id": validator_id,
        "party_id": party_id,
        "msk_auto_wiped": msk_auto_wiped,
        "msk_wiped": bool(prof and prof.msk_wiped),
        "shares_assigned": count_profile_shares(profile_id),
    }


def maybe_auto_wipe_profile_msk(profile_id: str) -> bool:
    """Tự xóa MSK khi đã cấp đủ N mảnh cho validator."""
    row = get_profile_row(profile_id)
    if not row or int(row["msk_wiped"]):
        return False
    if count_profile_shares(profile_id) < int(row["n"]):
        return False
    return wipe_profile_msk(profile_id)


def wipe_profile_msk(profile_id: str) -> bool:
    row = get_profile_row(profile_id)
    if not row:
        return False
    if int(row["msk_wiped"]):
        return True
    share_count = count_profile_shares(profile_id)
    if share_count < int(row["n"]):
        raise ValueError(
            f"Chưa cấp đủ mảnh ({share_count}/{row['n']}) — cấp hết validator trước khi xóa MSK"
        )
    path = _secret_path(profile_id)
    if path.is_file():
        path.unlink()
    with _connect() as conn:
        conn.execute(
            "UPDATE crypto_profiles SET msk_wiped = 1 WHERE id = ?",
            (profile_id,),
        )
        conn.commit()
    return True


def get_profile_share(share_id: int) -> Optional[dict]:
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT vps.*, u.username, cp.label AS profile_label, cp.msk_wiped
            FROM validator_profile_shares vps
            INNER JOIN users u ON u.id = vps.validator_id
            INNER JOIN crypto_profiles cp ON cp.id = vps.profile_id
            WHERE vps.id = ?
            """,
            (share_id,),
        ).fetchone()
    return dict(row) if row else None


def list_all_profile_shares() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT vps.id, vps.profile_id, vps.validator_id, vps.party_id,
                   vps.created_at, u.username, cp.label AS profile_label,
                   cp.n, cp.t, cp.msk_wiped
            FROM validator_profile_shares vps
            INNER JOIN users u ON u.id = vps.validator_id
            INNER JOIN crypto_profiles cp ON cp.id = vps.profile_id
            ORDER BY vps.created_at DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def revoke_profile_share(share_id: int) -> dict:
    row = get_profile_share(share_id)
    if not row:
        raise ValueError("Không tìm thấy mảnh đã cấp")
    if bool(row["msk_wiped"]):
        raise ValueError(
            "Profile đã xóa MSK — không thể thu hồi mảnh. Tạo profile mới nếu cần cấp lại."
        )
    with _connect() as conn:
        conn.execute("DELETE FROM validator_profile_shares WHERE id = ?", (share_id,))
        conn.commit()
    from app.requests import database as rdb

    rdb.invalidate_bte_request_shares_for_profile(row["profile_id"])
    return {
        "ok": True,
        "share_id": share_id,
        "profile_id": row["profile_id"],
        "validator_id": int(row["validator_id"]),
        "validator_username": row["username"],
        "party_id": int(row["party_id"]),
    }


def delete_profile(profile_id: str) -> bool:
    pid = profile_id.strip()
    profile = get_profile(pid)
    if not profile:
        return False
    if profile.msk_wiped:
        raise ValueError(
            "Profile đã xóa MSK và đang hoạt động — không thể xóa. User có thể đang dùng profile này."
        )
    with _connect() as conn:
        conn.execute("DELETE FROM validator_profile_shares WHERE profile_id = ?", (pid,))
        conn.execute("DELETE FROM crypto_profiles WHERE id = ?", (pid,))
        conn.commit()
    path = _secret_path(pid)
    if path.is_file():
        path.unlink()
    return True
