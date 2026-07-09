from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.security.envelope import public_key_fingerprint, generate_rsa_keypair
from app.storage.connection import connect

_PRIVATE_KEY_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "validator_private_keys"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ValidationKey:
    id: int
    user_id: int
    public_key_pem: str
    key_fingerprint: str
    algorithm: str
    created_at: str
    is_active: bool

    def to_dict(self) -> dict:
        return {
            "user_id": self.user_id,
            "public_key_pem": self.public_key_pem,
            "key_fingerprint": self.key_fingerprint,
            "algorithm": self.algorithm,
            "created_at": self.created_at,
            "is_active": self.is_active,
        }


def _row(row) -> ValidationKey:
    return ValidationKey(
        id=row["id"],
        user_id=row["user_id"],
        public_key_pem=row["public_key_pem"],
        key_fingerprint=row["key_fingerprint"],
        algorithm=row["algorithm"],
        created_at=row["created_at"],
        is_active=bool(row["is_active"]),
    )


def upsert_validation_key(user_id: int, public_key_pem: str) -> ValidationKey:
    fp = public_key_fingerprint(public_key_pem)
    now = _now()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO validation_keys (user_id, public_key_pem, key_fingerprint, created_at, is_active)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(user_id) DO UPDATE SET
                public_key_pem=excluded.public_key_pem,
                key_fingerprint=excluded.key_fingerprint,
                is_active=1
            """,
            (user_id, public_key_pem.strip(), fp, now),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM validation_keys WHERE user_id = ?", (user_id,)
        ).fetchone()
    assert row
    return _row(row)


def get_validation_key(user_id: int) -> Optional[ValidationKey]:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM validation_keys WHERE user_id = ? AND is_active = 1",
            (user_id,),
        ).fetchone()
    return _row(row) if row else None


def _private_key_path(user_id: int) -> Path:
    return _PRIVATE_KEY_DIR / f"{user_id}.pem"


def save_validator_private_key(user_id: int, private_pem: str) -> None:
    _PRIVATE_KEY_DIR.mkdir(parents=True, exist_ok=True)
    _private_key_path(user_id).write_text(private_pem, encoding="utf-8")


def get_validator_private_key(user_id: int) -> Optional[str]:
    path = _private_key_path(user_id)
    if path.is_file():
        return path.read_text(encoding="utf-8")
    return None


def provision_validator_keypair(user_id: int) -> tuple[ValidationKey, str]:
    """Sinh cặp RSA, đăng ký public key, lưu private PEM cho demo validator flow."""
    public_pem, private_pem = generate_rsa_keypair()
    vk = upsert_validation_key(user_id, public_pem)
    save_validator_private_key(user_id, private_pem)
    return vk, private_pem


def count_validator_profile_shares(validator_id: int) -> int:
    with connect() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM validator_profile_shares WHERE validator_id = ?",
            (validator_id,),
        ).fetchone()
    return int(row["c"])


def revoke_validator_key(user_id: int) -> bool:
    if count_validator_profile_shares(user_id) > 0:
        raise ValueError(
            "Validator đang giữ mảnh BTE — thu hồi mảnh trước khi thu hồi validation key"
        )
    with connect() as conn:
        cur = conn.execute("DELETE FROM validation_keys WHERE user_id = ?", (user_id,))
        conn.commit()
        if cur.rowcount == 0:
            return False
    path = _private_key_path(user_id)
    if path.is_file():
        path.unlink()
    return True


def list_validator_keys() -> list[ValidationKey]:
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT vk.* FROM validation_keys vk
            JOIN users u ON u.id = vk.user_id
            WHERE u.role = 'validator' AND vk.is_active = 1
            ORDER BY vk.user_id
            """
        ).fetchall()
    return [_row(r) for r in rows]
