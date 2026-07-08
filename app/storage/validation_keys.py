from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from app.security.envelope import public_key_fingerprint
from app.storage.connection import connect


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
