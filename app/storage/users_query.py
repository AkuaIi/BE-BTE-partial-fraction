from __future__ import annotations

from app.auth.database import get_user_by_id
from app.auth.models import Role
from app.storage.connection import connect


def list_user_ids_by_role(role: Role) -> list[int]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT id FROM users WHERE role = ? AND is_active = 1",
            (role.value,),
        ).fetchall()
    return [int(r["id"]) for r in rows]


def list_validators_for_party(party_id: int) -> list[int]:
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id FROM users
            WHERE role = 'validator' AND is_active = 1 AND party_id = ?
            """,
            (party_id,),
        ).fetchall()
    return [int(r["id"]) for r in rows]


def get_username(user_id: int) -> str:
    user = get_user_by_id(user_id)
    return user.username if user else f"user#{user_id}"
