from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

from app.auth.models import Role, UserPublic, UserRecord

DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "auth.db"


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','validator','user')),
                party_id INTEGER,
                party_key_json TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        conn.commit()


def _row_to_user(row: sqlite3.Row) -> UserRecord:
    return UserRecord(
        id=row["id"],
        username=row["username"],
        email=row["email"],
        password_hash=row["password_hash"],
        role=Role(row["role"]),
        party_id=row["party_id"],
        party_key_json=row["party_key_json"],
        is_active=bool(row["is_active"]),
    )


def to_public(user: UserRecord) -> UserPublic:
    return UserPublic(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role,
        party_id=user.party_id,
        is_active=user.is_active,
    )


def get_user_by_id(user_id: int) -> Optional[UserRecord]:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _row_to_user(row) if row else None


def get_user_by_username(username: str) -> Optional[UserRecord]:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return _row_to_user(row) if row else None


def get_user_by_email(email: str) -> Optional[UserRecord]:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return _row_to_user(row) if row else None


def create_user(
    username: str,
    email: str,
    password_hash: str,
    role: Role,
    party_id: Optional[int] = None,
    party_key_json: Optional[str] = None,
) -> UserRecord:
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, party_id, party_key_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (username, email, password_hash, role.value, party_id, party_key_json),
        )
        conn.commit()
        user_id = cur.lastrowid
    user = get_user_by_id(int(user_id))
    assert user is not None
    return user


def list_users() -> list[UserPublic]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM users ORDER BY role, username"
        ).fetchall()
    return [to_public(_row_to_user(r)) for r in rows]


def update_validator_party_key(
    user_id: int, party_id: int, party_key_json: Optional[str] = None
) -> None:
    with _connect() as conn:
        conn.execute(
            """
            UPDATE users
            SET party_id = ?, party_key_json = ?
            WHERE id = ? AND role = 'validator'
            """,
            (party_id, party_key_json, user_id),
        )
        conn.commit()


def count_users() -> int:
    with _connect() as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
    return int(row["c"])


def update_password_hash(user_id: int, password_hash: str) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (password_hash, user_id),
        )
        conn.commit()


def update_user(
    user_id: int,
    *,
    email: Optional[str] = None,
    role: Optional[Role] = None,
    party_id: Optional[int] = None,
    password_hash: Optional[str] = None,
    is_active: Optional[bool] = None,
) -> Optional[UserRecord]:
    user = get_user_by_id(user_id)
    if not user:
        return None
    if user.role == Role.ADMIN:
        raise ValueError("Không sửa tài khoản admin")
    fields: list[str] = []
    values: list = []
    if email is not None:
        fields.append("email = ?")
        values.append(email)
    if role is not None:
        fields.append("role = ?")
        values.append(role.value)
    if party_id is not None:
        fields.append("party_id = ?")
        values.append(party_id)
    if password_hash is not None:
        fields.append("password_hash = ?")
        values.append(password_hash)
    if is_active is not None:
        fields.append("is_active = ?")
        values.append(1 if is_active else 0)
    if not fields:
        return user
    values.append(user_id)
    with _connect() as conn:
        conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", values)
        conn.commit()
    return get_user_by_id(user_id)


def deactivate_user(user_id: int) -> bool:
    user = get_user_by_id(user_id)
    if not user or user.role == Role.ADMIN:
        return False
    with _connect() as conn:
        conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_id,))
        conn.commit()
    return True
