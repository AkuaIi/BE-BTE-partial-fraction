from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Optional

from app.storage.connection import connect


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_notification(
    user_id: int,
    kind: str,
    title: str,
    body: Optional[str] = None,
    payload: Optional[dict[str, Any]] = None,
) -> int:
    with connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO notifications (user_id, kind, title, body, payload_json, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (user_id, kind, title, body, json.dumps(payload or {}), _now()),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_notifications(user_id: int, unread_only: bool = False, limit: int = 50) -> list[dict]:
    q = """
        SELECT id, kind, title, body, payload_json, is_read, created_at
        FROM notifications WHERE user_id = ?
    """
    params: list[Any] = [user_id]
    if unread_only:
        q += " AND is_read = 0"
    q += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(q, params).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["payload"] = json.loads(d.pop("payload_json") or "{}")
        except json.JSONDecodeError:
            d["payload"] = {}
        d["is_read"] = bool(d["is_read"])
        out.append(d)
    return out


def mark_read(notification_id: int, user_id: int) -> None:
    with connect() as conn:
        conn.execute(
            "UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?",
            (notification_id, user_id),
        )
        conn.commit()


def mark_all_read(user_id: int) -> None:
    with connect() as conn:
        conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user_id,))
        conn.commit()
