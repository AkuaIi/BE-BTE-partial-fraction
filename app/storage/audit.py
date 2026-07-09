from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Optional

from app.storage.audit_format import format_audit_log_vi
from app.storage.connection import connect


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_audit(
    action: str,
    *,
    actor_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_role: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> int:
    with connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO audit_logs
            (actor_id, actor_username, actor_role, action, target_type, target_id, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                actor_id,
                actor_username,
                actor_role,
                action,
                target_type,
                target_id,
                json.dumps(details or {}, ensure_ascii=False),
                _now(),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_audit_logs(limit: int = 200, offset: int = 0) -> list[dict]:
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT id, actor_id, actor_username, actor_role, action,
                   target_type, target_id, details_json, created_at
            FROM audit_logs
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["details"] = json.loads(d.pop("details_json") or "{}")
        except json.JSONDecodeError:
            d["details"] = {}
        fmt = format_audit_log_vi(d)
        d["action_label"] = fmt["action_label"]
        d["summary"] = fmt["summary"]
        d["summary_extra"] = fmt["extra"]
        out.append(d)
    return out
