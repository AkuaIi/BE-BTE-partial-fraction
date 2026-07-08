from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from app.storage.connection import connect


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ShareDelivery:
    id: int
    session_id: str
    party_id: int
    validator_id: int
    encrypted_payload: str
    status: str
    delivered_at: Optional[str]
    created_at: str
    created_by: int
    request_id: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "party_id": self.party_id,
            "validator_id": self.validator_id,
            "encrypted_payload": self.encrypted_payload,
            "status": self.status,
            "delivered_at": self.delivered_at,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "request_id": self.request_id,
        }


def _row(row) -> ShareDelivery:
    keys = row.keys() if hasattr(row, "keys") else []
    return ShareDelivery(
        id=row["id"],
        session_id=row["session_id"],
        party_id=row["party_id"],
        validator_id=row["validator_id"],
        encrypted_payload=row["encrypted_payload"],
        status=row["status"],
        delivered_at=row["delivered_at"],
        created_at=row["created_at"],
        created_by=row["created_by"],
        request_id=row["request_id"] if "request_id" in keys else None,
    )


def create_delivery(
    session_id: str,
    party_id: int,
    validator_id: int,
    encrypted_payload: str,
    created_by: int,
    request_id: Optional[int] = None,
) -> ShareDelivery:
    now = _now()
    with connect() as conn:
        if request_id is not None:
            conn.execute(
                """
                DELETE FROM share_deliveries
                WHERE request_id = ? AND validator_id = ?
                """,
                (request_id, validator_id),
            )
        conn.execute(
            """
            INSERT INTO share_deliveries
            (session_id, party_id, validator_id, encrypted_payload, status, created_at, created_by, request_id)
            VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)
            ON CONFLICT(session_id, party_id, validator_id) DO UPDATE SET
                encrypted_payload=excluded.encrypted_payload,
                status='pending',
                delivered_at=NULL,
                created_at=excluded.created_at,
                created_by=excluded.created_by,
                request_id=excluded.request_id
            """,
            (session_id, party_id, validator_id, encrypted_payload, now, created_by, request_id),
        )
        conn.commit()
        if request_id is not None:
            row = conn.execute(
                """
                SELECT * FROM share_deliveries
                WHERE request_id = ? AND validator_id = ?
                """,
                (request_id, validator_id),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT * FROM share_deliveries
                WHERE session_id = ? AND party_id = ? AND validator_id = ?
                """,
                (session_id, party_id, validator_id),
            ).fetchone()
    assert row
    return _row(row)


def get_delivery_for_validator(
    session_id: str,
    validator_id: int,
    request_id: Optional[int] = None,
) -> Optional[ShareDelivery]:
    with connect() as conn:
        if request_id is not None:
            row = conn.execute(
                """
                SELECT * FROM share_deliveries
                WHERE request_id = ? AND validator_id = ? AND status != 'revoked'
                ORDER BY id DESC LIMIT 1
                """,
                (request_id, validator_id),
            ).fetchone()
            if row:
                return _row(row)
        row = conn.execute(
            """
            SELECT * FROM share_deliveries
            WHERE session_id = ? AND validator_id = ? AND status != 'revoked'
            ORDER BY id DESC LIMIT 1
            """,
            (session_id, validator_id),
        ).fetchone()
    return _row(row) if row else None


def list_deliveries_for_session(session_id: str) -> list[ShareDelivery]:
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM share_deliveries
            WHERE session_id = ? AND status != 'revoked'
            ORDER BY party_id, validator_id
            """,
            (session_id,),
        ).fetchall()
    return [_row(r) for r in rows]


def list_deliveries_for_validator(validator_id: int) -> list[ShareDelivery]:
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM share_deliveries
            WHERE validator_id = ? AND status != 'revoked'
            ORDER BY id DESC
            """,
            (validator_id,),
        ).fetchall()
    return [_row(r) for r in rows]


def mark_delivery_delivered(delivery_id: int) -> None:
    with connect() as conn:
        conn.execute(
            """
            UPDATE share_deliveries
            SET status = 'delivered', delivered_at = ?
            WHERE id = ?
            """,
            (_now(), delivery_id),
        )
        conn.commit()


def revoke_delivery(delivery_id: int, validator_id: int) -> bool:
    with connect() as conn:
        cur = conn.execute(
            """
            UPDATE share_deliveries
            SET status = 'revoked'
            WHERE id = ? AND validator_id = ? AND status != 'revoked'
            """,
            (delivery_id, validator_id),
        )
        conn.commit()
        return cur.rowcount > 0
