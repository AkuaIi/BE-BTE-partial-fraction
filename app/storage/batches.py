from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.storage.connection import connect


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class EncryptedBatch:
    id: int
    session_id: str
    owner_id: int
    mode: str
    ell: int
    file_count: int
    package_path: str
    n_parties: Optional[int]
    t_threshold: Optional[int]
    status: str
    created_at: str

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "owner_id": self.owner_id,
            "mode": self.mode,
            "ell": self.ell,
            "file_count": self.file_count,
            "package_path": self.package_path,
            "n_parties": self.n_parties,
            "t_threshold": self.t_threshold,
            "status": self.status,
            "created_at": self.created_at,
        }


def _row(row) -> EncryptedBatch:
    return EncryptedBatch(
        id=row["id"],
        session_id=row["session_id"],
        owner_id=row["owner_id"],
        mode=row["mode"],
        ell=row["ell"],
        file_count=row["file_count"],
        package_path=row["package_path"],
        n_parties=row["n_parties"],
        t_threshold=row["t_threshold"],
        status=row["status"],
        created_at=row["created_at"],
    )


def register_batch(
    session_id: str,
    owner_id: int,
    mode: str,
    ell: int,
    package_path: Path,
    *,
    file_count: int = 0,
    n_parties: Optional[int] = None,
    t_threshold: Optional[int] = None,
    status: str = "encrypted",
) -> EncryptedBatch:
    now = _now()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO encrypted_batches
            (session_id, owner_id, mode, ell, file_count, package_path,
             n_parties, t_threshold, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                file_count=excluded.file_count,
                package_path=excluded.package_path,
                status=excluded.status
            """,
            (
                session_id,
                owner_id,
                mode,
                ell,
                file_count,
                str(package_path),
                n_parties,
                t_threshold,
                status,
                now,
            ),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM encrypted_batches WHERE session_id = ?", (session_id,)
        ).fetchone()
    assert row
    return _row(row)


def get_batch_by_session(session_id: str) -> Optional[EncryptedBatch]:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM encrypted_batches WHERE session_id = ?", (session_id,)
        ).fetchone()
    return _row(row) if row else None


def list_batches_for_user(user_id: int) -> list[EncryptedBatch]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM encrypted_batches WHERE owner_id = ? ORDER BY id DESC",
            (user_id,),
        ).fetchall()
    return [_row(r) for r in rows]


def list_all_batches() -> list[EncryptedBatch]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM encrypted_batches ORDER BY id DESC").fetchall()
    return [_row(r) for r in rows]
