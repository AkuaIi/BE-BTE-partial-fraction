from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.auth import database as auth_db

REQUESTS_DATA = Path(__file__).resolve().parent.parent.parent / "data" / "requests"
REQUESTS_DATA.mkdir(parents=True, exist_ok=True)


def _connect() -> sqlite3.Connection:
    path = auth_db.DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_requests_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS decrypt_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_code TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN ('be','bte')),
                session_id TEXT,
                package_path TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                t_required INTEGER,
                n_parties INTEGER,
                sbk TEXT,
                note TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                decrypt_zip_path TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS decrypt_request_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id INTEGER NOT NULL,
                party_id INTEGER NOT NULL,
                validator_id INTEGER,
                share TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(request_id, party_id),
                FOREIGN KEY(request_id) REFERENCES decrypt_requests(id)
            )
            """
        )
        conn.commit()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_code() -> str:
    return f"REQ-{os.urandom(4).hex().upper()}"


@dataclass
class DecryptRequest:
    id: int
    request_code: str
    user_id: int
    mode: str
    session_id: Optional[str]
    package_path: str
    status: str
    t_required: Optional[int]
    n_parties: Optional[int]
    sbk: Optional[str]
    note: Optional[str]
    created_at: str
    completed_at: Optional[str]
    decrypt_zip_path: Optional[str]

    def to_dict(self, share_count: int = 0) -> dict:
        return {
            "id": self.id,
            "request_code": self.request_code,
            "user_id": self.user_id,
            "mode": self.mode,
            "session_id": self.session_id,
            "status": self.status,
            "t_required": self.t_required,
            "n_parties": self.n_parties,
            "share_count": share_count,
            "has_sbk": bool(self.sbk),
            "note": self.note,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
        }


def _row_to_request(row: sqlite3.Row) -> DecryptRequest:
    return DecryptRequest(
        id=row["id"],
        request_code=row["request_code"],
        user_id=row["user_id"],
        mode=row["mode"],
        session_id=row["session_id"],
        package_path=row["package_path"],
        status=row["status"],
        t_required=row["t_required"],
        n_parties=row["n_parties"],
        sbk=row["sbk"],
        note=row["note"],
        created_at=row["created_at"],
        completed_at=row["completed_at"],
        decrypt_zip_path=row["decrypt_zip_path"],
    )


def count_shares(request_id: int) -> int:
    with _connect() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM decrypt_request_shares WHERE request_id = ?",
            (request_id,),
        ).fetchone()
    return int(row["c"])


def list_shares(request_id: int) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT party_id, validator_id, share, created_at
            FROM decrypt_request_shares WHERE request_id = ?
            ORDER BY party_id
            """,
            (request_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_request_by_id(request_id: int) -> Optional[DecryptRequest]:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM decrypt_requests WHERE id = ?", (request_id,)).fetchone()
    return _row_to_request(row) if row else None


def get_request_by_code(code: str) -> Optional[DecryptRequest]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM decrypt_requests WHERE request_code = ?",
            (code.strip().upper(),),
        ).fetchone()
    return _row_to_request(row) if row else None


def resolve_request_ref(ref: str) -> Optional[DecryptRequest]:
    """Tìm yêu cầu theo mã REQ-… hoặc id số."""
    raw = (ref or "").strip()
    if not raw:
        return None
    if raw.upper().startswith("REQ-"):
        return get_request_by_code(raw)
    if raw.isdigit():
        return get_request_by_id(int(raw))
    return None


def create_request(
    user_id: int,
    mode: str,
    package_src: Path,
    session_id: Optional[str],
    t_required: Optional[int],
    n_parties: Optional[int],
    note: Optional[str],
) -> DecryptRequest:
    code = _new_code()
    dest = REQUESTS_DATA / f"{code}_encrypted.json"
    dest.write_bytes(package_src.read_bytes())
    now = _now()
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO decrypt_requests
            (request_code, user_id, mode, session_id, package_path, status,
             t_required, n_parties, note, created_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)
            """,
            (code, user_id, mode, session_id, str(dest), t_required, n_parties, note, now),
        )
        conn.commit()
        rid = int(cur.lastrowid)
    req = get_request_by_id(rid)
    assert req is not None
    return req


def add_share(request_id: int, party_id: int, validator_id: int, share: str) -> None:
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO decrypt_request_shares (request_id, party_id, validator_id, share, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(request_id, party_id) DO UPDATE SET
                share=excluded.share, validator_id=excluded.validator_id, created_at=excluded.created_at
            """,
            (request_id, party_id, validator_id, share, _now()),
        )
        conn.commit()


def set_sbk(request_id: int, sbk: str) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE decrypt_requests SET sbk = ?, status = 'ready' WHERE id = ?",
            (sbk, request_id),
        )
        conn.commit()


def update_status(request_id: int, status: str) -> None:
    with _connect() as conn:
        conn.execute("UPDATE decrypt_requests SET status = ? WHERE id = ?", (status, request_id))
        conn.commit()


def mark_completed(request_id: int, zip_path: str) -> None:
    with _connect() as conn:
        conn.execute(
            """
            UPDATE decrypt_requests
            SET status = 'completed', completed_at = ?, decrypt_zip_path = ?
            WHERE id = ?
            """,
            (_now(), zip_path, request_id),
        )
        conn.commit()


def list_requests_for_user(user_id: int) -> list[DecryptRequest]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM decrypt_requests WHERE user_id = ? ORDER BY id DESC",
            (user_id,),
        ).fetchall()
    return [_row_to_request(r) for r in rows]


def list_all_requests() -> list[DecryptRequest]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM decrypt_requests ORDER BY id DESC").fetchall()
    return [_row_to_request(r) for r in rows]


def list_open_bte_requests() -> list[DecryptRequest]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM decrypt_requests
            WHERE mode = 'bte' AND status IN ('pending', 'partial', 'ready')
            ORDER BY id DESC
            """,
        ).fetchall()
    return [_row_to_request(r) for r in rows]


def get_latest_bte_request_for_session(session_id: str) -> Optional[DecryptRequest]:
    sid = (session_id or "").strip()
    if not sid:
        return None
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT * FROM decrypt_requests
            WHERE mode = 'bte' AND session_id = ?
            ORDER BY id DESC LIMIT 1
            """,
            (sid,),
        ).fetchone()
    return _row_to_request(row) if row else None


def list_bte_requests_for_validator(validator_id: int) -> list[DecryptRequest]:
    """Yêu cầu BTE mà validator được Admin cấp share (theo project/request)."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT dr.*
            FROM decrypt_requests dr
            INNER JOIN share_deliveries sd ON (
                (sd.request_id IS NOT NULL AND sd.request_id = dr.id)
                OR (sd.request_id IS NULL AND sd.session_id = dr.session_id)
            )
            WHERE dr.mode = 'bte'
              AND dr.status IN ('pending', 'partial', 'ready')
              AND sd.validator_id = ?
              AND sd.status != 'revoked'
            ORDER BY dr.id DESC
            """,
            (validator_id,),
        ).fetchall()
    return [_row_to_request(r) for r in rows]


def has_share_from_validator(request_id: int, validator_id: int) -> bool:
    with _connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM decrypt_request_shares WHERE request_id = ? AND validator_id = ?",
            (request_id, validator_id),
        ).fetchone()
    return row is not None


TERMINAL_STATUSES = frozenset({"completed", "cancelled", "rejected"})
ACTIVE_STATUSES = frozenset({"pending", "partial", "ready"})


def close_request(request_id: int, status: str, note: str | None = None) -> Optional[DecryptRequest]:
    if status not in ("cancelled", "rejected"):
        raise ValueError("status must be cancelled or rejected")
    now = _now()
    with _connect() as conn:
        conn.execute(
            """
            UPDATE decrypt_requests
            SET status = ?, note = COALESCE(?, note), completed_at = COALESCE(completed_at, ?)
            WHERE id = ?
            """,
            (status, note, now, request_id),
        )
        conn.commit()
    return get_request_by_id(request_id)


def has_active_request_for_session(session_id: str, user_id: int) -> bool:
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT 1 FROM decrypt_requests
            WHERE session_id = ? AND user_id = ? AND status IN ('pending', 'partial', 'ready')
            LIMIT 1
            """,
            (session_id, user_id),
        ).fetchone()
    return row is not None


def purge_all_requests() -> int:
    """Xóa toàn bộ yêu cầu giải mã (DB + file đính kèm)."""
    import shutil

    with _connect() as conn:
        conn.execute("DELETE FROM decrypt_request_shares")
        cur = conn.execute("DELETE FROM decrypt_requests")
        conn.commit()
        count = cur.rowcount
    if REQUESTS_DATA.is_dir():
        for p in REQUESTS_DATA.iterdir():
            if p.is_file():
                p.unlink(missing_ok=True)
    try:
        from app.storage.connection import connect as storage_connect

        with storage_connect() as conn:
            conn.execute("DELETE FROM share_deliveries")
            conn.commit()
    except Exception:
        pass
    return int(count)


def delete_request(request_id: int) -> bool:
    req = get_request_by_id(request_id)
    if not req:
        return False
    with _connect() as conn:
        conn.execute("DELETE FROM decrypt_request_shares WHERE request_id = ?", (request_id,))
        conn.execute("DELETE FROM decrypt_requests WHERE id = ?", (request_id,))
        conn.commit()
    for path_str in (req.package_path, req.decrypt_zip_path):
        if path_str:
            p = Path(path_str)
            if p.is_file():
                p.unlink(missing_ok=True)
    try:
        from app.storage.connection import connect as storage_connect

        with storage_connect() as conn:
            conn.execute("DELETE FROM share_deliveries WHERE request_id = ?", (request_id,))
            conn.commit()
    except Exception:
        pass
    return True


def recompute_bte_status(request: DecryptRequest) -> str:
    if request.status in TERMINAL_STATUSES:
        return request.status
    got = count_shares(request.id)
    t_need = request.t_required or 1
    if got >= t_need:
        status = "ready"
    elif got > 0:
        status = "partial"
    else:
        status = "pending"
    update_status(request.id, status)
    return status
