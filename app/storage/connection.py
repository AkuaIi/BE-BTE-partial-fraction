from __future__ import annotations

import sqlite3

from app.auth import database as auth_db


def connect() -> sqlite3.Connection:
    path = auth_db.DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn
