from __future__ import annotations

from app.auth.models import Role
from app.auth.rbac import ROLE_PERMISSIONS
from app.storage.connection import connect


def init_storage_schema() -> None:
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS role_permissions (
                role TEXT NOT NULL,
                permission TEXT NOT NULL,
                PRIMARY KEY (role, permission)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS validation_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                public_key_pem TEXT NOT NULL,
                key_fingerprint TEXT NOT NULL,
                algorithm TEXT NOT NULL DEFAULT 'RSA-OAEP-256+AES-GCM',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                is_active INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS encrypted_batches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL UNIQUE,
                owner_id INTEGER NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN ('be','bte')),
                ell INTEGER NOT NULL,
                file_count INTEGER NOT NULL DEFAULT 0,
                package_path TEXT NOT NULL,
                n_parties INTEGER,
                t_threshold INTEGER,
                status TEXT NOT NULL DEFAULT 'encrypted',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY(owner_id) REFERENCES users(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS share_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                party_id INTEGER NOT NULL,
                validator_id INTEGER NOT NULL,
                encrypted_payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                delivered_at TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                created_by INTEGER NOT NULL,
                UNIQUE(session_id, party_id, validator_id),
                FOREIGN KEY(validator_id) REFERENCES users(id),
                FOREIGN KEY(created_by) REFERENCES users(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT,
                payload_json TEXT,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER,
                actor_username TEXT,
                actor_role TEXT,
                action TEXT NOT NULL,
                target_type TEXT,
                target_id TEXT,
                details_json TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        _migrate_share_deliveries(conn)
        conn.commit()
        _seed_role_permissions(conn)


def _migrate_share_deliveries(conn) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(share_deliveries)").fetchall()}
    if "request_id" not in cols:
        conn.execute("ALTER TABLE share_deliveries ADD COLUMN request_id INTEGER")
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_delivery_request_validator
        ON share_deliveries(request_id, validator_id)
        WHERE request_id IS NOT NULL
        """
    )


def _seed_role_permissions(conn) -> None:
    existing = conn.execute("SELECT COUNT(*) AS c FROM role_permissions").fetchone()["c"]
    if existing:
        return
    for role, perms in ROLE_PERMISSIONS.items():
        for perm in perms:
            conn.execute(
                "INSERT OR IGNORE INTO role_permissions (role, permission) VALUES (?, ?)",
                (role.value, perm.value),
            )
    conn.commit()
