"""Quick auth + RBAC smoke test (no running server)."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

_tmp = tempfile.mkdtemp()
os.environ["JWT_SECRET"] = "test-secret-key-for-auth-smoke"

import app.auth.database as auth_db  # noqa: E402
from app.auth.bootstrap import seed_default_admin  # noqa: E402
from app.auth.database import init_db  # noqa: E402
from app.requests.database import init_requests_db  # noqa: E402
from app.storage.schema import init_storage_schema  # noqa: E402
from app.main import DATA_DIR, _sessions, app  # noqa: E402

auth_db.DB_PATH = Path(_tmp) / "auth.db"


def _login(client: TestClient, username: str, password: str) -> str:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _hdr(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def main() -> None:
    init_db()
    init_requests_db()
    init_storage_schema()
    seed_default_admin()

    with TestClient(app) as client:
        r = client.post(
            "/api/auth/register",
            json={"username": "user1", "email": "u1@example.com", "password": "userpass1"},
        )
        assert r.status_code == 200, r.text
        user_token = r.json()["access_token"]

        r = client.post("/api/setup", data={"ell": 4, "mode": "be"})
        assert r.status_code == 401, r.text
        print("[PASS] API blocked without JWT")

        r = client.post(
            "/api/setup",
            data={"ell": 4, "mode": "be"},
            headers=_hdr(user_token),
        )
        assert r.status_code == 403, r.text
        print("[PASS] user blocked from setup")

        admin_token = _login(client, "admin", "admin123")

        r = client.post(
            "/api/setup",
            data={"ell": 4, "mode": "be"},
            headers=_hdr(admin_token),
        )
        assert r.status_code == 200, r.text
        sid = r.json()["session_id"]

        tiny = ("hello.txt", b"hello auth", "text/plain")
        r = client.post(
            "/api/encrypt",
            data={"session_id": sid},
            files={"files": tiny},
            headers=_hdr(user_token),
        )
        assert r.status_code == 200, r.text
        print("[PASS] user can encrypt")

        r = client.post(
            "/api/predec",
            data={"session_id": sid},
            headers=_hdr(user_token),
        )
        assert r.status_code == 403, r.text
        print("[PASS] user blocked from predec")

        r = client.post(
            "/api/predec",
            data={"session_id": sid},
            headers=_hdr(admin_token),
        )
        assert r.status_code == 200, r.text
        sbk = r.json()["sbk"]

        r = client.post(
            "/api/decrypt",
            data={"session_id": sid, "sbk": sbk},
            headers=_hdr(user_token),
        )
        assert r.status_code == 200, r.text
        print("[PASS] user decrypt with sbk")

        r = client.post(
            "/api/auth/users",
            json={
                "username": "val1",
                "email": "v1@example.com",
                "password": "valpass1",
                "role": "validator",
                "party_id": 1,
            },
            headers=_hdr(admin_token),
        )
        assert r.status_code == 200, r.text
        val_id = r.json()["user"]["id"]

        r = client.post(
            "/api/setup",
            data={"ell": 4, "mode": "bte", "n": 5, "t": 3},
            headers=_hdr(admin_token),
        )
        assert r.status_code == 200, r.text
        sid_bte = r.json()["session_id"]
        secret = _sessions[sid_bte]["secret"]
        party1 = secret["parties"][0]

        r = client.post(
            "/api/auth/assign-party-key",
            json={
                "user_id": val_id,
                "party_id": party1["party_id"],
                "party_key_json": json.dumps(party1),
            },
            headers=_hdr(admin_token),
        )
        assert r.status_code == 200, r.text

        r = client.post(
            "/api/encrypt",
            data={"session_id": sid_bte},
            files={"files": tiny},
            headers=_hdr(user_token),
        )
        assert r.status_code == 200, r.text
        pkg_bytes = (DATA_DIR / f"{sid_bte}_encrypted.json").read_bytes()

        val_token = _login(client, "val1", "valpass1")
        r = client.post(
            "/api/predec-bte-manual",
            data={},
            files={"package": ("enc.json", pkg_bytes, "application/json")},
            headers=_hdr(val_token),
        )
        assert r.status_code == 200, r.text
        assert r.json()["count"] == 1
        print("[PASS] validator single-party predec")

    print("\n>>> Auth smoke test PASS")


if __name__ == "__main__":
    main()
