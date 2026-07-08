"""Verify: BE request stays pending until admin creates sbk."""
from __future__ import annotations

import os

from fastapi.testclient import TestClient

os.environ.setdefault("JWT_SECRET", "test")

from app.auth.bootstrap import seed_default_admin
from app.auth.database import init_db
from app.main import app
from app.requests.database import init_requests_db, purge_all_requests
from app.storage.schema import init_storage_schema

SID = "4b2fc0788f2ad3b6"


def main() -> None:
    init_db()
    init_requests_db()
    init_storage_schema()
    seed_default_admin()

    with TestClient(app) as client:
        r = client.post("/api/auth/login", json={"username": "demo", "password": "demo1234"})
        h = {"Authorization": f"Bearer {r.json()['access_token']}"}

        r = client.post("/api/requests", headers=h, json={"session_id": SID})
        assert r.status_code == 200, r.text
        req = r.json()["request"]
        assert req["status"] == "pending", f"expected pending, got {req['status']}"
        assert not req["has_sbk"], "sbk must NOT exist before admin acts"
        print("[OK] request stays pending, no sbk:", req["request_code"])

        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        ah = {"Authorization": f"Bearer {r.json()['access_token']}"}
        r = client.post(f"/api/requests/{req['id']}/fulfill-be", headers=ah)
        assert r.status_code == 200, r.text
        st = r.json()["request"]["status"]
        assert st in ("ready", "completed"), st
        print("[OK] admin fulfill-be ->", st)

    print("purged", purge_all_requests())
    print("\n>>> Pending flow test PASS")


if __name__ == "__main__":
    main()
