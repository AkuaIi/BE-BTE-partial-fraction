"""Verify upload-based decrypt request flow."""
from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi.testclient import TestClient

os.environ.setdefault("JWT_SECRET", "test")

from app.auth.bootstrap import seed_default_admin
from app.auth.database import init_db
from app.main import DATA_DIR, app
from app.requests.database import init_requests_db, purge_all_requests
from app.storage.schema import init_storage_schema

SID = "4b2fc0788f2ad3b6"


def main() -> None:
    init_db()
    init_requests_db()
    init_storage_schema()
    seed_default_admin()

    pkg_path = DATA_DIR / f"{SID}_encrypted.json"
    assert pkg_path.is_file(), "need encrypted package on disk"
    raw = pkg_path.read_bytes()
    data = json.loads(raw)
    if "session_id" not in data:
        data["session_id"] = SID
        pkg_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        raw = pkg_path.read_bytes()

    with TestClient(app) as client:
        r = client.post("/api/auth/login", json={"username": "demo", "password": "demo1234"})
        h = {"Authorization": f"Bearer {r.json()['access_token']}"}

        r = client.post(
            "/api/requests/submit",
            headers=h,
            files={"encrypted_package": ("encrypted_batch.json", raw, "application/json")},
            data={"session_id": SID},
        )
        assert r.status_code == 200, r.text
        req = r.json()["request"]
        assert req["status"] == "pending", req
        assert not req["has_sbk"]
        print("[OK] upload submit -> pending", req["request_code"])

    print("purged", purge_all_requests())
    print("\n>>> Upload flow test PASS")


if __name__ == "__main__":
    main()
