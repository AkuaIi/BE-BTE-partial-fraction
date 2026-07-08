from __future__ import annotations

import os
from pathlib import Path

from app.auth.database import create_user, get_user_by_username, update_password_hash
from app.auth.models import Role
from app.auth.security import hash_password
from app.security.envelope import generate_rsa_keypair
from app.storage import validation_keys as vk_db
from app.storage.schema import init_storage_schema
from cryptography.hazmat.primitives import serialization

DEFAULT_ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASS = os.environ.get("ADMIN_PASSWORD", "admin123")
DEFAULT_ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@codecrypto.local")

DEMO_VALIDATOR_USER = "validator"
DEMO_VALIDATOR_PASS = "validator123"
DEMO_VALIDATOR_EMAIL = "validator@example.com"

DEMO_USER_USER = "demo"
DEMO_USER_PASS = "demo1234"
DEMO_USER_EMAIL = "demo@example.com"

_DEMO_SPECS = (
    (DEFAULT_ADMIN_USER, DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_PASS, Role.ADMIN, None),
    (DEMO_VALIDATOR_USER, DEMO_VALIDATOR_EMAIL, DEMO_VALIDATOR_PASS, Role.VALIDATOR, 1),
    (DEMO_USER_USER, DEMO_USER_EMAIL, DEMO_USER_PASS, Role.USER, None),
)

_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
_VALIDATOR_PRIV_FILE = _DATA_DIR / "demo_validator_private.pem"


def _public_from_private_pem(private_pem: str) -> str:
    private_key = serialization.load_pem_private_key(private_pem.encode(), password=None)
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def _ensure_validator_validation_key() -> None:
    user = get_user_by_username(DEMO_VALIDATOR_USER)
    if not user:
        return
    existing = vk_db.get_validation_key(user.id)

    if _VALIDATOR_PRIV_FILE.exists():
        try:
            private_pem = _VALIDATOR_PRIV_FILE.read_text(encoding="utf-8")
            public_pem = _public_from_private_pem(private_pem)
            if not existing or existing.public_key_pem.strip() != public_pem.strip():
                vk_db.upsert_validation_key(user.id, public_pem)
            return
        except Exception:
            # Demo-only recovery: replace unreadable key material with a fresh pair.
            pass

    public_pem, private_pem = generate_rsa_keypair()
    vk_db.upsert_validation_key(user.id, public_pem)
    _DATA_DIR.mkdir(parents=True, exist_ok=True)
    _VALIDATOR_PRIV_FILE.write_text(private_pem, encoding="utf-8")


def _ensure_one(username: str, email: str, password: str, role: Role, party_id: int | None) -> None:
    ph = hash_password(password)
    existing = get_user_by_username(username)
    if existing:
        update_password_hash(existing.id, ph)
        return
    create_user(
        username=username,
        email=email,
        password_hash=ph,
        role=role,
        party_id=party_id,
    )


def seed_default_accounts() -> None:
    """Luôn đảm bảo 3 tài khoản demo tồn tại (kể cả DB đã có user khác)."""
    init_storage_schema()
    created_before = {u for u, _, _, _, _ in _DEMO_SPECS if get_user_by_username(u)}
    for spec in _DEMO_SPECS:
        _ensure_one(*spec)
    _ensure_validator_validation_key()
    if not created_before:
        print(
            f"\n  [AUTH] Demo accounts ready:"
            f"\n    admin     / {DEFAULT_ADMIN_PASS}"
            f"\n    validator / {DEMO_VALIDATOR_PASS}"
            f"\n    demo      / {DEMO_USER_PASS}"
        )
        if _VALIDATOR_PRIV_FILE.exists():
            print(f"    validator validation private key: {_VALIDATOR_PRIV_FILE}")
        print()


def seed_default_admin() -> None:
    seed_default_accounts()
