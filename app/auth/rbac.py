from __future__ import annotations

from enum import Enum
from typing import Callable

from app.auth.models import Role


class Permission(str, Enum):
    SETUP = "setup"
    EXPORT_SECRET = "export_secret"
    ENCRYPT = "encrypt"
    PREDEC = "predec"
    DECRYPT = "decrypt"
    MANAGE_USERS = "manage_users"
    ASSIGN_PARTY_KEY = "assign_party_key"


ROLE_PERMISSIONS: dict[Role, set[Permission]] = {
    Role.ADMIN: {
        Permission.SETUP,
        Permission.EXPORT_SECRET,
        Permission.ENCRYPT,
        Permission.PREDEC,
        Permission.DECRYPT,
        Permission.MANAGE_USERS,
        Permission.ASSIGN_PARTY_KEY,
    },
    Role.VALIDATOR: {
        Permission.PREDEC,
    },
    Role.USER: {
        Permission.ENCRYPT,
        Permission.DECRYPT,
    },
}


def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())
