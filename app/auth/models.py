from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class Role(str, Enum):
    ADMIN = "admin"
    VALIDATOR = "validator"
    USER = "user"


@dataclass
class UserRecord:
    id: int
    username: str
    email: str
    password_hash: str
    role: Role
    party_id: Optional[int]
    party_key_json: Optional[str]
    is_active: bool


@dataclass
class UserPublic:
    id: int
    username: str
    email: str
    role: Role
    party_id: Optional[int]
    is_active: bool = True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role.value,
            "party_id": self.party_id,
            "is_active": self.is_active,
        }
