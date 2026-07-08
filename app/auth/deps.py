from __future__ import annotations

from typing import Callable, Optional

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.database import get_user_by_id, to_public
from app.auth.models import Role, UserPublic, UserRecord
from app.auth.rbac import Permission, has_permission
from app.auth.security import safe_decode

_bearer = HTTPBearer(auto_error=False)


async def get_token_credentials(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
) -> Optional[str]:
    if credentials and credentials.scheme.lower() == "bearer":
        return credentials.credentials
    return None


async def get_current_user_optional(
    token: Optional[str] = Depends(get_token_credentials),
) -> Optional[UserRecord]:
    if not token:
        return None
    payload = safe_decode(token)
    if not payload:
        return None
    sub = payload.get("sub")
    if not sub:
        return None
    try:
        user_id = int(sub)
    except (TypeError, ValueError):
        return None
    user = get_user_by_id(user_id)
    if not user or not user.is_active:
        return None
    return user


async def get_current_user(
    user: Optional[UserRecord] = Depends(get_current_user_optional),
) -> UserRecord:
    if not user:
        raise HTTPException(401, "Chưa đăng nhập — cần JWT Bearer token")
    return user


def require_roles(*roles: Role) -> Callable:
    allowed = set(roles)

    async def _dep(user: UserRecord = Depends(get_current_user)) -> UserRecord:
        if user.role not in allowed:
            raise HTTPException(
                403,
                f"Không đủ quyền — cần một trong: {', '.join(r.value for r in allowed)}",
            )
        return user

    return _dep


def require_permission(permission: Permission) -> Callable:
    async def _dep(user: UserRecord = Depends(get_current_user)) -> UserRecord:
        if not has_permission(user.role, permission):
            raise HTTPException(
                403,
                f"Role '{user.role.value}' không có quyền '{permission.value}'",
            )
        return user

    return _dep


def current_user_public(user: UserRecord = Depends(get_current_user)) -> UserPublic:
    return to_public(user)
