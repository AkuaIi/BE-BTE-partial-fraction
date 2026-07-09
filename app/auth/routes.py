from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field

from app.auth.database import (
    create_user,
    deactivate_user,
    get_user_by_email,
    get_user_by_id,
    get_user_by_username,
    list_users,
    to_public,
    update_user,
    update_validator_party_key,
)
from app.auth.deps import get_current_user, require_permission, require_roles
from app.auth.models import Role, UserPublic, UserRecord
from app.auth.rbac import Permission
from app.auth.security import create_access_token, hash_password, verify_password
from app.storage import audit as audit_db
from app.storage import validation_keys as vk_db

router = APIRouter(prefix="/api/auth", tags=["auth"])


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    role: Role
    party_id: Optional[int] = None


class AssignPartyKeyRequest(BaseModel):
    user_id: int
    party_id: int = Field(ge=1)
    party_key_json: str


class UpdateUserRequest(BaseModel):
    email: Optional[EmailStr] = None
    role: Optional[Role] = None
    party_id: Optional[int] = None
    password: Optional[str] = Field(default=None, min_length=6, max_length=128)
    is_active: Optional[bool] = None


@router.post("/register")
async def register(body: RegisterRequest):
    """Đăng ký user thường (role=user). Validator/admin do admin tạo."""
    if get_user_by_username(body.username):
        raise HTTPException(400, "Username đã tồn tại")
    if get_user_by_email(str(body.email)):
        raise HTTPException(400, "Email đã tồn tại")
    user = create_user(
        username=body.username.strip(),
        email=str(body.email).lower(),
        password_hash=hash_password(body.password),
        role=Role.USER,
    )
    token = create_access_token(str(user.id), {"role": user.role.value})
    pub = to_public(user)
    audit_db.log_audit(
        "auth.register",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role.value,
        target_type="user",
        target_id=str(user.id),
        details={"email": user.email},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": pub.to_dict(),
    }


@router.post("/login")
async def login(body: LoginRequest):
    user = get_user_by_username(body.username.strip())
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Sai username hoặc password")
    if not user.is_active:
        raise HTTPException(403, "Tài khoản đã bị khóa")
    token = create_access_token(
        str(user.id),
        {"role": user.role.value, "party_id": user.party_id},
    )
    audit_db.log_audit(
        "auth.login",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role.value,
        target_type="user",
        target_id=str(user.id),
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": to_public(user).to_dict(),
    }


@router.get("/me")
async def me(user: UserRecord = Depends(get_current_user)):
    return to_public(user).to_dict()


@router.get("/users")
async def api_list_users(
    _: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    users = []
    for u in list_users():
        row = u.to_dict()
        if u.role == Role.VALIDATOR:
            row["has_validation_key"] = vk_db.get_validation_key(u.id) is not None
        users.append(row)
    return {"users": users}


@router.post("/users")
async def api_create_user(
    body: CreateUserRequest,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    if body.role == Role.ADMIN:
        raise HTTPException(400, "Không tạo thêm admin qua API — dùng seed lần đầu")
    if body.role == Role.VALIDATOR and body.party_id is None:
        raise HTTPException(400, "Validator cần party_id")
    if get_user_by_username(body.username):
        raise HTTPException(400, "Username đã tồn tại")
    if get_user_by_email(str(body.email)):
        raise HTTPException(400, "Email đã tồn tại")
    user = create_user(
        username=body.username.strip(),
        email=str(body.email).lower(),
        password_hash=hash_password(body.password),
        role=body.role,
        party_id=body.party_id,
    )
    return {"user": to_public(user).to_dict()}


@router.patch("/users/{user_id}")
async def api_update_user(
    user_id: int,
    body: UpdateUserRequest,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(404, "Không tìm thấy user")
    if target.role == Role.ADMIN:
        raise HTTPException(400, "Không sửa tài khoản admin")
    if body.role == Role.ADMIN:
        raise HTTPException(400, "Không gán role admin")
    if body.role == Role.VALIDATOR and body.party_id is None and target.party_id is None:
        raise HTTPException(400, "Validator cần party_id")
    if body.email:
        other = get_user_by_email(str(body.email).lower())
        if other and other.id != user_id:
            raise HTTPException(400, "Email đã được dùng")
    try:
        updated = update_user(
            user_id,
            email=str(body.email).lower() if body.email else None,
            role=body.role,
            party_id=body.party_id,
            password_hash=hash_password(body.password) if body.password else None,
            is_active=body.is_active,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    assert updated
    audit_db.log_audit(
        "user.updated",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="user",
        target_id=str(user_id),
        details={"username": updated.username},
    )
    return {"user": to_public(updated).to_dict()}


@router.delete("/users/{user_id}")
async def api_delete_user(
    user_id: int,
    admin: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    if user_id == admin.id:
        raise HTTPException(400, "Không xóa chính mình")
    target = get_user_by_id(user_id)
    if not target:
        raise HTTPException(404, "Không tìm thấy user")
    if target.role == Role.ADMIN:
        raise HTTPException(400, "Không xóa admin")
    if not deactivate_user(user_id):
        raise HTTPException(400, "Không thể xóa user")
    audit_db.log_audit(
        "user.deactivated",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role.value,
        target_type="user",
        target_id=str(user_id),
        details={"username": target.username},
    )
    return {"ok": True}


@router.post("/assign-party-key")
async def api_assign_party_key(
    body: AssignPartyKeyRequest,
    _: UserRecord = Depends(require_permission(Permission.ASSIGN_PARTY_KEY)),
):
    update_validator_party_key(body.user_id, body.party_id, body.party_key_json)
    return {"ok": True, "user_id": body.user_id, "party_id": body.party_id}
