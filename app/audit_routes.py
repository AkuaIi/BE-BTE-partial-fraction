from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.auth.deps import require_permission
from app.auth.models import UserRecord
from app.auth.rbac import Permission
from app.storage import audit as audit_db
from app.storage.connection import connect

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("/logs")
async def get_audit_logs(
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    _: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    return {"logs": audit_db.list_audit_logs(limit=limit, offset=offset)}


@router.get("/permissions")
async def get_role_permissions(
    _: UserRecord = Depends(require_permission(Permission.MANAGE_USERS)),
):
    with connect() as conn:
        rows = conn.execute(
            "SELECT role, permission FROM role_permissions ORDER BY role, permission"
        ).fetchall()
    grouped: dict[str, list[str]] = {}
    for r in rows:
        grouped.setdefault(r["role"], []).append(r["permission"])
    return {"role_permissions": grouped}
