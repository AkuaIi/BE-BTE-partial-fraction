from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.auth.security import safe_decode

PUBLIC_EXACT = {
    "/",
    "/login",
    "/app",
    "/api/info",
    "/api/auth/login",
    "/api/auth/register",
    "/favicon.ico",
    "/docs",
    "/openapi.json",
    "/redoc",
}

PUBLIC_PREFIXES = (
    "/static/",
)


class JWTAuthMiddleware(BaseHTTPMiddleware):
    """Ghi nhận user từ JWT; các route dùng Depends để enforce RBAC."""

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        request.state.user_id = None
        request.state.user_role = None

        if path in PUBLIC_EXACT or any(path.startswith(p) for p in PUBLIC_PREFIXES):
            return await call_next(request)

        if not path.startswith("/api/"):
            return await call_next(request)

        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth.split(" ", 1)[1].strip()
            payload = safe_decode(token)
            if payload and payload.get("sub"):
                try:
                    request.state.user_id = int(payload["sub"])
                    request.state.user_role = payload.get("role")
                except (TypeError, ValueError):
                    pass

        # Auth routes xử lý riêng; crypto API bắt buộc Depends(get_current_user)
        if path.startswith("/api/auth/"):
            return await call_next(request)

        if request.state.user_id is None:
            return JSONResponse(
                status_code=401,
                content={"detail": "Chưa đăng nhập — gửi header Authorization: Bearer <token>"},
            )

        return await call_next(request)
