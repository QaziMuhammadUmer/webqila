"""WebQila FastAPI application entrypoint."""

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.v1.admin_router import admin_router
from backend.app.api.v1.router import router as v1_router
from backend.app.core.config import get_settings
from backend.app.core.security import validate_jwt_secret_for_env


def create_app() -> FastAPI:
    settings = get_settings()
    if settings.is_production:
        validate_jwt_secret_for_env(settings.jwt_secret_key, is_production=True)
        if settings.is_sqlite:
            raise RuntimeError("SQLite is prohibited in production. Use OCI MySQL HeatWave.")
        if not settings.db_ssl_ca:
            raise RuntimeError("WEBQILA_DB_SSL_CA must be configured for TLS connections in production.")

    app = FastAPI(
        title="WebQila API",
        description="WebQila — Your Website. Your Fortress. Your Protection. Web Application Security Assessment Platform.",
        version="1.0.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    api_prefix = "/" + settings.api_prefix.strip("/") if settings.api_prefix.strip("/") else "/api/v1"
    app.include_router(v1_router, prefix=api_prefix)
    app.include_router(admin_router, prefix=f"{api_prefix}/admin")
    return app


app = create_app()
