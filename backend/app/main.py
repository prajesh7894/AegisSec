import logging
import os

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.routers import auth, dashboard, logs, profile, reports, scans, users, targets as targets_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.core.rate_limit import InMemoryRateLimitMiddleware
import app.models  # noqa: F401 - ensure all models register before create_all
from app.db.session import Base, SessionLocal, engine, ensure_schema_columns
from app.services.seed_service import seed_demo_workspace_if_needed

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    configure_logging()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns(engine)
    if "PYTEST_CURRENT_TEST" not in os.environ:
        seed_demo_workspace_if_needed(SessionLocal)

    if settings.environment == "production" and settings.jwt_secret_key == "change-me-in-production":
        logger.warning("Running in production with the default jwt_secret_key; set JWT_SECRET_KEY in environment.")

    app = FastAPI(
        title="AegisSec API",
        description="Authorized security assessment operations platform.",
        version="0.3.0",
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.url.path.startswith("/api/auth"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(InMemoryRateLimitMiddleware)

    app.include_router(auth.router, prefix="/api/auth", tags=["auth"])
    app.include_router(users.router, prefix="/api/users", tags=["users"])
    app.include_router(targets_router.router, prefix="/api/targets", tags=["targets"])
    app.include_router(scans.router, prefix="/api/scans", tags=["scans"])
    app.include_router(reports.router, prefix="/api/reports", tags=["reports"])
    app.include_router(dashboard.router, prefix="/api/dashboard", tags=["dashboard"])
    app.include_router(profile.router, prefix="/api/profile", tags=["profile"])
    app.include_router(logs.router, prefix="/api/logs", tags=["logs"])

    @app.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "aegissec-api"}

    @app.get("/", tags=["health"])
    def root() -> dict[str, str]:
        return {"message": "AegisSec API is live!"}

    return app


app = create_app()
