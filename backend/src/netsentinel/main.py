"""FastAPI application entrypoint for NetSentinel AI."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
import time
from collections import defaultdict

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from netsentinel.api.auth_routes import router as auth_router
from netsentinel.api.dataset_routes import router as dataset_router
from netsentinel.api.soc_routes import router as soc_router
from netsentinel.core.config import get_settings
from netsentinel.core.errors import register_exception_handlers
from netsentinel.core.security import hash_password
from netsentinel.core.telemetry import configure_logging, init_opentelemetry
from netsentinel.db.models import Organization, OrganizationMember, User
from netsentinel.db.session import SessionLocal, init_db
from netsentinel.rag.retriever import seed_default_security_knowledge


def _bootstrap_dev_data() -> None:
    """Optionally provision a development admin and seed RAG docs."""
    settings = get_settings()
    with SessionLocal() as db:
        if settings.dev_admin_email and settings.dev_admin_password:
            org = (
                db.query(Organization)
                .filter(Organization.slug == "netsentinel-soc")
                .first()
            )
            if org is None:
                org = Organization(name="NetSentinel SOC", slug="netsentinel-soc")
                db.add(org)
                db.flush()
            admin = (
                db.query(User)
                .filter(User.email == settings.dev_admin_email.lower())
                .first()
            )
            if admin is None:
                admin = User(
                    email=settings.dev_admin_email.lower(),
                    password_hash=hash_password(settings.dev_admin_password),
                    full_name="SOC Administrator",
                    is_super_admin=False,
                )
                db.add(admin)
                db.flush()
            membership = (
                db.query(OrganizationMember)
                .filter(
                    OrganizationMember.organization_id == org.id,
                    OrganizationMember.user_id == admin.id,
                )
                .first()
            )
            if membership is None:
                db.add(
                    OrganizationMember(
                        organization_id=org.id,
                        user_id=admin.id,
                        role="org_admin",
                    )
                )
            db.commit()
        seed_default_security_knowledge(db)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    init_db()
    if get_settings().app_env == "development":
        _bootstrap_dev_data()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Intelligent Network Threat Detection and Autonomous Security Investigation Platform",
        lifespan=lifespan,
    )

    allowed_origins = [
        origin.strip()
        for origin in settings.cors_allowed_origins.split(",")
        if origin.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins or ["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    _rate_buckets: dict[str, list[float]] = defaultdict(list)

    @app.middleware("http")
    async def rate_limit(request: Request, call_next):
        now = time.monotonic()
        key = request.headers.get("X-Forwarded-For", request.client.host if request.client else "unknown").split(",")[0].strip()
        window = [ts for ts in _rate_buckets[key] if now - ts < 60]
        window.append(now)
        _rate_buckets[key] = window
        if len(window) > settings.rate_limit_requests_per_minute:
            from fastapi.responses import JSONResponse

            return JSONResponse(
                status_code=429,
                content={"error": {"code": "RATE_LIMITED", "message": "Too many requests"}},
            )
        return await call_next(request)

    @app.middleware("http")
    async def attach_request_id(request: Request, call_next):
        request.state.request_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        return response

    register_exception_handlers(app)
    init_opentelemetry(app)

    app.include_router(auth_router, prefix=settings.api_prefix)
    app.include_router(dataset_router, prefix=settings.api_prefix)
    app.include_router(soc_router, prefix=settings.api_prefix)

    @app.get("/health/live", tags=["Health"])
    def health_live():
        return {"status": "ok"}

    @app.get("/health/ready", tags=["Health"])
    def health_ready():
        return {"status": "ready", "env": settings.app_env}

    return app


app = create_app()
