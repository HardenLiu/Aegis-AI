import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.api.v1.router import api_router
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.core.logging import configure_logging
from app.core.security import hash_password
from app.models.user import User
from app.scanners.plugin_base import load_plugins
from app.scanners.tools import load_tools


def create_app() -> FastAPI:
    configure_logging(logging.DEBUG if settings.DEBUG else logging.INFO)
    load_plugins()
    load_tools()

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="AI 驱动的自动化资产发现、主动漏洞检测与报告管理平台",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.on_event("startup")
    def startup() -> None:
        # Auto-initialize schema for developer convenience (production uses Alembic).
        Base.metadata.create_all(bind=engine)
        _bootstrap_admin()

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "app": settings.APP_NAME, "version": settings.APP_VERSION}

    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    return app


def _bootstrap_admin() -> None:
    db = SessionLocal()
    try:
        if db.scalar(select(User).limit(1)) is None:
            db.add(User(
                username=settings.FIRST_ADMIN_USERNAME,
                email=settings.FIRST_ADMIN_EMAIL,
                hashed_password=hash_password(settings.FIRST_ADMIN_PASSWORD),
                full_name="Administrator",
                role="admin",
            ))
            db.commit()
            logging.getLogger(__name__).info("bootstrap admin created: %s", settings.FIRST_ADMIN_USERNAME)
    finally:
        db.close()


app = create_app()
