"""FastAPI application entrypoint."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.core.config import settings


def create_app() -> FastAPI:
    settings.validate()

    app = FastAPI(
        title="FastAPI Keycloak JWT Template",
        version="1.0.0",
        description="Protect endpoints by verifying Keycloak JWT access tokens offline via JWKS.",
    )

    if settings.cors_allow_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_allow_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"] ,
        )

    app.include_router(router)

    return app


app = create_app()
"""ASGI application used by Uvicorn/Gunicorn."""
