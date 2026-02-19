"""API routes.

Endpoints included:
- GET /health (public)
- GET /api/me (protected) -> returns token claims
- GET /api/protected/ping (protected) -> demo endpoint

Optional debug endpoints:
- GET /oidc/discovery (if DEBUG_OIDC_ENDPOINTS=true)
- GET /oidc/jwks (if DEBUG_OIDC_ENDPOINTS=true)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import settings
from app.core.jwks import provider
from app.core.security import (
    get_client_roles,
    get_realm_roles,
    get_scopes,
    require_roles,
    require_scopes,
    verify_jwt,
)

router = APIRouter()


@router.get("/health", tags=["ops"])
async def health() -> Dict[str, str]:
    return {"status": "ok"}


@router.get("/api/me", tags=["auth"])
async def me(payload: Dict[str, Any] = Depends(verify_jwt)) -> Dict[str, Any]:
    """Return token claims (useful for debugging).

    In production you may want to return only a subset of claims.
    """
    return {
        "sub": payload.get("sub"),
        "preferred_username": payload.get("preferred_username"),
        "email": payload.get("email"),
        "exp": payload.get("exp"),
        "iss": payload.get("iss"),
        "aud": payload.get("aud"),
        "scopes": sorted(get_scopes(payload)),
        "realm_roles": sorted(get_realm_roles(payload)),
        "client_roles": sorted(get_client_roles(payload, settings.keycloak_client_id)) if settings.keycloak_client_id else [],
        "claims": payload,  # Full payload for debugging; remove/limit in production.
    }


@router.get("/api/protected/ping", tags=["demo"])
async def protected_ping(payload: Dict[str, Any] = Depends(verify_jwt)) -> Dict[str, Any]:
    return {"pong": True, "subject": payload.get("sub")}


# Examples of fine-grained authorization:
@router.get(
    "/api/admin/only",
    tags=["demo"],
    dependencies=[Depends(require_roles(["admin"]))],
)
async def admin_only() -> Dict[str, Any]:
    return {"ok": True, "message": "You have the 'admin' role."}


@router.get(
    "/api/scoped/read",
    tags=["demo"],
    dependencies=[Depends(require_scopes(["read"]))],
)
async def scoped_read() -> Dict[str, Any]:
    return {"ok": True, "message": "You have the 'read' scope."}


def _debug_guard() -> None:
    if not settings.debug_oidc_endpoints:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")


@router.get("/oidc/discovery", tags=["debug"], include_in_schema=False)
async def oidc_discovery() -> Dict[str, Any]:
    _debug_guard()
    cached = await provider.get_cached_discovery()
    if cached is not None:
        return {"cached": True, "discovery": cached}
    # Trigger a fetch so users can see what the backend uses.
    discovery = await provider.get_discovery(force_refresh=True)
    return {"cached": False, "discovery": discovery}


@router.get("/oidc/jwks", tags=["debug"], include_in_schema=False)
async def oidc_jwks() -> Dict[str, Any]:
    _debug_guard()
    cached = await provider.get_cached_jwks()
    if cached is not None:
        return {"cached": True, "jwks": cached}
    jwks = await provider.get_jwks(force_refresh=True)
    return {"cached": False, "jwks": jwks}
