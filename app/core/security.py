"""Security utilities: JWT verification + role/scope authorization helpers."""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, Optional, Set

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import settings
from app.core.jwks import provider

bearer = HTTPBearer(auto_error=False)


def _unauthorized(detail: str = "Unauthorized") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def verify_jwt(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
) -> Dict[str, Any]:
    """FastAPI dependency to validate a Bearer JWT access token.

    Validations performed:
    - signature (RS256)
    - issuer (`iss`)
    - expiry (`exp`) and not-before (`nbf`) as handled by the library
    - audience (`aud`) if `KEYCLOAK_EXPECTED_AUDIENCE` is configured

    Returns:
        Decoded token payload (claims) as dict.

    Raises:
        401 if missing/invalid token.
    """
    if creds is None or not creds.credentials:
        raise _unauthorized("Missing Bearer token")

    token = creds.credentials

    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise _unauthorized("Invalid token header")

    kid = header.get("kid")
    if not kid:
        raise _unauthorized("Invalid token header: missing 'kid'")

    public_key = await provider.find_public_key_by_kid(kid)

    verify_aud = settings.expected_audience is not None

    try:
        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            issuer=settings.keycloak_issuer,
            audience=settings.expected_audience,
            options={"verify_aud": verify_aud},
            leeway=settings.clock_skew_leeway_seconds,
        )
    except jwt.ExpiredSignatureError:
        raise _unauthorized("Token expired")
    except jwt.InvalidIssuerError:
        raise _unauthorized("Issuer mismatch")
    except jwt.InvalidAudienceError:
        raise _unauthorized("Audience mismatch")
    except jwt.ImmatureSignatureError:
        raise _unauthorized("Token not yet valid (nbf in the future)")
    except jwt.InvalidTokenError:
        raise _unauthorized("Invalid token")

    return payload


def get_scopes(payload: Dict[str, Any]) -> Set[str]:
    """Return OIDC scopes from the token payload.

    Keycloak typically uses the `scope` claim (space-separated string).
    """
    scope_str = payload.get("scope") or ""
    if not isinstance(scope_str, str):
        return set()
    return {s for s in scope_str.split() if s.strip()}


def get_realm_roles(payload: Dict[str, Any]) -> Set[str]:
    """Return realm roles from `realm_access.roles`."""
    realm_access = payload.get("realm_access") or {}
    roles = realm_access.get("roles") or []
    if not isinstance(roles, list):
        return set()
    return {r for r in roles if isinstance(r, str)}


def get_client_roles(payload: Dict[str, Any], client_id: str) -> Set[str]:
    """Return client roles from `resource_access.<client_id>.roles`."""
    resource_access = payload.get("resource_access") or {}
    client = resource_access.get(client_id) or {}
    roles = client.get("roles") or []
    if not isinstance(roles, list):
        return set()
    return {r for r in roles if isinstance(r, str)}


def require_scopes(required: Iterable[str], *, any_of: bool = False) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Dependency factory: require one or more scopes.

    Args:
        required: scopes to require.
        any_of: if True, allow any one of them; otherwise require all.

    Usage:
        @router.get(..., dependencies=[Depends(require_scopes(["read:foo"]))])
    """
    required_set = {s for s in required if s}

    async def _dep(payload: Dict[str, Any] = Depends(verify_jwt)) -> Dict[str, Any]:
        scopes = get_scopes(payload)
        ok = bool(required_set & scopes) if any_of else required_set.issubset(scopes)
        if not ok:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing required scopes")
        return payload

    return _dep


def require_roles(
    required: Iterable[str],
    *,
    any_of: bool = False,
    realm_roles: bool = True,
    client_roles: bool = True,
    client_id: Optional[str] = None,
) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Dependency factory: require one or more roles.

    It can check:
    - realm roles (`realm_access.roles`)
    - client roles (`resource_access.<client_id>.roles`)

    Args:
        required: roles to require
        any_of: if True, allow any one role; otherwise require all
        realm_roles: check realm roles
        client_roles: check client roles
        client_id: which client to read client roles from; defaults to KEYCLOAK_CLIENT_ID

    Usage:
        @router.get(..., dependencies=[Depends(require_roles(["admin"]))])
    """
    required_set = {r for r in required if r}
    cid = client_id or settings.keycloak_client_id

    async def _dep(payload: Dict[str, Any] = Depends(verify_jwt)) -> Dict[str, Any]:
        roles: Set[str] = set()
        if realm_roles:
            roles |= get_realm_roles(payload)
        if client_roles and cid:
            roles |= get_client_roles(payload, cid)

        ok = bool(required_set & roles) if any_of else required_set.issubset(roles)
        if not ok:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing required roles")
        return payload

    return _dep
