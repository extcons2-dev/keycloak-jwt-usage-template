"""OIDC discovery + JWKS fetching with in-memory cache.

Why this module exists:
- The backend validates JWT access tokens **offline**. To verify signatures it needs
  Keycloak public keys (JWKS).
- Keys can rotate. When a token header contains an unknown `kid`, we refresh the JWKS once.

Implementation notes:
- Cache discovery document and JWKS with independent TTLs.
- Use a single async lock to avoid multiple concurrent refreshes.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

import httpx
import jwt
from fastapi import HTTPException, status

from app.core.config import settings


@dataclass
class _CacheEntry:
    value: Any
    fetched_at: float


class OIDCProvider:
    """Fetches and caches OIDC discovery and JWKS for a given issuer."""

    def __init__(self, issuer: str) -> None:
        self.issuer = issuer.rstrip("/")
        self._discovery: Optional[_CacheEntry] = None
        self._jwks: Optional[_CacheEntry] = None
        self._kid_to_key: Dict[str, Any] = {}  # kid -> cryptography public key
        self._lock = httpx.AsyncClient  # placeholder for type hints

    async def _get_lock(self):
        # Lazy import to avoid dependency on anyio directly.
        import anyio
        if not hasattr(self, "__anyio_lock"):
            self.__anyio_lock = anyio.Lock()
        return self.__anyio_lock

    def _is_fresh(self, entry: Optional[_CacheEntry], ttl_seconds: int) -> bool:
        if entry is None:
            return False
        return (time.time() - entry.fetched_at) < ttl_seconds

    async def get_discovery(self, force_refresh: bool = False) -> Dict[str, Any]:
        """Return cached discovery document, refreshing if needed."""
        if not force_refresh and self._is_fresh(self._discovery, settings.discovery_cache_ttl_seconds):
            return self._discovery.value

        lock = await self._get_lock()
        async with lock:
            if not force_refresh and self._is_fresh(self._discovery, settings.discovery_cache_ttl_seconds):
                return self._discovery.value

            url = f"{self.issuer}/.well-known/openid-configuration"
            timeout = httpx.Timeout(settings.http_timeout_seconds)
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.get(url)
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"Unable to load OIDC discovery from {url} (status={resp.status_code}).",
                )
            discovery = resp.json()
            self._discovery = _CacheEntry(discovery, time.time())
            return discovery

    async def get_jwks(self, force_refresh: bool = False) -> Dict[str, Any]:
        """Return cached JWKS, refreshing if needed.

        Also builds an in-memory mapping kid -> public key object for fast lookup.
        """
        if not force_refresh and self._is_fresh(self._jwks, settings.jwks_cache_ttl_seconds):
            return self._jwks.value

        lock = await self._get_lock()
        async with lock:
            if not force_refresh and self._is_fresh(self._jwks, settings.jwks_cache_ttl_seconds):
                return self._jwks.value

            discovery = await self.get_discovery(force_refresh=False)
            jwks_uri = discovery.get("jwks_uri")
            if not jwks_uri:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="OIDC discovery document missing 'jwks_uri'.",
                )

            timeout = httpx.Timeout(settings.http_timeout_seconds)
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.get(jwks_uri)
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"Unable to load JWKS from {jwks_uri} (status={resp.status_code}).",
                )

            jwks = resp.json()
            keys = jwks.get("keys", [])
            # Rebuild kid->key mapping on each refresh.
            kid_to_key: Dict[str, Any] = {}
            for jwk_dict in keys:
                kid = jwk_dict.get("kid")
                if not kid:
                    continue
                try:
                    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk_dict))
                    kid_to_key[kid] = public_key
                except Exception:
                    # Skip invalid keys rather than failing completely.
                    continue

            self._kid_to_key = kid_to_key
            self._jwks = _CacheEntry(jwks, time.time())
            return jwks

    async def find_public_key_by_kid(self, kid: str) -> Any:
        """Find the public key for a given `kid`.

        If not found in cache, refresh JWKS once (key rotation handling).
        """
        # Ensure JWKS is loaded at least once.
        if self._jwks is None:
            await self.get_jwks(force_refresh=False)

        key = self._kid_to_key.get(kid)
        if key is not None:
            return key

        # Refresh JWKS once (rotation case), then try again.
        await self.get_jwks(force_refresh=True)
        key = self._kid_to_key.get(kid)
        if key is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token: unknown 'kid' (signing key not found).",
            )
        return key

    async def get_cached_discovery(self) -> Optional[Dict[str, Any]]:
        if self._discovery is None:
            return None
        return self._discovery.value

    async def get_cached_jwks(self) -> Optional[Dict[str, Any]]:
        if self._jwks is None:
            return None
        return self._jwks.value


provider = OIDCProvider(settings.keycloak_issuer)
"""Singleton OIDC provider used by security dependencies."""
