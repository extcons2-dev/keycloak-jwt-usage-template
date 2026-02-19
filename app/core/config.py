"""Application configuration.

The template uses environment variables (optionally via a `.env` file).
Keep secrets out of the repository; commit only `.env.example`.

Notes:
- `KEYCLOAK_ISSUER` MUST exactly match the `iss` claim present in access tokens.
- `KEYCLOAK_EXPECTED_AUDIENCE` is recommended in production.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import List, Optional

from dotenv import load_dotenv

# Load `.env` if present. In containers/CI you can rely on env vars directly.
load_dotenv()


def _get_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "y", "on"}


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _get_list_csv(name: str) -> List[str]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return []
    return [x.strip() for x in raw.split(",") if x.strip()]


@dataclass(frozen=True)
class Settings:
    # Keycloak / OIDC
    keycloak_issuer: str = os.getenv("KEYCLOAK_ISSUER", "").strip()
    expected_audience: Optional[str] = os.getenv("KEYCLOAK_EXPECTED_AUDIENCE", "").strip() or None
    keycloak_client_id: str = os.getenv("KEYCLOAK_CLIENT_ID", "").strip()

    # Caching
    discovery_cache_ttl_seconds: int = _get_int("DISCOVERY_CACHE_TTL_SECONDS", 3600)
    jwks_cache_ttl_seconds: int = _get_int("JWKS_CACHE_TTL_SECONDS", 3600)

    # JWT validation tuning
    clock_skew_leeway_seconds: int = _get_int("CLOCK_SKEW_LEEWAY_SECONDS", 30)

    # HTTP
    http_timeout_seconds: int = _get_int("HTTP_TIMEOUT_SECONDS", 5)

    # Debug endpoints
    debug_oidc_endpoints: bool = _get_bool("DEBUG_OIDC_ENDPOINTS", False)

    # CORS
    cors_allow_origins: List[str] = _get_list_csv("CORS_ALLOW_ORIGINS")

    def validate(self) -> None:
        """Validate critical settings early to fail-fast on misconfiguration."""
        if not self.keycloak_issuer:
            raise RuntimeError(
                "Missing KEYCLOAK_ISSUER. Set it to the exact issuer URL found in the token 'iss' claim."
            )


settings = Settings()
"""Singleton settings instance used across the app."""
