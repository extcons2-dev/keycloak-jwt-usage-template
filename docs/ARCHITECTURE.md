# Architecture (recommended)

**Goal**: protect FastAPI endpoints by verifying Keycloak-issued **JWT access tokens** offline.

## Components

- **Frontend (Flutter/SPA)**: performs **Authorization Code + PKCE** against Keycloak, receives tokens.
- **Keycloak**: provides login/registration/reset password/email verification via its UI.
- **Backend (FastAPI)**: validates access token JWT offline and serves protected endpoints.

## Key idea: no login endpoints in the backend

In this model, the backend **does not** expose `/login` or `/register`.  
Authentication happens entirely in Keycloak, and the backend performs **token validation + authorization**.

## Backend ↔ Keycloak "integration" means

The backend needs Keycloak metadata to validate JWT signatures:

- **Discovery**: `/realms/<realm>/.well-known/openid-configuration`
- **JWKS**: `jwks_uri` retrieved from discovery

The backend **does not** need to call Keycloak on every request because verification is offline.  
Keycloak is contacted only to (re)load discovery/JWKS when caches expire or keys rotate.

## Token validation steps implemented in this repo

1. Read Bearer token from `Authorization` header.
2. Read `kid` from the JWT header.
3. Load cached JWKS and pick the correct key by `kid`.
4. Verify: signature (RS256), issuer (`iss`), expiry (`exp`), not-before (`nbf`).
5. Verify audience (`aud`) if configured.
6. Extract roles/scopes for authorization decisions.

See implementation:
- `app/core/jwks.py` — discovery/JWKS fetch + cache + key rotation refresh
- `app/core/security.py` — JWT dependency + role/scope helpers
