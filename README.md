# FastAPI + Keycloak JWT (offline verification) — Template Repo

This repository is a ready-to-run FastAPI backend template that **protects endpoints by verifying Keycloak-issued JWT access tokens offline** using:
- OIDC discovery (`/.well-known/openid-configuration`)
- JWKS (`jwks_uri` from the discovery document)
- Local caching + automatic refresh on key rotation (kid not found)

**Important**: this template follows the recommended architecture where **login/registration/reset password/email verification stay on Keycloak UI** (Authorization Code + PKCE on the frontend). The backend **does not implement** `/login` or `/register`.

## What you get (endpoints)

Minimal recommended endpoints:
- `GET /health` — healthcheck (public)
- `GET /api/me` — protected: returns token claims (useful in dev; be careful in prod)
- `GET /api/protected/ping` — protected: sample business endpoint

Optional (debug/ops):
- `GET /oidc/discovery` — returns cached discovery document (**only if** `DEBUG_OIDC_ENDPOINTS=true`)
- `GET /oidc/jwks` — returns cached JWKS (**only if** `DEBUG_OIDC_ENDPOINTS=true`)

## Project layout

```
fastapi-keycloak-jwt-template/
├── app/
│   ├── main.py
│   ├── api/
│   │   └── routes.py
│   └── core/
│       ├── config.py
│       ├── jwks.py
│       └── security.py
├── docs/
│   ├── ARCHITECTURE.md
│   ├── KEYCLOAK_SETUP.md
│   ├── TROUBLESHOOTING.md
│   └── SECURITY_CHECKLIST.md
├── .env.example
└── requirements.txt
```

## Quick start

### 1) Create a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
```

### 2) Install dependencies

```bash
pip install -r requirements.txt
```

### 3) Configure `.env`

```bash
cp .env.example .env
```

Edit `.env` and set at least:

- `KEYCLOAK_ISSUER` (**required**) — must match the token `iss` exactly.
- `KEYCLOAK_EXPECTED_AUDIENCE` (**recommended**) — only if your tokens include the correct audience.
- `KEYCLOAK_CLIENT_ID` — used when extracting client roles from `resource_access`.

### 4) Run the API

```bash
uvicorn app.main:app --reload
```

Open:
- `http://127.0.0.1:8000/health`
- `http://127.0.0.1:8000/docs`

## How to call protected endpoints

Send a request with a Bearer access token:

```bash
curl -H "Authorization: Bearer <ACCESS_TOKEN>" http://127.0.0.1:8000/api/me
```

If your frontend uses Authorization Code + PKCE with Keycloak, it will receive the `access_token` after login and use it to call the backend.

## Roles & scopes (authorization)

Keycloak usually provides roles in:
- `realm_access.roles` (realm roles)
- `resource_access.<client_id>.roles` (client roles)

Scopes are typically in:
- `scope` claim as a space-separated string

This template provides:
- `require_roles([...])`
- `require_scopes([...])`

See: `app/core/security.py`.

## Production notes (do not skip)

- Use HTTPS end-to-end.
- Verify `iss` **and** (recommended) `aud`.
- Cache JWKS and refresh on key rotation.
- Never log full tokens in production.
- Apply authorization checks (roles/scopes) on critical endpoints.

See the documentation in `docs/`.

## License

MIT-style permissive template (you can adopt it internally).
