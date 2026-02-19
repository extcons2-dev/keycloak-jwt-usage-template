# Keycloak setup notes (for this template)

This template only needs Keycloak to issue **JWT access tokens** (default RS256) and expose **JWKS**.

## 1) Issuer correctness (critical)

Your backend validates the `iss` claim strictly.

- Set `.env -> KEYCLOAK_ISSUER` to **exactly** the issuer present in the token.
- If you are behind a reverse proxy / ingress, ensure Keycloak hostname settings are correct
  (otherwise tokens may contain an internal issuer and backend validation fails).

## 2) Audience (recommended in production)

In production you should verify the `aud` claim, so your API accepts only tokens intended for it.

- Set `.env -> KEYCLOAK_EXPECTED_AUDIENCE` (e.g. `my-api`).
- Ensure the access token includes that audience.

### How to include your API audience (common patterns)

There are multiple ways depending on your Keycloak version and client configuration:

- **Dedicated API client** (confidential or bearer-only) and configure audience / client scope mapper.
- **Audience mapper**: add a mapper that adds your API client id to `aud`.
- **Client scope**: attach a scope that ensures correct `aud`.

The exact UI screens can vary across Keycloak versions; the important point is:
> the access token must contain `aud` including your expected audience.

## 3) Roles

Keycloak can place roles in:
- `realm_access.roles` (realm roles)
- `resource_access.<client_id>.roles` (client roles)

If you rely on client roles, configure `.env -> KEYCLOAK_CLIENT_ID` to match the client id in `resource_access`.

## 4) Scopes

Scopes are typically present in the `scope` claim (space-separated).

If you want to require scopes, ensure your token includes them (client scopes / protocol mappers).

## 5) No userinfo/introspection required

This repo validates JWTs offline.  
Call `/userinfo` only if you need extra live user details, and `/introspect` only for opaque tokens.
