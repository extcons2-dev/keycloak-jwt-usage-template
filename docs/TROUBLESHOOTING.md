# Troubleshooting

## 401 Invalid token

Common causes:
- **Issuer mismatch**: `KEYCLOAK_ISSUER` differs from token `iss`.
- **kid not found**: Key rotation happened; JWKS cache is stale.
  - This template refreshes JWKS once automatically when a `kid` isn't found.
- **Token expired**: `exp` in the past.
- **Clock skew**: server time differs.
  - Increase `CLOCK_SKEW_LEEWAY_SECONDS` slightly (default 30s) if needed.

## 403 Missing roles/scopes

- Token does not contain required roles/scopes.
- You are reading roles from the wrong place:
  - realm roles: `realm_access.roles`
  - client roles: `resource_access.<client_id>.roles` (set `KEYCLOAK_CLIENT_ID`)
- Your Keycloak client scope/mapper configuration may not be adding the expected claims.

## Audience mismatch

- Token does not include your API audience in `aud`.
- Fix by adding an audience mapper/client scope in Keycloak.
- Then set `KEYCLOAK_EXPECTED_AUDIENCE` in `.env`.

## Issuer mismatch behind reverse proxy

- Configure Keycloak hostname / frontend URL so tokens contain the public issuer.
- Ensure reverse proxy forwards correct headers (Host, X-Forwarded-Proto) as required.
