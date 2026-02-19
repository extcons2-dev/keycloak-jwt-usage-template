# Security checklist (quick)

- [ ] Use **HTTPS** end-to-end (Keycloak and API).
- [ ] Validate **issuer** (`iss`) (this template does).
- [ ] Validate **audience** (`aud`) in production (recommended): set `KEYCLOAK_EXPECTED_AUDIENCE`.
- [ ] Cache JWKS and handle **key rotation** (this template refreshes on `kid` not found).
- [ ] Never log full tokens in production.
- [ ] Apply authorization checks (roles/scopes) on sensitive endpoints.
- [ ] Keep dependencies updated and pin versions in production builds.
