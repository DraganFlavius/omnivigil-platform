# OIDC human login

Deployment-wide OIDC (authorization code + PKCE) maps a verified IdP `email` onto an **existing** OmniVigil user. Admins provision that user (register or insert) before the first SSO login. Unknown emails receive HTTP 403 `oidc_user_not_provisioned`; OmniVigil does not auto-create users or tenants from the IdP. Email+password remains for break-glass / dev. Machine clients keep API keys and never go through OIDC. Leave `OMNIVIGIL_OIDC_ISSUER` unset to 404 `GET /v1/auth/oidc/start` and `/callback`.
