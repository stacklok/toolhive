# Auth brief

Read this before assessing a PR that touches authentication, authorization,
tokens, or Cedar policies. You are deciding whether an existing auth
configuration stops working or starts allowing something different after the
upgrade.

## What counts as breaking

- A previously accepted token, issuer, audience, or claim is now rejected, or
  a rejected one is now accepted.
- Config fields for OIDC, token exchange (RFC 8693), DCR, or the embedded
  authorization server were renamed, removed, or changed default.
- Cedar policy evaluation changed: entity shapes, attribute names, or the
  default decision.
- Client registration changed order or method (pre-registered, Client ID
  Metadata Documents, DCR), so an existing client re-registers or fails.
- Redirect URIs, scopes, or PKCE requirements changed.

Check RFC details with WebFetch when the verdict depends on them (RFC 6749,
7636, 8693, 8707, 9728, OIDC Core, and the MCP authorization page of the
current spec).

## Where to look

- `pkg/auth/` (middleware, token validation, discovery, remote auth)
- `pkg/authserver/` (embedded authorization server)
- `pkg/authz/` (Cedar)
- `pkg/oauthproto/` (token exchange)

Read the diff and the affected files; don't rely on the PR description alone.

## Verdict

Return Breaking, Deprecation, or Not breaking. For Breaking, name which
configurations are affected, what now fails or is newly allowed, and the
migration steps.
