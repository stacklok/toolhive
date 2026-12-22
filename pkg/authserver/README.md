# ToolHive Auth Server (`pkg/authserver`)

`pkg/authserver` is an embeddable Go OAuth 2.0 authorization server built for
services that sit between AI agents (or MCP clients) and the systems they act
on. Workload identity systems such as SPIFFE answer *who is this agent?*;
`pkg/authserver` answers *what may it do, and for whom?* Based on
[Authelia OAuth2 Provider](https://github.com/authelia/oauth2-provider), it provides the ready-to-use
server that ToolHive's MCP proxy and vMCP run in production, along with the
handlers, grant factories, upstream clients, and storage backends to compose
your own. It also works as a general-purpose embedded OAuth 2.0 server for any
Go service that needs upstream federation or token delegation.

Although it lives in the ToolHive repository, it has no code dependency on MCP
or ToolHive's proxy runtime. Today it still imports several shared utility
packages inside the ToolHive Go module; making it fully self-contained and
eventually extracting it into its own repository is an active goal.

## Common challenges and how `pkg/authserver` helps

### Keep upstream credentials out of agents
Upstream GitHub, Google, or corporate IdP tokens are broad and long-lived;
placing them in an agent exposes them to memory or log leaks, and MCP forbids
passing client tokens through to downstream APIs. `pkg/authserver` keeps
upstream access, refresh, and ID tokens in server-side storage and issues its
own audience-scoped JWTs (1h default, configurable). Your host service reads,
refreshes, and swaps in the upstream credential at the last hop, and a built-in
refresh guard blocks downstream refreshes when the upstream session is dead.
*Without it:* a per-user token vault, refresh coordination, dead-session
detection, and OAuth client wiring per upstream.

### Narrow tokens to a resource—or a single action
Coarse scopes (`repo:write`) rarely match agent plans that emerge at run time.
Every token issued here is audience-bound (RFC 8707), and RFC 9396 Rich
Authorization Requests (RAR) hooks let you validate structured permissions on
token exchange and carry registered, issuer-signed details from an ID-JAG into
the resulting access token (with per-client lifespans down to 2 seconds, and
re-exchange blocked on tokens carrying details). ToolHive's vMCP builds on
these hooks to enforce single-call, single-use MCP tool tokens.
*Without it:* broad scope strings and long-lived tokens valid for any call.

### Preserve both user and agent identity
When an agent replays a user's token, audit logs and policy see only the user.
`pkg/authserver` implements RFC 8693 token exchange keeping the user in `sub`,
the calling client in `client_id`, and the acting party—including nested hops
and verified SPIFFE IDs—in `act`, with delegation consent checks and scope or
audience narrowing. Autonomous workload tokens (`client_credentials`) put the
workload's SPIFFE ID in `sub` with no `act`, keeping autonomous and delegated
actions distinct, and opt-in RFC 9493 `sub_id` carries the user's verified
upstream identity.
*Without it:* a custom delegation token format, chain tracking, and narrowing
rules.

### Cross trust domains without a consent screen per tool
Per-tool consent does not scale across dozens of tools, and enterprise admins
want their IdP to govern cross-app access. `pkg/authserver` supports both sides
of Cross-App Access / ID-JAG (`draft-ietf-oauth-identity-assertion-authz-grant`):
**issuing** short-lived assertions from opt-in non-rotating exchange grants (so
long-running agents can mint short-lived tokens on demand without re-prompting
the user), and **redeeming** trusted issuers' ID-JAGs via RFC 7523 JWT-bearer
with `client_id` binding, single-use `jti`, resource coverage, and subject
bindings.
*Without it:* an assertion issuer, redeemer, trust allowlist, grant store, and
replay cache.

### Authenticate agents without static secrets
Static client secrets and API keys leak through environment variables and logs.
Alongside `private_key_jwt`, `pkg/authserver` implements the `spiffe_jwt` and
`spiffe_x509` client authentication methods from
`draft-ietf-oauth-spiffe-client-auth` (with documented differences) against a
supplied trust bundle, mapping SPIFFE IDs or `/*` patterns to OAuth clients
with explicit scopes and resources. Workload `client_credentials` tokens carry
the SPIFFE ID as `sub` and never outlive the SVID; delegated exchanges bind
`act.sub` to the verified SPIFFE ID so siblings under a wildcard cannot
exchange each other's tokens.
*Without it:* static secret rotation, per-agent client registration, and custom
workload-to-token binding.

### Put an MCP-ready OAuth server in front of your existing IdP
MCP clients expect RFC 8414 discovery, Client ID Metadata Documents (CIMD) or
Dynamic Client Registration (DCR), PKCE S256, and RFC 8707 resource indicators,
which most corporate IdPs do not expose to unregistered clients.
`pkg/authserver` sits in front of one or more upstream OIDC or OAuth 2.0
providers, handling discovery, CIMD, DCR, PKCE, and consent out of the box.
*Without it:* a discovery endpoint, a CIMD fetcher with SSRF guards,
registration storage, and an OIDC relying party for your IdP.

## Capabilities at a glance

- **Ready-to-use server with composable building blocks.** Out of the box you
  get the OAuth and discovery HTTP endpoints, OAuth2 grant wiring, upstream
  OAuth/OIDC clients, consent UI (with optional remembered consent and
  consent-exempt clients), and storage backends. Mount the complete server on an
  existing HTTP router, or wire individual subpackages and extension hooks when
  you need custom behavior.
- **No password database to run.** Interactive sign-in delegates to one or more
  upstream OIDC or OAuth 2.0 providers. For non-interactive workloads, the
  server can also run in **token-only** mode with no upstream IdP configured,
  and supports opt-in RFC 8628 device flow for headless clients.
- **Decorator-friendly storage.** In-memory and Redis backends share a single
  storage interface, so applications can wrap them to add encryption at rest,
  multi-tenant isolation, external directory resolution, or custom admission
  rules without modifying OAuth handlers.

## Quick start

```go
import (
	"context"
	"net/http"
	"os"

	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

func mountAuthServer(ctx context.Context, mux *http.ServeMux) (func() error, error) {
	stor := storage.NewMemoryStorage()

	srv, err := authserver.New(ctx, authserver.Config{
		Issuer:           "https://auth.example.com",
		AllowedAudiences: []string{"https://api.example.com"},
		Upstreams: []authserver.UpstreamConfig{
			{
				Name: "corp",
				Type: authserver.UpstreamProviderTypeOIDC,
				OIDCConfig: &upstream.OIDCConfig{
					CommonOAuthConfig: upstream.CommonOAuthConfig{
						ClientID:     os.Getenv("UPSTREAM_CLIENT_ID"),
						ClientSecret: os.Getenv("UPSTREAM_CLIENT_SECRET"),
						RedirectURI:  "https://auth.example.com/oauth/callback",
						Scopes:       []string{"openid", "profile", "email"},
					},
					Issuer: "https://idp.example.com",
				},
			},
		},
	}, stor)
	if err != nil {
		_ = stor.Close()
		return nil, err
	}

	// Mount OAuth and discovery endpoints explicitly so sibling well-known
	// routes (such as /.well-known/oauth-protected-resource) stay reachable.
	h := srv.Handler()
	mux.Handle("/oauth/", h)
	mux.Handle("/.well-known/oauth-authorization-server", h)
	mux.Handle("/.well-known/oauth-authorization-server/", h)
	mux.Handle("/.well-known/openid-configuration", h)
	mux.Handle("/.well-known/openid-configuration/", h)
	mux.Handle("/.well-known/jwks.json", h)

	// Read and refresh stored upstream tokens in your application middleware:
	//   tokens, err := srv.IDPTokenStorage().GetUpstreamTokens(ctx, sessionID, "corp")
	//   refresher := srv.UpstreamTokenRefresher()

	return func() error {
		err := srv.Close()
		_ = stor.Close()
		return err
	}, nil
}
```

For YAML/JSON-driven deployments that resolve secrets from files or environment
variables, use `runner.NewEmbeddedAuthServer` (or
`runner.NewEmbeddedAuthServerWithStorage`) with an `authserver.RunConfig`.

### Audit events

Set `Config.Auditor` (or pass `runner.WithAuditor` to the embedded server) to
an `authaudit.Auditor`, such as `audit.AuthServerAuditor`, and the server
writes the `auth_server.*` events: the token endpoint's grants
(`auth_server.token.issue`, `.refresh` and `.exchange`, with outcome `success`
when it issues a token, `denied` when it refuses the request, and `error` when
it fails), logins (`auth_server.user.create`,
`auth_server.upstream_login.complete`, `auth_server.auth_code.issue`), the
open endpoints (`auth_server.client.register`,
`auth_server.authorization.request`, `auth_server.consent.decide`,
`auth_server.device_authorization.request`; their successes carry the
anonymous actor with outcome `success`, except a confidential client's
device authorization, which names its service account), device-flow
approval (`auth_server.device_authorization.approve`), upstream token refresh
(`auth_server.upstream_token.refresh`) and the refresh guard's revocations
(`auth_server.grant.revoke`). `docs/middleware.md` describes each. A nil
`Auditor`, the default, writes no events; set it only to a non-nil value,
since a nil pointer held in the interface is not nil. The interface and the
event types live in `pkg/authserver/authaudit`, which imports only
toolhive-core and the standard library, so an embedder can supply its own
implementation.

```go
auditor, err := audit.NewAuthServerAuditor(&audit.Config{LogFile: "/var/log/audit.log"})
if err != nil {
	return nil, err
}
// Close it after the server: the server does not own it.
srv, err := authserver.New(ctx, authserver.Config{ /* ... */ Auditor: auditor }, stor)
```

`NewAuthServerAuditor` takes an `audit.Config` for its event filter, its
component name (`toolhive-authserver` when empty) and its log destination, and
two options:

- `audit.WithLogger` sends the events through your own `*slog.Logger`, such as
  one built with toolhive-core's `audit.HandlerMiddleware`, instead of stdout
  or `LogFile`. A config that also sets `LogFile` is rejected.
- `audit.WithRefusalLimiter` writes refusals and anonymous events through your
  own toolhive-core `audit.RefusalLimiter`, which you close. Without it the
  auditor builds a limiter on its own logger and closes it on `Close`. Every
  anonymous auth server refusal and error shares the limiter's one budget per
  minute, so keep one auditor per process, across rebuilds of the server. An
  open endpoint's anonymous success is not a refusal and does not spend that
  budget; the endpoint's own rate limit bounds it.

To select these events in a log, match the `auth_server.` prefix of the event
`type` rather than the component, which the audit config can change (the vMCP
sets its own). Events carry identifiers only, never a token, code, verifier or
secret. See
"Embedded auth server events" in [docs/middleware.md](../../docs/middleware.md)
for the event shape.

## Architecture and components

### Server entry points and HTTP handlers

Two entry points assemble a complete server:

- [`authserver.New`](server.go) takes a resolved Go [`Config`](config.go) and a
  `storage.Storage`, returning a `Server` whose `Handler()` serves all OAuth
  and discovery routes. Use this when wiring dependencies in Go or plugging in
  Go extension hooks (upstream filtering and factories, custom refresh-grant
  validators, actor-token validators, RAR authorization-details policies, or
  storage decorators).
- [`runner.NewEmbeddedAuthServer`](runner/embeddedauthserver.go) (and
  `NewEmbeddedAuthServerWithStorage`) takes a serializable `RunConfig` whose
  secrets are referenced by file path or environment variable, resolves them at
  startup, and exposes route registration and an optional TLS listener.

To assemble the HTTP surface yourself, construct a `handlers.Handler`
(`pkg/authserver/server/handlers`) and register its `OAuthRoutes` and
`WellKnownRoutes` on a `chi.Router`.

### Storage and upstream credential custody

All protocol state lives behind `storage.Storage`, with two built-in backends:
**Memory** (`storage.NewMemoryStorage`) for development and single-instance
processes, and **Redis** (`storage.NewRedisStorage`) supporting **standalone**,
**Cluster**, and **Sentinel** topologies. Your host process reads and refreshes
stored upstream credentials via `Server.IDPTokenStorage()` and
`Server.UpstreamTokenRefresher()`.

Decorators wrapping a built-in store must expose `Unwrap() storage.Storage`,
and custom backends must implement the optional capability interfaces (such as
`DCRCredentialStore`) for the features they enable. See the
[storage architecture](../../docs/arch/11-auth-server-storage.md) for backend
and lifecycle details.

### Upstream identity providers

Interactive flows support both **OIDC** (discovery, ID token and nonce
validation) and plain **OAuth 2.0** (explicit endpoints, userinfo or
token-response identity extraction), plus optional upstream Dynamic Client
Registration. Multiple upstreams can be chained in order under one user
session, narrowed per user with an optional `UpstreamFilter`. An `oidc`
upstream other than the first can opt out of the startup requirement
(`Required: false`): if its discovery fails, the server starts with a
placeholder that refuses that upstream's leg with
`upstream.ErrUpstreamUnavailable` (`temporarily_unavailable` to the client,
or a skipped leg under `Config.NonFatalSecondaryLegs`), retries discovery in the background, and reports the state through
`OptionalUpstreams`. A built-in consent page supports remembered consent and
pre-authorized consent-exempt clients (pre-registered clients only, not
dynamically registered ones).

By default any failed leg ends the authorization. An embedder can opt in to
skipping a failed leg after the first: through the runner, pass
`runner.WithNonFatalSecondaryLegs()`; when calling `authserver.New` directly, set
`Config.NonFatalSecondaryLegs`. It is not a RunConfig field, so config files, the
CLI and operator CRDs cannot set it. With it on, a failed leg after the first (the
user cancels consent, the IdP errors, the code exchange or identity resolution
fails, or the leg's authorization URL cannot be built) is skipped, logged at WARN
with the provider and failure class, and the authorization code is issued without
it. First-leg failures, `SingleLeg` authorizations, browser-binding or state
failures, and storage failures always stay fatal.

### Keys and tokens

Access tokens are asymmetrically signed JWTs verified offline via
`/.well-known/jwks.json`; authorization codes and refresh tokens are opaque
HMAC-signed tokens. Ephemeral keys and HMAC secrets are auto-generated for
local development, while persistent signing keys and HMAC secrets both support
rotation.

### Package layout

Supporting packages (`storage`, `upstream`, `upstreamfilter`,
`authorizationdetails`) can be imported independently. The grant packages under
`server/` are Authelia OAuth2 grant factories wired through `pkg/authserver/server`, so
you can compose a custom subset of grants on top of `authelia.com/provider/oauth2`,
though they are not framework-agnostic standalone handlers.

| Package | Role |
| --- | --- |
| `pkg/authserver` | Ready-to-use server (`authserver.New`), `Config`, and `RunConfig`. |
| `pkg/authserver/runner` | File/env-driven `EmbeddedAuthServer`, secret resolution, and optional TLS listener. |
| `pkg/authserver/storage` | `Storage` interface, `MemoryStorage`, `RedisStorage`, and built-in decorators (CIMD, SPIFFE, client admission, user-keyed upstream tokens). |
| `pkg/authserver/upstream` | OIDC and OAuth 2.0 upstream provider clients and token refresh. |
| `pkg/authserver/upstreamfilter` | `UpstreamFilter` interface and group-based multi-upstream chain filter. |
| `pkg/authserver/authorizationdetails` | RFC 9396 `authorization_details` parser and policy hook registry. |
| `pkg/authserver/server` | OAuth2 provider wiring, JWT signing (`server/keys`, `server/crypto`), client registration (`server/registration`), and HTTP handlers (`server/handlers`). |
| `pkg/authserver/server/tokenexchange` | OAuth2 grant factories for RFC 8693 token exchange, RFC 7523 JWT-bearer, and ID-JAG issuance/redemption. |
| `pkg/authserver/server/clientcredentials` | OAuth2 grant factory for SPIFFE `client_credentials`. |
| `pkg/authserver/server/deviceflow` | OAuth2 grant factory for RFC 8628 device authorization. |

## How applications use it

- **ToolHive proxy & vMCP:** Embeds the authorization server alongside the MCP
  proxy to issue short-lived JWTs to clients and swap in stored upstream IdP
  credentials when forwarding requests to backends.
- **Multi-tenant connector gateway (Stacklok Enterprise Platform):** Embeds
  `pkg/authserver` over decorated Redis storage to handle multi-tenant sign-in
  and scope each user's authorization flow to their enabled connectors.
- **Agent identity broker (mecatl):** Embeds `pkg/authserver` both to issue
  delegated tokens and ID-JAGs for agents and to custody upstream OAuth
  credentials for protected downstream tools.

## Supported flows and standards

The tables below summarize what the ready-to-use server (`authserver.New`)
implements. References identify implemented features rather than claiming full
spec conformance.

### OAuth 2.0 grants and flows

| Flow | Spec | Status in `pkg/authserver` |
| --- | --- | --- |
| Authorization Code + PKCE (S256) | [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html) | Interactive mode (public and confidential clients; S256 enforced). |
| Refresh Token | [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) | Interactive mode; login refresh tokens rotate. |
| Device Authorization | [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html) | Opt-in; single upstream (multi-upstream fails at verification). |
| Client Credentials | [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) | Opt-in for SPIFFE workloads only (capped at SVID lifetime). |
| Token Exchange | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) | Authenticated clients (delegate, `private_key_jwt` DCR, SPIFFE); self-issued or trusted external subjects; opt-in non-rotating exchange grants. |
| JWT-Bearer Authorization Grant | [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html) | Opt-in per trusted issuer; plain assertions and bound ID-JAG redemption. |
| ID-JAG / Cross-App Access | [Internet-Draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) | Opt-in, partial draft: issuing from exchange grants and redeeming via JWT-bearer (`cnf`/DPoP rejected; see [delegation docs](../../docs/arch/17-token-exchange-delegation.md#bound-id-jag-assertions)). |

Implicit and Resource Owner Password grants are not registered by the
ready-to-use server. Public token introspection, revocation, and userinfo HTTP
endpoints are not exposed.

### Onboarding, metadata, tokens, and client auth

| Capability | Spec | Notes |
| --- | --- | --- |
| Client ID Metadata Documents (CIMD) | [Internet-Draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) | Opt-in, partial draft support for URL-based public clients (favored by MCP). |
| Dynamic Client Registration (DCR) | [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html) | Public by default; confidential and `private_key_jwt` opt-in; unauthenticated and rate-limited. |
| AS Metadata & JWKS | [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html), [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html) | Also serves `/.well-known/openid-configuration` for compatibility (no OIDC ID tokens). |
| Resource Indicators | [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) | Audience binding against `AllowedAudiences` (or ID-JAG target allowlists). |
| JWT Access Tokens | [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html), [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) | Asymmetric JWTs (`typ: JWT` default; Go opt-in to `typ: at+jwt`). |
| Rich Authorization Requests (RAR) | [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html) | Go policy hooks on token exchange, ID-JAG carry-through to access tokens, and built-in exchange-grant details. |
| Subject Identifiers | [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493.html) | Opt-in `sub_id` claim carrying verified upstream OIDC identity on login tokens. |
| `private_key_jwt` Client Auth | [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html) | Configured delegate clients and opt-in token-exchange DCR clients. |
| SPIFFE Workload Client Auth | [Internet-Draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-spiffe-client-auth/) | Opt-in `spiffe_jwt` and `spiffe_x509` (with documented differences) for `client_credentials` and token exchange. |
| Upstream OAuth 2.0 / OIDC Client | [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html), [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | Server acts as the OAuth/OIDC client when federating login to upstream IdPs. |
| Authorization Server Issuer Identification | [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) | With two or more upstreams, the upstream callback checks `iss` against the issuer an OIDC upstream's discovery document names, or an OAuth 2.0 upstream's configured `issuer`. It requires `iss` with a code when the document advertises `authorization_response_iss_parameter_supported` or the OAuth 2.0 upstream has `issuer` set. |

The optional ID-JAG actor validation hook is inspired by the individual draft
[`draft-mcguinness-oauth-actor-profile`](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-actor-profile/).
All Internet-Drafts listed above are works in progress, not RFCs.

## HTTP endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /oauth/authorize` | Start an interactive authorization request. |
| `POST /oauth/consent` | Submit the user consent decision. |
| `GET /oauth/callback`, `GET /oauth/callback/{upstream}` | Handle the upstream IdP callback. Upstreams default to `/oauth/callback`; a redirect URI may name `/oauth/callback/{name}`. With two or more upstreams, a response on another upstream's route, or whose RFC 9207 `iss` names another upstream, is refused with 400, and the server logs a WARN at startup for each upstream whose responses it cannot tell apart from another's (a shared route without `iss`), with the redirect URI to register instead. |
| `GET /oauth/connect?provider=<name>` | Connect one configured upstream provider for whoever signs in at the identity provider. Needs `ConnectEntryPoint` and user-keyed upstream storage; otherwise it answers 404. |
| `POST /oauth/token` | Issue tokens for enabled grants. |
| `POST /oauth/register` | Dynamic client registration. |
| `POST /oauth/device_authorization`, `GET/POST /oauth/device`, `POST /oauth/device/confirm` | Device authorization and browser verification (when enabled). |
| `GET /.well-known/oauth-authorization-server` | OAuth authorization-server metadata (plus path-based issuer variants). |
| `GET /.well-known/openid-configuration` | Discovery metadata alias (plus path-based issuer variants). |
| `GET /.well-known/jwks.json` | Public JWT signing keys. |

A panic in any of these handlers, before it has written a response, returns HTTP 500 with the body `Internal Server Error` and is logged once at ERROR. Each request's context carries a request ID (`audit.RequestIDFromContext` in `github.com/stacklok/toolhive-core/audit`) for audit events: the server mints one, unless the host already put one on the context; a client-sent `X-Request-Id` is not used as that ID, and the ID is not returned in a response header.

`/oauth/connect` is off by default. It is served only when `Config.ConnectEntryPoint` (runner `WithConnectEntryPoint()`) and user-keyed upstream storage are both on. Upgrade every replica that serves callbacks before handing out connect links: a replica from before this route refuses a connect callback with a plain 400, and answers the link itself with 404. See [Connecting one provider](../../docs/arch/11-auth-server-storage.md#connecting-one-provider-oauthconnect).

## Further reading

- [Auth server storage architecture](../../docs/arch/11-auth-server-storage.md)
- [External subject-token exchange & delegation](../../docs/arch/17-token-exchange-delegation.md)
- [SPIFFE association declarations](../../docs/arch/18-spiffe-association-declarations.md)
