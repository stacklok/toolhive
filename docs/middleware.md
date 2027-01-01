# Middleware Architecture

This document describes the middleware architecture used in ToolHive for processing MCP (Model Context Protocol) requests. The middleware chain provides authentication, parsing, authorization, and auditing capabilities in a modular and extensible way.

## Overview

ToolHive uses a layered middleware architecture to process incoming MCP requests. Each middleware component has a specific responsibility and operates in a well-defined order to ensure proper request handling, security, and observability.

This document primarily covers the middleware system for `thv` and `thv-proxyrunner`. The `vmcp` component has its own request processing pipeline documented in [Virtual MCP Architecture](arch/10-virtual-mcp-architecture.md#request-processing-pipeline).

The middleware chain consists of the following components:

1. **Audit Middleware**: Wraps the rest of the chain and logs every request outcome — including rejections from authentication, webhooks, and authorization (optional)
2. **Authentication Middleware**: Validates JWT tokens and extracts client identity
3. **Upstream Token Swap Middleware**: Exchanges ToolHive JWTs for upstream IdP tokens (automatic with embedded auth server)
4. **Token Exchange Middleware**: Exchanges JWT tokens for external service tokens via OAuth 2.0 Token Exchange (optional)
5. **MCP Parsing Middleware**: Parses JSON-RPC MCP requests and extracts structured data
6. **Tool Mapping Middleware**: Enables tool filtering and override capabilities through two complementary middleware components that process outgoing `tools/list` responses and incoming `tools/call` requests (optional)
7. **Instructions Middleware**: Sets the `instructions` of `initialize` and `server/discover` results (optional)
8. **Usage Metrics Middleware**: Collects anonymous usage metrics for ToolHive development (optional)
9. **Telemetry Middleware**: Instruments requests with OpenTelemetry (optional)
10. **Authorization Middleware**: Evaluates Cedar policies to authorize requests (optional)
11. **Header Forward Middleware**: Injects custom headers into requests to remote MCP servers (optional)
12. **On-Behalf-Of (OBO) Middleware**: Exchanges the user's token for a backend-scoped Microsoft Entra token and replaces `Authorization` (optional, operator-configured)
13. **Recovery Middleware**: Catches panics and returns HTTP 500 errors (always present)

## Dynamic webhook middleware

ToolHive supports dynamic webhook middleware for request mutation and validation. Webhooks are configured externally and loaded at runtime with `thv run --webhook-config <file>`.

Two webhook types are supported:

1. **Mutating webhooks**: Transform the parsed MCP request before later policy evaluation.
2. **Validating webhooks**: Approve or deny the request after mutation has completed.

A mutating webhook therefore steers what authorization (and audit, telemetry, and usage metrics) evaluates, such as the tool arguments a Cedar policy conditions on. This is intended: an operator who configures a mutating webhook — including a fail-open one — is deliberately giving it influence over policy input, not introducing an accident.

A mutating webhook cannot change which call is made. The tool-call filter and the rate limiter decide on the request before mutation, so the proxy rejects a patch that changes the JSON-RPC `method` or `params.name` of the request, whichever paths the patch targets (replacing the whole `params` object with a different `name` is rejected too). The request fails with HTTP 500 and a JSON-RPC error under either failure policy: like an explicit denial, the rename is the webhook's decision rather than an operational error, so `failurePolicy: ignore` does not drop the patch and run the original call. To expose a tool under another name, use tool overrides, which rename before the tool filter decides.

When configured together, the effective order is:

1. Audit (wraps everything below, so webhook denials are audited)
2. Authentication
3. Token exchange and related auth middleware, when configured
4. MCP parsing
5. Mutating webhooks
6. Validating webhooks
7. Telemetry and authorization middleware

Multiple webhook definitions of the same type run in configuration order. When multiple `--webhook-config` files are provided, later files override earlier webhook definitions with the same `name`.

Configuration files may be written in YAML or JSON. Duration values such as `timeout` accept strings like `5s`, and omitted timeouts default to `10s`.

When the caller authenticated with an RFC 8693 delegated token, the request payload sent to webhook receivers includes a `delegation` field on the principal object, with the same shape as the `delegation` field documented under [Audit Middleware](#10-audit-middleware) below. A token a SPIFFE workload obtained by exchanging its own `client_credentials` token has no `act` claim, so its payload has no `delegation` field; the field is left out, not sent empty.

Example:

```bash
thv run postgres-mcp --webhook-config docs/examples/webhooks.yaml
```

Example config files:

- [`docs/examples/webhooks.yaml`](examples/webhooks.yaml)
- [`docs/examples/webhooks.json`](examples/webhooks.json)

### Known limitations

- **Stale Modern headers.** A mutating webhook patches only the JSON body, so after it rewrites a resource URI (`params.uri` on `resources/read`) the `Mcp-Name` header forwarded to the backend still describes the original URI. Tool and prompt names cannot drift this way, because the webhook cannot change `params.name`. `ValidateHeaderConsistency` (`pkg/mcp/revision.go`) requires the header and body to agree and returns a `RequestHeaderMismatchError` (`CodeHeaderMismatch`) if they don't, but today that check is only wired into vMCP (`pkg/vmcp/server/classification.go`), which never runs the mutating webhook — so nothing in ToolHive catches this yet. A spec-conformant Modern (2026-07-28) backend will reject the mismatched request itself, so this fails closed rather than silently mis-authorizing. Practical guidance: a mutating webhook must not rewrite resource URIs on the Modern path.
- **Controls evaluated before mutation see the pre-mutation request.** The tool-call filter (`pkg/mcp/tool_filter.go`) reads the raw request body before parsing, and the rate limiter runs after parsing but before the mutating webhook (see the ordering rules below). Both decide against the request as received. Because a mutating webhook cannot change the `method` or `params.name`, the filtered tool and the rate-limited tool are always the tool the backend executes; only the arguments can differ from what those controls saw.

## Architecture Diagram

```mermaid
graph TD
    A[Incoming MCP Request] --> E[Audit Middleware]
    E --> B[Authentication Middleware]
    B --> C[MCP Parsing Middleware]
    C --> D[Authorization Middleware]
    D --> R[Recovery Middleware]
    R --> F[MCP Server Handler]

    R --> R1[Catch Panics]
    R1 --> R2[Log Stack Trace]
    R2 --> R3[Return 500 on Panic]

    B --> B1[JWT Validation]
    B1 --> B2[Extract Claims]
    B2 --> B3[Add to Context]

    C --> C1[JSON-RPC Parsing]
    C1 --> C2[Extract Method & Params]
    C2 --> C3[Extract Resource ID & Args]
    C3 --> C4[Store Parsed Data]

    D --> D1[Get Parsed MCP Data]
    D1 --> D2[Create Cedar Entities]
    D2 --> D3[Evaluate Policies]
    D3 --> D4{Authorized?}
    D4 -->|Yes| D5[Continue]
    D4 -->|No| D6[403 Forbidden]

    E --> E1[Determine Event Type]
    E1 --> E2[Extract Audit Data]
    E2 --> E3[Log Event]

    style A fill:#e1f5fe
    style R fill:#fff3e0
    style F fill:#e8f5e8
    style D6 fill:#ffebee
```

## Middleware Flow

```mermaid
sequenceDiagram
    participant Client
    participant Audit as Audit
    participant Auth as Authentication
    participant Parser as MCP Parser
    participant Authz as Authorization
    participant Recovery as Recovery
    participant Server as MCP Server

    Client->>Audit: HTTP Request
    Note over Audit: Injects identity / parsed-request holders,<br/>logs the outcome after the inner chain returns
    Note over Recovery: Innermost wrapper: catches panics<br/>from the handler and inner middleware

    Audit->>Auth: HTTP Request with JWT
    Auth->>Auth: Validate JWT Token
    Auth->>Auth: Extract Claims
    Note over Auth: Add identity to context and holder

    Auth->>Parser: Request + JWT Claims
    Parser->>Parser: Parse JSON-RPC
    Parser->>Parser: Extract MCP Method
    Parser->>Parser: Extract Resource ID & Arguments
    Note over Parser: Add parsed data to context and holder

    Parser->>Authz: Request + Parsed MCP Data
    Authz->>Authz: Get Parsed Data from Context
    Authz->>Authz: Create Cedar Entities
    Authz->>Authz: Evaluate Policies

    alt Authorized
        Authz->>Server: Process Request
        Server->>Audit: Response
        Audit->>Audit: Log Audit Event (outcome success)
        Audit->>Client: Response
    else Authentication fails
        Auth->>Audit: 401 Unauthorized
        Audit->>Audit: Log Audit Event (outcome denied)
        Audit->>Client: 401 Unauthorized
    else Denied by policy
        Authz->>Audit: 403 Forbidden
        Audit->>Audit: Log Audit Event (outcome denied)
        Audit->>Client: 403 Forbidden
    else Panic Occurs
        Recovery->>Recovery: Log stack trace
        Recovery->>Client: 500 Internal Server Error
    end
```

## Middleware Components

### 1. Authentication Middleware

**Purpose**: Validates JWT tokens and extracts client identity information.

**Location**: `pkg/auth/middleware.go`

**Responsibilities**:
- Validate JWT token signature and expiration. With `WithExpiredTokenAdmission` (which an embedded vMCP sets through its call binding only when its Go embedder lists an issuer and client in `callbinding.Config.ExpiredTokenAdmission`; `vmcp serve` never does), a JWT refused for its expiry alone is checked again on everything else and, if a callback admits the request, accepted with `Identity.AdmittedAfterExpiry` set and no upstream credentials loaded. Because nothing is loaded, the 401 a request gets when its upstream session is gone or its refresh was refused does not happen for an admitted request: a logout or a revoked upstream session does not stop an open call's cancellation, replies, GET or DELETE until the entry's grace ends. The vMCP admits only the messages of a call that outlived its token, for the matching entry's grace; see [Call-bound access tokens](arch/10-virtual-mcp-architecture.md#call-bound-access-tokens). Without the option, or with `WithStrictExpiry`, an expired token gets 401 as before
- Accept tokens signed with RS256, RS384, RS512, ES256, ES384, ES512 or EdDSA, and return 401 Unauthorized for any other `alg` (including `none`, HMAC and RSA-PSS). The key found for the token's `kid`, whether in-process from the embedded auth server or from a JWKS, must match the algorithm: an RSA key for RS*, an ECDSA key for ES*, an Ed25519 (OKP) key for EdDSA. So EdDSA tokens from the embedded auth server with an Ed25519 signing key, and from external identity providers that publish OKP keys, are accepted
- Return 401 Unauthorized for a token whose JOSE `typ` header is `oauth-id-jag+jwt` (an ID-JAG) or `oauth-wag+jwt` (a Workload Authorization Grant) (compared case-insensitively, with or without the `application/` prefix), even when its signature and claims are valid. This applies to tokens from every configured issuer, including external identity providers, and to vMCP incoming authentication. Neither is an access token. An issuer that signs them with the same key as its access tokens (an external identity provider, or the embedded auth server) would otherwise have them accepted in place of access tokens (RFC 8725 Section 3.12). Configuring an expected audience is the main defence against one token type being used in place of another; this check is a backup for deployments without one.
- Return 401 Unauthorized with `WWW-Authenticate: Bearer error="invalid_token"` for a token longer than 32 KiB (`auth.MaxTokenLength`), before it is parsed or sent to an introspection endpoint. Tokens that carry large group or role claims are a few KiB, and most reverse proxies refuse a header this long anyway
- Extract JWT claims (sub, name, roles, etc.)
- Add claims to request context for downstream middleware
- When the validator is bound to the embedded auth server's issuer, return HTTP 401 `invalid_token` in the Bearer challenge and JSON body if validated claims carry the delegated-access marker but do not qualify for [delegated admission](arch/17-token-exchange-delegation.md#delegated-access-marker). These requests no longer fall back to ordinary admission and are rejected before upstream credentials are loaded. Unmarked tokens and validators not bound to the embedded issuer retain their existing behavior.
- With the embedded auth server, load the token session's upstream provider credentials (the `tsid` claim) into `Identity.UpstreamTokens` and `Identity.UpstreamIDTokens`, refreshing expired access tokens, except for a token accepted after it expired
- Return 401 Unauthorized with a `WWW-Authenticate: Bearer error="invalid_token"` challenge when a provider's access token can no longer be refreshed, or when the token session holds no usable upstream access token at all (every stored row has expired or been deleted), so the client signs in again instead of receiving a policy denial from a later middleware; the answer does not depend on whether a later middleware reads the credential. A client that answers this 401 by redeeming its refresh token gets HTTP 400 `invalid_grant` from the embedded auth server when the upstream credential is definitively dead (for example, no row is stored or the IdP rejected its refresh with `invalid_grant`, Slack's `invalid_refresh_token` or GitHub's `bad_refresh_token`; see [Upstream refresh guard](arch/11-auth-server-storage.md#upstream-refresh-guard) for the full list), which sends it to a full authorization instead of looping on refresh. With user-keyed storage the guard checks only the identity provider, so a dead connector other than the identity provider keeps the bearer at 401 even though the refresh is granted; see [Upstream refresh guard under user-keyed storage](arch/11-auth-server-storage.md#upstream-refresh-guard-under-user-keyed-storage). These 401 answers apply to a load that names the session's user. With session-keyed storage every load with a `tsid` names it. With user-keyed storage only a token admitted as an interactive session of the embedded auth server does. On a validator bound to the embedded issuer, any other unmarked token with a `tsid` (for example a token with a `tsid` plus an `act` claim, or any token when the validator has no audience) loads no upstream tokens and gets no 401 here: the request continues without them. A validator not bound to the embedded issuer cannot load a user's tokens at all, so the request gets a 503. A validator whose upstream token reader reports user-keyed storage is refused at startup instead unless it is bound to the embedded issuer, has an audience and uses the in-process key provider. See [Validator rule for embedded-issuer tokens](arch/11-auth-server-storage.md#validator-rule-for-embedded-issuer-tokens)

  The embedded auth server remembers a refresh token its IdP rejected with `invalid_grant` (or Slack's `invalid_refresh_token` or GitHub's `bad_refresh_token`) for up to 5 minutes. After an administrator clears an IdP-side block (a disabled account or a Conditional Access block, for example), bearer requests on the same replica can keep getting 401 for up to 5 minutes. A refresh grant asks the IdP again instead of using that memory, so a client that answers the 401 with a refresh grant recovers as soon as the IdP accepts. Only if the IdP still rejects does the server answer 400 `invalid_grant`, and only then is a new sign-in needed. With session-keyed storage that rejection drops the session's upstream data. With user-keyed storage the server revokes the refresh token and clears the rejected upstream refresh token from the user's shared row, but keeps the row, because it belongs to all of the user's clients.

**Reading tokens from a proxy header**: behind an identity-aware proxy such as Cloudflare Access, Google IAP or Pomerium, `tokenHeader` (`TokenValidatorConfig.TokenHeader`) names the request header the proxy forwards its signed JWT in, for example `Cf-Access-Jwt-Assertion`. The header holds the raw JWT with no `Bearer ` prefix, and the token gets the same signature, issuer, audience and expiry checks as a bearer token. An audience is required, and introspection cannot be combined with it. Only vMCP supports it for now: `thv run` refuses a config that sets it. Clients see different behaviour from the default:

| | Default (`Authorization`) | With `tokenHeader` set |
|---|---|---|
| Where the token is read | `Authorization: Bearer <token>` | The named header only. `Authorization` is ignored, so a valid bearer token there does not authenticate the request |
| Header missing | 401 `invalid_request` | 401 `invalid_request` |
| Header sent more than once | Not applicable | 401 `invalid_request` |
| `/.well-known/oauth-protected-resource` | Served | 404 (not served) |
| 401 `WWW-Authenticate` challenge | Carries `realm` and `resource_metadata` | Carries neither, so clients do not start their own OAuth flow; the proxy owns sign-in |

Cloudflare Access service-token JWTs (for non-interactive clients) have an empty `sub` and carry the identity in `common_name`. The validator requires a non-empty `sub`, so these get 401 for now.

Outgoing token exchange, OBO and AWS STS strategies use the incoming token as their subject token, so with `tokenHeader` set they send the proxy's JWT to the configured token service.

**Outbound forward proxy**: the clients that fetch OIDC discovery documents and JWKS, call token introspection (RFC 7662 or GitHub), and the embedded auth server's clients for its upstream identity provider (discovery, token, userinfo and DCR on the configured host) and for trusted token-exchange issuers honor `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (either case). Before, they ignored those variables and dialed directly. Other outbound HTTP clients are unchanged. In Kubernetes, set the variables for the proxy runner with `spec.resourceOverrides.proxyDeployment.env`. With private IPs not allowed (the default; see `jwksAllowPrivateIP`):

| Request | Behavior |
|---|---|
| Dial to the configured proxy host and port | Allowed, even when the proxy is on a private address. Reaching a private proxy no longer needs `jwksAllowPrivateIP` |
| Proxied request to a hostname | Sent to the proxy without resolving the hostname locally. The proxy resolves it and owns the egress policy, so it should deny internal ranges itself |
| Proxied request to a private IP literal (such as `https://10.0.0.5/`), a loopback name (such as `foo.localhost`) or a numeric host (such as `127.1`) | Refused before it reaches the proxy, with `destination is a private address`. This is checked again on every redirect |
| Request matching `NO_PROXY`, or to `localhost` or a loopback address | Dialed directly under the private-IP guard. A refusal names the requested and the resolved address (`refusing direct dial to "host:443": dial tcp 10.0.0.5:443: ...`) |
| Request that is not proxied but names the proxy's own host and port | Refused, so the proxy exemption covers only proxied requests |

A token or registration endpoint that an OAuth 2.0 upstream's metadata names on a host the operator did not configure (for example a token endpoint on another domain) is still dialed directly, because sending it through the proxy would hand the private-IP decision to the proxy. Two exceptions send such hosts through the proxy, so the proxy's egress policy decides: an OIDC upstream uses one client for every endpoint its discovery document names (token, userinfo, JWKS), and a trusted token-exchange issuer's `jwks_uri` is taken from its discovery document without being limited to the issuer host.

For `thv` remote MCP authentication, dynamic client registration and the other requests of the flow still dial directly, so the flow is not split between proxied and direct requests.

**Backend challenges**: when the proxy validates client tokens (OIDC is configured with the `Authorization` header, so it serves `/.well-known/oauth-protected-resource`), the transparent proxy removes the `WWW-Authenticate` header, and a `WWW-Authenticate` trailer, from the final response of every backend request, for both the SSE and streamable HTTP transports. This filter does not touch the response body. On a backend 401 the proxy sets its own challenge in place of the backend's: the same realm, `resource_metadata` and scope the token validator sends when it refuses a token, with `error="invalid_token"`, so the client signs in to the proxy again. Other statuses, 403 included, go out without a challenge. Step-up with `insufficient_scope` does not work through a proxy with OIDC: a backend's request for more scopes does not reach the client. Without OIDC (local-user identity), the backend's challenge is passed through as before.

**Context Data Added**:
- JWT claims with `claim_` prefix (e.g., `claim_sub`, `claim_name`)

### 2. Upstream Token Swap Middleware

**Purpose**: Exchanges ToolHive-issued JWT tokens for the original upstream IdP tokens that were stored during the OAuth flow.

**Location**: `pkg/auth/upstreamswap/middleware.go`

**Availability**: Automatically enabled when using the embedded auth server (`EmbeddedAuthServerConfig`)

**Responsibilities**:
- Read the upstream access token for the configured provider from `Identity.UpstreamTokens`
- Inject the upstream access token into the request (replacing Authorization header or using a custom header)
- Return 401 Unauthorized with WWW-Authenticate header when the provider token is missing or empty

**Configuration**:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `header_strategy` | string | `"replace"` | How to inject: `"replace"` (overwrite Authorization) or `"custom"` (add to custom header) |
| `custom_header_name` | string | - | Required when `header_strategy` is `"custom"` |

**Behavior**:
- **Automatic activation**: Enabled whenever the embedded auth server is configured, even without explicit `UpstreamSwapConfig`
- **Provider token found**: Injects the token into the request using the configured header strategy
- **Provider not in UpstreamTokens**: Returns 401 Unauthorized with `WWW-Authenticate` header indicating re-authentication is required
- **Empty token value**: Returns 401 Unauthorized (same as missing provider)
- **No identity in context**: Passes through without modification (auth middleware not in chain)
- **Storage unavailable**: The auth middleware returns 503 before the request reaches this middleware

**Context Data Used**:
- `Identity.UpstreamTokens` map populated by the Authentication middleware during JWT validation

**Note**: This middleware is a simple map reader. All upstream token loading, refresh, and error handling occurs in the Authentication middleware, which populates `Identity.UpstreamTokens` from the token session ID (`tsid`) claim during JWT validation. With session-keyed storage, a `tsid` session that holds no upstream access token at all is answered 401 there; the 401 this middleware returns covers the remaining cases: an identity without a `tsid` claim, and a session whose stored tokens belong to providers other than the configured one. With user-keyed storage, on a validator bound to the embedded issuer, a token that is not an interactive session of the embedded auth server loads no upstream tokens and is not answered 401 there, so this middleware's 401 covers it too.

---

#### Understanding Auth, Upstream Swap, and Token Exchange Middleware

ToolHive provides three middleware components that handle authentication and token transformation. Understanding their differences and interactions is important for proper configuration:

| Middleware | Purpose | When to Use |
|------------|---------|-------------|
| **Authentication** | Validates incoming JWTs and extracts identity | Always required (validates who the client is) |
| **Upstream Token Swap** | Swaps ToolHive JWTs for stored upstream IdP tokens | When using embedded auth server and MCP backend needs upstream IdP token |
| **Token Exchange** | Exchanges tokens via OAuth 2.0 Token Exchange (RFC 8693) | When MCP backend requires tokens from an external STS endpoint |

**Execution Order**: Auth → Upstream Swap → Token Exchange

This order is critical because:
1. **Authentication** must run first to validate the JWT and extract the `tsid` claim
2. **Upstream Swap** must run before Token Exchange so it can read the `tsid` from the original ToolHive JWT before any modification
3. **Token Exchange** can optionally further transform the token if additional exchange is needed

**Common Scenarios**:

| Scenario | Middleware Used | Description |
|----------|----------------|-------------|
| External OIDC provider | Auth only | Client authenticates with external IdP, JWT is forwarded to MCP backend |
| Embedded auth server | Auth + Upstream Swap | Client authenticates with ToolHive, upstream IdP token injected for MCP backend |
| External OIDC + STS | Auth + Token Exchange | Client's JWT is exchanged via external STS for backend-specific token |
| Embedded auth + STS | Auth + Upstream Swap + Token Exchange | Upstream IdP token is retrieved, then further exchanged via STS |

---

### 3. MCP Parsing Middleware

**Purpose**: Parses JSON-RPC MCP requests and extracts structured information.

**Location**: `pkg/mcp/parser.go`

**Responsibilities**:
- Validate every POST on any path in the MCP chain, regardless of Content-Type
- Reject malformed, trailing, batched, ambiguous, or mixed JSON-RPC envelopes
- Reject, with `400` and JSON-RPC error `-32600`, a body with two member names in one object that are equal ignoring letter case (with `İ` and `ı` read as `i`), or with a member name that contains `\u0000`, at any depth
- Reject, with `400` and JSON-RPC error `-32600` carrying the request id, a request whose `params` hold a member that is not spelled as one the parser or authorization reads (such as `name`, `arguments`, `uri`, `_meta` or `notifications`) but is equal to it ignoring letter case (with `İ` and `ı` read as `i`), `_` and `-`, such as `Arguments`, `argu-ments` or `meta`; the same applies to `name`, `type` and `uri` inside `params.ref`, to `name` inside `params.clientInfo`, to `name` and `hints` inside `params.modelPreferences`, and to `name` inside each `params.modelPreferences.hints` element. The parser reads only the exact spelling, while some backend decoders accept these variants too, so authorization would not see the value the backend acts on. The same rule (with `_`, `-` and a `\u0000` suffix) applies to the envelope members of a client message; it is checked before `params` are decoded, so such a message is refused without the id even when its `params` cannot be decoded. The rejection is logged as a warning with the reason `ambiguous_params`. Messages from the backend are not held to these two checks: their envelope members are refused only for another letter case, so a backend notification with an oddly spelled member it does not need is still read
- Reject, with `400` and JSON-RPC error `-32600`, a POST whose `Content-Type` declares a charset other than UTF-8 or US-ASCII (an empty `charset=""` included), names its charset ambiguously (two charsets, a malformed parameter, or the RFC 2231 `charset*=` form), or whose `Content-Encoding` is not `identity`; log the rejection as a warning with the reason `charset` or `content_coding`
- Reject a body that is not well-formed UTF-8 as a JSON-RPC parse error (`-32700`)
- Strip a leading UTF-8 BOM from the forwarded body and refresh its length/replay body, without relabeling Content-Type
- Leave valid client responses to transport handling without populating request context
- Extract MCP method names (e.g., `tools/call`, `resources/read`)
- Extract resource IDs and arguments based on method type
- Store parsed data in request context
- On a workload that strips client credentials (the strip-auth middleware, which runs before the parser and marks the request), answer `events/subscribe` and `events/unsubscribe` with JSON-RPC error `-32024` (Forbidden) instead of forwarding them, with HTTP 200 for a request and 400 for a notification. The server cannot tell callers apart there, and the MCP Events extension requires it to refuse webhook subscriptions then (see [Events](authz.md#events-mcp-events-extension)). The parse is still published, so audit records the method and event name, as a denial with reason `events_webhook_refused`. Because the parser runs before Telemetry and Rate Limit, this refusal is not counted in telemetry and spends no Events rate-limit token; the refusals of Header Forward and token injection come after them. On a `stdio` workload the parser, Header Forward and token injection leave the refusal to the stdio proxy, which refuses every webhook request itself, after authorization and its own session checks. On the default streamable proxy, a Legacy (session-based) request naming an unknown session still gets 404, while a Modern (2026-07-28) request ignores any `Mcp-Session-Id` it carries and gets the refusal. With `--proxy-mode sse`, a missing or foreign `session_id` gets 404 from the ownership check, as on any POST; otherwise the proxy sends the refusal on the session's event stream with HTTP 202 for the POST, since a legacy SSE client reads every response from its stream, or HTTP 503 when this instance does not hold the session's live stream or its queue is full, so the client does not wait for an answer that was never queued. A workload on `--transport sse` behind the transparent proxy, container or remote, gets the refusal as the body of the POST, which a legacy SSE client does not read (see the limits in [Events](authz.md#events-mcp-events-extension)).

**POST compatibility**: Every transparent proxy POST routed to the backend-forwarding MCP handler requires an MCP envelope, regardless of path or Content-Type. Locally handled routes sit outside that handler's MCP admission and middleware chain and retain their own method, body, and authentication behavior. See [POST compatibility in the transport architecture](arch/03-transport-architecture.md#post-compatibility) for the full contract and local route scope. Where it forwards to the backend (innermost, so the middleware see the result), the transparent proxy also checks the backend's `200 application/json` answer to an id-bearing request and replaces a structurally invalid one with `502 Bad Gateway` and a JSON-RPC error; see [Upstream response validation](arch/03-transport-architecture.md#upstream-response-validation).

**Context Data Added**:
- `ParsedMCPRequest` containing:
  - Method name
  - Request ID
  - Raw parameters
  - Extracted resource ID
  - Extracted arguments

**Supported MCP Methods**:
- `initialize` - Client initialization
- `tools/call`, `tools/list` - Tool operations
- `prompts/get`, `prompts/list` - Prompt operations
- `resources/read`, `resources/list` - Resource operations
- `notifications/*` - Notification messages
- `ping`, `logging/setLevel` - System operations

### 4. Authorization Middleware

**Purpose**: Evaluates Cedar policies to determine if requests are authorized.

**Location**: `pkg/authz/middleware.go`

**Responsibilities**:
- Retrieve parsed MCP data from context
- Create Cedar entities (Principal, Action, Resource)
- Evaluate Cedar policies against the request
- Allow or deny the request based on policy evaluation
- Filter list responses based on user permissions

**Response compression**: filtering requires reading the response body, so for the
methods whose responses are filtered (the list methods and `find_tool`) this
middleware forwards the request without the client's `Accept-Encoding` and lets
Go's transport negotiate and decode `gzip` itself. Those responses reach the
client uncompressed; all other traffic, `features/list` included, keeps
end-to-end compression. Every `GET` is treated as the event stream, so every
`GET` loses the client's `Accept-Encoding` and its responses reach the client
uncompressed. A 2xx response that still arrives content-encoded cannot be
filtered and is replaced with an HTTP 500 JSON-RPC internal error rather than
forwarded. On the `GET` stream the same case gets HTTP 502 Bad Gateway instead,
before any event is sent. See [Authorization framework](authz.md) for the user-facing detail.

**Dependencies**:
- Requires JWT claims from Authentication middleware
- Requires parsed MCP data from MCP Parsing middleware

### 5. Tool Mapping Middleware

**Purpose**: Provides tool filtering and override capabilities for MCP tools.

**Location**: `pkg/mcp/middleware.go` and `pkg/mcp/tool_filter.go`

**Features Provided**:

This middleware enables two key features for controlling tool visibility and presentation:

1. **Tool Filtering**: Restricts which tools are available to clients, allowing administrators to expose only a subset of tools provided by the MCP server
2. **Tool Override**: Allows renaming tools and modifying their descriptions and annotations as presented to clients, while maintaining correct routing to the actual underlying tools. For `MCPServer` and `MCPRemoteProxy`, `MCPToolConfig.spec.toolsOverride` can set `annotations` without a rename. Only specified fields replace backend values, including explicit `false`. A `title` override also sets the tool’s top-level `title`, as for vMCP.

**Implementation Notes**:

These features are implemented through two complementary middleware components that process traffic in different directions:
- One component handles outgoing responses containing tool lists
- Another component handles incoming requests to execute tools

Both components must be in place for the features to work correctly, as they ensure consistency between tool discovery and tool execution.

The component that handles tool lists recognizes a tools list by the shape of the response rather than by the request it answers, because on the SSE transport the list arrives on the shared event stream. It reads a response the way clients do:

- The component drops every byte order mark a body starts with, however many there are, in either form: the three-byte UTF-8 mark, and the six bytes it becomes when a program decodes it as Latin-1 and encodes it as UTF-8 again, which some clients drop from the start of an event stream too. It reads the body the way a client that drops them all reads it, and forwards it without them.
- A JSON body is read once it is a complete JSON value.
- An event stream is read event by event: the data lines of an event are one payload, and an event is forwarded once the blank line that ends it arrives. Only a blank line that ends in LF, with or without a CR before it, ends an event for all clients: clients that split lines at LF only read past a blank line that ends in a bare CR, and some split lines at VT, FF, FS, GS, RS, NEL, U+2028 and U+2029 as well, as Python's `str.splitlines()` does. The component holds the events of a stream whose lines end in a bare CR or in one of those characters alone until the response ends.
- A body at any 2xx status with a missing or unrecognized `Content-Type` is held until the response ends and then read as either format, so the client receives none of it before then, even an event stream. The component passes such a body at any other status through unread.
- When clients could read the `Content-Type` as either format, because the response carries more than one or its one value names `application/json` or `text/event-stream` besides its own media type (as in `application/json; x=text/event-stream` or `application/json-seq`), the component holds the body until the response ends and then reads it as either format, at any status. The client then receives an event stream only once it ends, not event by event.

Because the component reads the bytes of the body, it forwards the request without the client's `Accept-Encoding`: the HTTP transport that carries the request to the backend then asks for gzip on its own and decodes what it asked for, so the component reads the body in the clear whether or not the backend compresses it. A body that still arrives with a content coding, as with a coding the transport does not decode (`br`, `zstd`), is withheld and logged as a warning whenever the component would have had to read it, and the client receives an error in its place. A response that declares a content coding but carries no body (a 204, a 304, the answer to a HEAD request, an empty 202) is forwarded as it is: there is nothing to read. The request the component received keeps the client's `Accept-Encoding` for the middleware around it.

The component reads the bytes of a body as UTF-8, as MCP clients do. A body whose `Content-Type` declares another charset (`charset=utf-16le`, for example), which a client that decodes by the declared charset reads as different text, is withheld the same way whenever the component would have had to read it, and so is a body whose `Content-Type` names a charset the component cannot parse, or names it in the RFC 2231 extended form (`charset*=`), which clients read differently; `utf-8` and `us-ascii` are read as they are, and a response that declares another charset but carries no body is forwarded as it is.

The component holds at most 16 MiB of an event stream it cannot read yet, an event that has not ended or a stream it holds until the response ends, and at most 100 MiB of any other body it cannot read yet: a JSON body that is not complete, or a body it holds until the response ends because its `Content-Type` is missing or ambiguous. Neither bound is configurable: no command-line flag, Helm value, or custom-resource field sets them. Before it counts what it holds, the component forwards what it can read already: the complete events of a stream, and a body it passes through unread. When a response would still make it hold more, the component logs a warning and sends the client an error. On an event stream whose status it has forwarded, only the event that would make it hold more is withheld: an error event takes that event's place at once when the component can name the request it answers, from the start of the withheld event, when that start names exactly one id beside a result or an error and no method, or else from the request that opened the stream, and otherwise the event is dropped without a replacement; the events after it reach the client, so a stream the backend holds open stays open. Any other response is withheld from then on, and the error takes the place of the rest; the client keeps what the component already forwarded.

The component fails closed. A response that is, or that a client could read as, a tools list but that does not resolve to one unambiguous list is withheld and logged as a warning. That covers, for example, a tool that is not an object, `tools` that is not an array, a case-variant or duplicate spelling of `result`, `tools`, or a tool's `name` or `description`, and an event stream whose line endings clients split differently. The component also withholds a JSON body, a body read as JSON, or event data that starts with `{` or `[` after any leading byte order marks and white space but is not one valid JSON value, whatever request the response answers, and whatever the status: a non-2xx `application/json` body that is not one valid JSON value is answered with the error under HTTP 500 in place of the backend's status and body, while a non-2xx body whose `Content-Type` names neither format passes through unread, and on a non-2xx event stream the backend's status is forwarded and only the event is replaced. Such data may hold values that more lenient clients parse and the component does not, such as `NaN` or deeper nesting, and it includes a truncated JSON body. In an event stream, only the event that fails is withheld, an error takes its place when the component can attribute it to a request (see below), and the events before and after it reach the client. When a line holds a bare CR, or one of VT, FF, FS, GS, RS, NEL, U+2028 and U+2029, clients split the bytes around it into different lines and events, so when any of those readings could carry a tools list the component withholds every complete event it has not forwarded yet when it reads that line, and one error takes their place when the stream answers a request with an id; on a stream a GET request opened they are dropped. A raw NEL, U+2028 or U+2029 inside a JSON string of an event is withheld with it. Every other response passes through unchanged.

The error that takes the place of what the component withholds is a JSON-RPC error with code `-32603` and the message `internal error`, carrying the id of the request it answers. The component forwards the status and headers of an event stream as soon as the backend sends them, so in an event stream the error is an event, sent where the withheld event would have been, and the stream goes on; it carries the id of the withheld event when that event is a response with one, the id the client is waiting on, and otherwise the id of the request that opened the stream. An event the component cannot attribute to a request this way is dropped without a replacement, as is a withheld event the component reads in full and finds to be a request or a notification: an error with no id, or one that answers a request of the server, is read by clients as the answer to a request of their own or ends their session, so the component never writes one to a stream. It forwards the status and headers of any other response only once it has read the body and decided to forward it, so a withheld JSON body, a body without a supported or unambiguous `Content-Type`, and a compressed body are answered with the error alone, under HTTP 500 and `Content-Type: application/json`, carrying the id of the request when it has one and none otherwise, without the backend's status or `Content-Encoding`. That answer fails the one request and nothing else: the MCP client SDKs read the JSON-RPC error out of a non-2xx response and keep their session, so the client's next request goes through as usual. For the same reason the client receives nothing of a JSON reply, not even its status, until the backend has sent the last byte of it: the time to the first byte of a slow JSON reply is the time to its last. An event stream is forwarded event by event and is not delayed this way. Middleware outside the component records the status it sends and middleware inside it records the status the backend sent: for a withheld JSON body the audit middleware, which runs outside the component, records the HTTP 500 and the outcome `error`, while the telemetry middleware, which runs inside it, records the backend's 200. The component forwards informational (1xx) responses as they arrive, and they change nothing: it reads a response by its final status and the headers sent with it, and forwards those headers, so a field the backend sends later as a trailer never becomes a response header.

Filtering a list removes the tools the filter hides and applies the overrides, and nothing else: the other members of the response and its result (such as `id`, `nextCursor`, and `_meta`) and of each remaining tool reach the client as the backend sent them.

**Configuration**:
- `FilterTools`: List of tool names to expose to clients
- `ToolsOverride`: Map of tool name overrides and description changes

**Note**: When either filtering or override is configured, both middleware components are automatically enabled and configured with the same parameters to ensure consistent behavior, however it is an explicit design choice to avoid sharing any state between the two middleware components.

### 6. Usage Metrics Middleware

**Purpose**: Tracks tool call counts for usage analytics and usage metrics.

**Location**: `pkg/usagemetrics/middleware.go`

**Responsibilities**:
- Count `tools/call` requests by examining parsed MCP data, and separately the ones that call the vMCP code mode tool `execute_tool_script`, directly or through the optimizer's `call_tool`
- Attribute each call to the MCP client that made it
- Aggregate counts in-memory
- Flush metrics to API endpoint periodically (every 15 minutes)
- Reset counts daily at midnight UTC
- Manage background flush goroutine lifecycle

**What each report contains**:

Each proxy (and each vMCP server) sends one report every 15 minutes, including when no tools were called. When it stops, it sends a final report only if it counted tool calls, including tool calls from code mode scripts. Outside Kubernetes it needs an anonymous ID first: the update checker saves one to `updates.json` in the ToolHive data directory before it sends its first check, and nothing is sent until it does. A process that cannot save the ID keeps using the same one for its update checks until it exits, and `thv serve` sends at most one update check per component (`API` or `UI`) every 30 minutes. Every string field is limited to a fixed set of values defined in `pkg/usagemetrics/types.go`; anything else is reported as `other`.

| Field | Values |
|-------|--------|
| `count` | Tool calls so far today (UTC) |
| `calls_by_client` | `count` split by MCP client: `claude-code`, `claude-desktop`, `cursor`, `windsurf`, `vscode`, `cline`, `roo-code`, `continue`, `zed`, `goose`, `codex`, `gemini-cli`, `jetbrains`, `mcp-inspector`, `toolhive`, `vmcp`, `other`, `unknown` |
| `transport` | `stdio`, `sse`, `streamable-http`, `other` |
| `server_kind` | `container`, `remote` |
| `registry_source` | Where the server definition came from: a registry (`builtin`, `custom_remote`, `custom_api`, `custom_local`), a package `thv` built into an image (`package_uvx`, `package_npx`, `package_go`; the package name is not sent), or `none` (a plain image or URL, and every Kubernetes workload). An image built with `thv build --tag` and run by that name counts as `none` |
| `catalog_server` | The entry name, only for servers from the registry built into ToolHive; `custom` for servers from any other registry; omitted for package builds and `none` |
| `runtime` | `docker`, `podman`, `colima`, `apple`, `kubernetes`, `none`, `other` |
| `auth_mode` | `none`, `oidc`, `local`, `embedded`, `other` |
| `authz` | `on`, `off` |
| `backend_count` | vMCP only: number of backends |
| `tool_count` | vMCP only: number of backend tools in the most recent aggregation, after conflict resolution and per-backend filters. Excludes composite and optimizer tools and is not filtered per user; it can differ between callers when backends return different tools per user |
| `features` | vMCP only: any of `optimizer`, `code_mode`, `composite_tools`, `outgoing_auth` |
| `code_mode_calls` | vMCP only: how many of the calls in `count` were `execute_tool_script` (code mode) calls. A subset of `count`, not added to it; omitted when zero. Counts a `tools/call` named `execute_tool_script` and, when the optimizer is on, a `call_tool` call whose `tool_name` is `execute_tool_script` |
| `code_mode_tool_calls` | vMCP only: tool calls made from inside code mode scripts so far today. Those calls never reach this middleware, so they are not part of `count` or `calls_by_client`; omitted when zero |

The client is taken from `clientInfo.name`: from `_meta` on each request for stateless (2026-07-28) requests, or from the `initialize` request for session-based connections (tracked per session ID, in memory only). When neither applies, because the server never assigns a session ID (stateless streamable HTTP servers, including many remote servers) or the proxy no longer remembers the session (after a restart, on another replica, or once more than 4096 sessions are tracked), the call is attributed to the client the request's `User-Agent` header names, if it is one of the clients listed above. Any other `User-Agent`, such as a generic HTTP library agent (`node`, `python-httpx`, `Go-http-client`), leaves the call `unknown`, never `other`. Only the normalized value is reported; the raw `clientInfo.name` and `User-Agent` are not. vMCP reports each call under the client that made it, and the backend proxy it forwards the call to reports it again under the client `vmcp`, including on a session-less Legacy backend, because vMCP's backend requests carry a `User-Agent` of the form `toolhive/vmcp <version> <build type> (<os>/<arch>)`. If `passthroughHeaders` or a backend's `headerForward` forwards a `User-Agent`, that value is sent instead and the session-less call is attributed to the client it names. To rank clients across proxies and vMCP, exclude `vmcp`.

Server names, image references, URLs, hostnames, namespaces, tool, prompt and resource names, raw client names and error messages are never sent. A server from a custom registry is reported as `catalog_server: custom` even if its entry has a name. The one exception is a local registry file entry that reuses the name of a built-in entry: it cannot be told apart from the built-in entry, so it is reported as `registry_source: builtin` with that name, which is already public. `catalog_server` is only reported by servers that `thv` runs; Kubernetes workloads and vMCP never send it.

**vMCP and the operator**: vMCP reports with the `vmcp` component and the same opt-outs. As in `thv`, its version check has its own opt-out (`TOOLHIVE_SKIP_UPDATE_CHECK=true`, or CI), so turning usage metrics off does not stop it. vMCP only reads the thv config file for the opt-out: it never creates or rewrites it, a missing file means no opt-out, and a file it cannot read or parse means it sends no usage reports. The operator passes its instance ID to the workloads it deploys (`TOOLHIVE_ANONYMOUS_ID`), so reports from one installation share an anonymous ID. The ID is read from the operator's telemetry ConfigMap at startup and does not change workload pod templates on later restarts. Errors that may be transient are retried for about 15 seconds; if they persist, the operator exits and its pod restarts, so that no replica runs without the ID and later rolls every workload when it becomes the leader. An error a retry cannot fix (forbidden, unauthorized, invalid) is not retried: the operator starts without the ID, which rolls out every workload that carries it. The ID stored in the ConfigMap is never replaced; if the ConfigMap is deleted, the leader stores the same ID again. Opting the operator out, including by [CI detection](#ci-detection) of the operator's own environment or of a kind cluster, opts the workloads it deploys out as well. Instead of the ID it passes the same setting: `TOOLHIVE_SKIP_UPDATE_CHECK=true` stops their update checks and usage reports, and `TOOLHIVE_USAGE_METRICS_ENABLED=false` stops their usage reports only. Turning either on or off rolls out those workloads once. A value set on the workload itself wins.

**Skill and plugin inventory (`thv serve`)**: the API server, which handles every skill and plugin install, reports what is installed. It is not middleware and counts no requests: about a minute after startup and then once an hour, it sends a snapshot to its own endpoint (`/api/v1/inventory` on the update service, with the same anonymous and instance ID headers). The User-Agent component is `UI` once a request with `X-Client-Type: toolhive-studio` has passed the browser guards, authentication and any middleware an embedder adds with `ServerBuilder.WithMiddleware`, which tells ToolHive Studio users apart from people who run `thv serve` themselves, and `serve` otherwise; it matches the `UI` component the update check already reports for Studio requests. A caller that sends the header can only change that label. Inventory reports never go to the tool count endpoint, so they cannot change proxy, user or tool call figures. A snapshot is the full state, so the latest report of a day is that day's inventory, and a missed or repeated report loses or double-counts nothing. Only installs in the installed state count, across all scopes and projects. Skill and plugin names, references, versions, project paths and file paths are never sent. ToolHive cannot see when an AI client loads a skill, so the inventory measures adoption, not invocations. It follows the same opt-outs as the other reports and reads the config file before every report, so `thv config usage-metrics disable` stops it without restarting the server. If the config cannot be read cleanly (locked by a write in progress, empty, or unparsable), that report is skipped. As in vMCP, it only reads the file and never creates or rewrites it: a missing file sets no opt-out, and a file it cannot read or parse means no report. Embedders of `pkg/api` opt in with `ServerBuilder.WithUsageInventory(true)`.

| Field | Values |
|-------|--------|
| `skill_count` | Installed skills |
| `plugin_count` | Installed plugins |
| `skills_by_client` | Installed skills per AI client, keyed by ToolHive client identifier (`claude-code`, `cursor`, `codex`, ...) or `other`; a skill installed for two clients counts once under each. Omitted when empty |
| `plugins_by_client` | Installed plugins per AI client, keyed like `skills_by_client`. Omitted when empty |

**Configuration**:
- Enabled by default
- Can be disabled via config: `thv config usage-metrics disable`
- Can be disabled via environment variable: `TOOLHIVE_USAGE_METRICS_ENABLED=false`
- Disabled, together with update checks, by `TOOLHIVE_SKIP_UPDATE_CHECK=true`
- Automatically disabled, together with update checks, in CI environments and kind clusters (see [CI detection](#ci-detection))

**Dependencies**:
- Requires parsed MCP data from MCP Parsing middleware

**Opting Out**:

Users can opt out of anonymous usage metrics in three ways:

```bash
# Via config (persistent)
thv config usage-metrics disable

# Via environment variable (session-only)
export TOOLHIVE_USAGE_METRICS_ENABLED=false

# Turn off update checks as well (session-only)
export TOOLHIVE_SKIP_UPDATE_CHECK=true
```

To re-enable:
```bash
thv config usage-metrics enable
```

#### CI detection

Update checks and usage metrics are skipped in CI, so that short-lived CI runs are not counted as users or installations. `thv`, the operator, the proxy runner and vMCP all treat the process as running in CI when any of these environment variables is set to a non-empty value:

| Variable | Set by |
|----------|--------|
| `CI`, `CONTINUOUS_INTEGRATION` | Most CI systems |
| `GITHUB_ACTIONS` | GitHub Actions |
| `GITLAB_CI` | GitLab CI/CD |
| `CIRCLECI` | CircleCI |
| `TRAVIS` | Travis CI |
| `BUILDKITE` | Buildkite |
| `DRONE` | Drone |
| `TF_BUILD` | Azure Pipelines |
| `JENKINS_URL` | Jenkins |
| `CODEBUILD_BUILD_ID` | AWS CodeBuild |
| `BITBUCKET_BUILD_NUMBER` | Bitbucket Pipelines |
| `TEAMCITY_VERSION` | TeamCity |

Pods in a Kubernetes cluster that a CI job starts, such as a kind cluster, do not inherit the job's environment, so these variables do not reach the operator or its workloads. The operator therefore also treats a kind cluster as CI. Its Helm chart sets `TOOLHIVE_NODE_NAME` to the name of the node the operator pod runs on, and a node named the way kind names its nodes (`<cluster>-control-plane` or `<cluster>-worker`, optionally followed by `2`, `3`, ...) counts as CI. The check reads only the node name, so it needs no extra RBAC and works with namespace-scoped installations. A node in another cluster that happens to be named the same way is also treated as CI. That turns reporting off, and if only some of a cluster's nodes are named that way, the answer changes with the node the operator pod runs on, which rolls out the workloads it deploys each time. To fix the answer for every node, set `TOOLHIVE_SKIP_UPDATE_CHECK` on the operator (`operator.env` in the Helm chart): `false` turns kind detection off (CI variables still count) and `true` opts out everywhere. A vMCP or proxy runner deployed by the operator is opted out by the operator, as described below; one deployed some other way does the same check when `TOOLHIVE_NODE_NAME` is set on it from the downward API (`spec.nodeName`).

Anything that sets `TOOLHIVE_SKIP_UPDATE_CHECK=true` has the same effect, and is the way to opt out where none of the above applies.

**Releases before v0.66.0**: the operator does not pass its opt-out to the workloads it deploys, and has no kind detection. To keep a test cluster from reporting, set `TOOLHIVE_SKIP_UPDATE_CHECK=true` on the operator (`operator.env` in the Helm chart) and on each workload:

```yaml
# MCPServer and MCPRemoteProxy: the proxy runner container
spec:
  resourceOverrides:
    proxyDeployment:
      env:
        - name: TOOLHIVE_SKIP_UPDATE_CHECK
          value: "true"
---
# VirtualMCPServer: the vmcp container
spec:
  podTemplateSpec:
    spec:
      containers:
        - name: vmcp
          env:
            - name: TOOLHIVE_SKIP_UPDATE_CHECK
              value: "true"
```

**Note**: This middleware collects anonymous usage metrics for ToolHive development. Failures do not break request processing.

### 7. Telemetry Middleware

**Purpose**: Instruments HTTP requests with OpenTelemetry tracing and metrics.

**Location**: `pkg/telemetry/middleware.go`

**Responsibilities**:
- Create trace spans for HTTP requests
- Inject trace context into outgoing requests
- Record request metrics (duration, status codes, etc.)
- Export telemetry data to configured backends

**Behavior**:
- Names the span and records the metrics in a `defer`, so a request that ends in a panic is still named `"<method> <target>"`, attributed and counted. That includes the `http.ErrAbortHandler` panic `httputil.ReverseProxy` raises when the client goes away, which is how every HTTP push stream (`events/stream`) ends. The panic is re-raised afterwards
- Marks a request the client abandoned with the span attribute `mcp.request.client_aborted=true`: that panic with the request context canceled (the client is gone), or a request context canceled before the response started (nothing written, or only what the handler wrote after the client left, such as the transparent proxy's 502). The same panic with the client still connected, as when the upstream body fails mid-copy or a wrapping middleware refuses the write, is a server fault recorded as HTTP 500, like any other panic
- Leaves the span status `Unset` for an abandoned request that got no response, or whose response started only after the client left, and for a 5xx answer to an abandoned request; otherwise the status follows the HTTP status
- Leaves long-lived streams out of the request-duration histograms and counts them in the request counter only: push streams (`events/stream`, `subscriptions/listen`) and a standalone `GET` answered with `text/event-stream` (media type compared case-insensitively, parameters ignored); see [Observability](./observability.md)

**Configuration**:
- OTLP endpoint
- Service name and version
- Tracing enabled/disabled
- Metrics enabled/disabled
- Sampling rate
- Custom headers

### 8. Token Exchange Middleware

**Purpose**: Exchanges incoming JWT tokens for external service tokens using OAuth 2.0 Token Exchange (RFC 8693).

**Location**: `pkg/auth/tokenexchange/middleware.go` (runtime and configuration)
and `pkg/auth/tokenexchange/factory.go` (runner factory and lifecycle).

**Go API migration (OWN-05)**: Host middleware moved from
`github.com/stacklok/toolhive/pkg/oauthproto/tokenexchange` to
`github.com/stacklok/toolhive/pkg/auth/tokenexchange`. Update imports for these symbols:

- `Config`, `MiddlewareParams`, `Middleware` (including `Handler` and `Close`)
- `MiddlewareType`, `HeaderStrategyReplace`, `HeaderStrategyCustom`, `EnvClientSecret`
- `SubjectTokenProvider`
- `CreateMiddleware`, `CreateMiddlewareFromHeader`, `CreateMiddlewareFromTokenSource`

`ExchangeConfig` (including `Validate` and `TokenSource`) and `NormalizeTokenType`
remain in `pkg/oauthproto/tokenexchange`. Code using both layers should import
that package with an alias such as `exchange`, and the host package as
`tokenexchange`. There is no compatibility wrapper from the reusable package
back to the host. This is an import/ownership migration, not a runtime feature
change: configuration keys, defaults, environment variables, authentication,
headers, errors, and token-source lifetime remain unchanged.

The runner explicitly maps `tokenexchange.MiddlewareType` to the host
`CreateMiddleware` in `GetSupportedMiddlewareFactories`; neither package relies
on `init()` registration. Direct proxy callers use the two host constructors.

**Responsibilities**:
- Extract claims from authenticated JWT tokens
- Perform OAuth 2.0 Token Exchange with external identity providers
- Inject exchanged tokens into requests (replace Authorization header or custom header)
- Handle token exchange errors gracefully

**Context Data Used**:
- JWT claims from Authentication middleware

**Configuration**:
- Token exchange endpoint URL
- OAuth client credentials
- Target audience
- Scopes
- Header injection strategy (replace or custom)

**Note**: This middleware is registered in `pkg/runner/middleware.go` and can be configured through the standard middleware configuration system or used directly via the proxy command.

### 9. On-Behalf-Of (OBO) Middleware

**Purpose**: Exchanges the authenticated user's token for a backend-scoped
token with the Microsoft Entra on-behalf-of flow (RFC 7523 `jwt-bearer` grant
with `requested_token_use=on_behalf_of`), so the backend sees a token issued
for the signed-in user.

**Location**: `pkg/auth/obo/middleware.go` (factory and handler),
`pkg/auth/obo/entra` (Entra exchanger), `pkg/auth/obo/cache` (token cache),
and `pkg/auth/obo/exchange` (provider-agnostic contract). These packages do not
link Kubernetes code; a test in `pkg/auth/obo` enforces that.

**Configuration**: the operator builds an `obo`-typed middleware config from an
`MCPExternalAuthConfig` of type `obo` and injects it through
`AdditionalMiddlewareConfigs`, after authentication and before recovery. Its
parameters are `obo.MiddlewareParameters`: `tokenUrl`, `clientId`, `audience`,
`scopes` (space-joined scopes win over audience; an audience is a resource
identifier and is sent as `<audience>/.default`), `clientSecretEnvVar` (the
name of the env var the operator mounts the client secret under,
`TOOLHIVE_OBO_CLIENT_SECRET`), optional `subjectTokenProviderName`, and
optional `cacheSkewSeconds`. The factory fails at startup if the parameters are
invalid or the secret env var is empty. There are no `thv run` flags for OBO
yet; a RunConfig carrying the middleware config works.

**Subject token**: `Identity.Token` (the token the client presented) by
default, or `Identity.UpstreamTokens[subjectTokenProviderName]` when an
embedded auth server fronts the proxy. With an embedded auth server and no
`subjectTokenProviderName`, the runner defaults it to the upstream that the
upstream swap middleware uses, because the inbound token is then ToolHive's own
session token, which Entra rejects. With several upstreams the runner takes
the first, as the upstream swap middleware does; the operator admits only one
upstream for an MCPServer or MCPRemoteProxy, so this does not arise through
it. vMCP applies the same default but rejects an omitted value when the
embedded auth server has more than one upstream
(`ErrAmbiguousSubjectProvider`), since its backends would otherwise silently
get a token from an upstream nobody chose. The authentication middleware must run
first, so an MCPServer or MCPRemoteProxy that references an `obo` config must
also set `oidcConfigRef`; the operator rejects it with
`ExternalAuthConfigValidated=False / Reason=InvalidConfig` otherwise.

**Behavior**: on success the middleware replaces `Authorization` with
`Bearer <backend token>`, so the raw user token never reaches the backend.
Exchanged tokens are cached per (hash of the user token, exchange target)
until 60 seconds (or `cacheSkewSeconds`) before they expire; concurrent
identical exchanges share one request. Failures short-circuit with a generic
body that does not disclose the provider error:

| Condition | Status |
|---|---|
| No authenticated identity or no subject token | 401 with `WWW-Authenticate: Bearer error="invalid_token"` |
| Named upstream provider token missing | 401 with `WWW-Authenticate: Bearer error="invalid_token"` and a re-authentication `error_description` |
| Entra `invalid_grant` (subject token rejected), subject is the inbound token | 401 with `WWW-Authenticate: Bearer error="invalid_token"` |
| Entra `invalid_grant` (subject token rejected), subject is a named upstream provider's token | 401 with `WWW-Authenticate: Bearer error="invalid_token"` and the re-authentication `error_description` |
| Conditional access, MFA, or claims challenge (`interaction_required`, a `claims` value, AADSTS50076/50079) | 403, plus an `obo_token_exchange` audit event with outcome `denied` when audit is enabled |
| Entra HTTP 5xx, 429 or 408, whatever the body says (transient) | 502 |
| Entra `temporarily_unavailable` on another status, unless the reply is also a claims challenge (transient) | 502 |
| Token endpoint unreachable or timed out (transient) | 502 |
| Entra `invalid_client` (the proxy's client credential was rejected), or an unclassified failure | 502 |
| Client cancelled the request | no response |

Throttling is reported as a plain 502: Entra's `Retry-After` header is not
forwarded to the client.

Entra returns `invalid_grant` both for an expired or malformed subject token
and for one the user has not consented to use with this backend. The proxy
cannot tell these apart without parsing Entra's description, so in
upstream-provider mode both get the re-authentication challenge. That cures
expiry, the common cause; for missing consent the client re-authenticates and
fails the same way until the consent is granted.

The 401 challenges carry no `resource_metadata` parameter, unlike the
authentication middleware's, because that value is built by the token
validator, which this middleware does not have.

The 403 on a conditional-access or claims challenge deliberately departs from
Microsoft's guidance for a web API, which is to return 401 with a
`WWW-Authenticate` challenge carrying `error="insufficient_claims"` and the
`claims` value so the client can step up. The proxy does not pass the claims
challenge through: an MCP client cannot run Entra's interactive step-up, and
the claims value would disclose the tenant's conditional-access policy. The
request fails with 403 and the decision is audited.

### 10. Audit Middleware

**Purpose**: Logs request events for compliance, monitoring, and debugging.

**Location**: `pkg/audit/middleware.go`

**Responsibilities**:
- Determine event type based on request characteristics
- Extract audit-relevant data from request and response
- Log structured audit events as JSON
- Track request duration and outcome
- Support file-based and stdout log destinations
- Wrap the rest of the chain (authentication, webhooks, authorization) so rejected requests are still recorded (outcome `denied`); the identity and parsed MCP data flow back from the inner middlewares via holder carriers

**Event Types**:
- `mcp_initialize` - Client initialization events
- `mcp_tool_call` - Tool execution events
- `mcp_tools_list` - Tool listing events
- `mcp_resource_read` - Resource access events
- `mcp_resources_list` - Resource listing events
- `mcp_prompt_get` - Prompt retrieval events
- `mcp_prompts_list` - Prompt listing events
- `mcp_event_subscribe` - MCP Events requests that receive an event type (`events/poll`, `events/stream`, `events/subscribe`, `events/unsubscribe`); `target.name` is the event name
- `mcp_events_list` - MCP Events listing events (`events/list`)
- `mcp_notification` - Notification message events
- `mcp_ping` - Ping events
- `mcp_logging` - Logging level change events
- `mcp_completion` - Completion events
- `mcp_roots_list_changed` - Roots list change notifications
- `sse_connection` - SSE connection events (for SSE transport)
- `http_request` - General HTTP request events (fallback)
- `obo_token_exchange` - On-Behalf-Of token exchange denials (written by the OBO middleware and strategy, not by the audit middleware)
- `auth_server.token.issue` - The embedded auth server issued, refused, or failed to issue a token for the `authorization_code`, `device_code`, `client_credentials` or JWT-bearer grant (written by the auth server, not by the audit middleware; see [Embedded auth server events](#embedded-auth-server-events))
- `auth_server.token.refresh` - The embedded auth server handled a `refresh_token` grant, with the same outcomes
- `auth_server.token.exchange` - The embedded auth server handled an RFC 8693 token exchange, with the same outcomes
- `auth_server.user.create` - A login created a ToolHive user for an upstream identity seen for the first time
- `auth_server.upstream_login.complete` - An upstream login leg completed or failed
- `auth_server.auth_code.issue` - The embedded auth server issued an authorization code
- `auth_server.authorization.request` - `/oauth/authorize` or the connect entry point started an authorization, or refused a request or failed to serve it before anything was stored
- `auth_server.consent.decide` - The browser approved or declined the consent page of an authorization, or `/oauth/consent` refused the form
- `auth_server.client.register` - `/oauth/register` registered a client, refused a registration, or failed to serve it
- `auth_server.device_authorization.request` - `/oauth/device_authorization` issued a device request or refused one
- `auth_server.device_authorization.approve` - A user approved or declined a device request, or submitted an unknown user code
- `auth_server.upstream_token.refresh` - The embedded auth server refreshed a session's upstream tokens at the upstream IdP
- `auth_server.grant.revoke` - The refresh guard revoked a grant whose upstream credential can no longer be used

#### Embedded auth server events

When audit is enabled for a server that runs ToolHive's embedded authorization server (`thv run` and the proxy runner with an `embedded_auth_server_config`, which includes operator-managed `MCPServer`s and `MCPRemoteProxy`s, and `thv vmcp serve` with an auth server config, which includes operator-managed `VirtualMCPServer`s), the auth server writes its own events to the same audit log as the MCP events, under the same `eventTypes` and `excludeEventTypes` filter. Without audit enabled it writes none.

The token endpoint writes one event per request for these grants:

| Type | Grant | Actor of a `success` | Outcomes |
|------|-------|----------------------|----------|
| `auth_server.token.issue` | `authorization_code`, `device_code` | the user | `success` (a token was issued), `denied` (the request was refused), `error` (the server failed) |
| `auth_server.token.issue` | `client_credentials` | the workload, `principal_kind` `service_account`, with `user_id` its SPIFFE ID (the issued token's `sub`), `issuer` the auth server's issuer, and `client_id` its SPIFFE association's client id. Workloads under one wildcard association share the client id but not the `user_id` | the same |
| `auth_server.token.issue` | JWT-bearer (plain or WAG) | the user the issued token's `sub` names, acting through the client the request authenticated (`client_id`): a confidential client whose secret or client assertion the server verified. A credential-free assertion, or one sent with only a public client's `client_id`, names no client, since a public client proves nothing. It is never the server-minted `synthetic:jwt-bearer-...` client the issued token's `client_id` claim names | the same |
| `auth_server.token.refresh` | `refresh_token` | the user | the same |
| `auth_server.token.exchange` | RFC 8693 token exchange | the user the issued token's `sub` names, acting through the authenticated exchange client (`client_id`), with the issued token's `act` chain as `delegation`. A SPIFFE workload exchanging a token of its own (no `act` chain, `sub` its SPIFFE ID) is a `service_account` named like a `client_credentials` workload | the same |

A `device_code` poll answered `authorization_pending` or `slow_down` writes no event: it is how the device waits, not a refusal. Requests the exchange-grant and ID-JAG events will own write no token event yet: an ID-JAG redemption (JWT-bearer with an ID-JAG assertion), and a token exchange that involves a refresh token as its requested or subject token type (issuing or redeeming an exchange grant, or an ID-JAG from a refresh token). A token exchange asking for an ID-JAG with any other subject token is refused by the RFC 8693 handler, and that refusal is written as a `auth_server.token.exchange` event.

The rest of the server writes these events:

| Type | Written when | Actor | Target | Outcomes and reasons |
|------|--------------|-------|--------|----------------------|
| `auth_server.user.create` | a login (browser or device flow) creates a ToolHive user for an upstream identity seen for the first time | the new user | `{"type": "user", "id": <user id>, "upstream_provider": <name>}` | `success` |
| `auth_server.upstream_login.complete` | once per upstream login leg: the first leg of a login (`leg` `sign_in`), or a later leg that connects a further upstream for the signed-in user (`leg` `connect`), also through the connect entry point | the user | `{"type": "upstream_login", "upstream_provider": <name>, "leg": ...}`; an anonymous refusal has no `leg`, and the unknown-state refusal no `upstream_provider` either | `success`; `failure` with `upstream_error` or `exchange_failed` when the leg's user is known (a later leg); otherwise anonymous: `denied` with `upstream_error`, `exchange_failed` or `state_mismatch` (an unknown state, or a callback from a browser that did not start the flow), or, when the upstream login succeeded but the ToolHive user could not be resolved, `user_not_provisioned`, `upstream_cannot_create_users` or `identity_binding_mismatch`; `error` with `user_resolution_failed` when resolving the user failed, and with `exchange_failed` when a device-flow code exchange failed (the page answers HTTP 500) |
| `auth_server.auth_code.issue` | the server issues an authorization code at the end of a login | the user | `{"type": "authorize_request", "id": <request id>, "scope": ..., "audience": ...}`; the request id is the grant's, so a later `auth_server.grant.revoke` names the same id | `success` |
| `auth_server.authorization.request` | `/oauth/authorize` accepts a request and shows the consent page or, for a consent-exempt or remembered request, redirects the browser upstream; the connect entry point redirects the browser to the identity provider | anonymous on an open endpoint, with the request's `client_id` (none for a connect start) | `{"type": "pending_authorization", "id": <session id>, "scope": ..., "resource": ..., "upstream_provider": <name>, "connect": "true" or "false", "connect_provider": <name>}`; the id is the authorization's session id, which the tokens issued for it carry as their `tsid` claim and the token events record as `tsid`, never a storage key. A connect start issues no token: its id is a fresh identifier that names only that start. `connect_provider` names the upstream a connect start connects. For `/oauth/authorize`, `consent` says how consent was settled: `prompt` (the consent page was shown), `exempt` (the client is exempt from consent) or `remembered` (a remembered approval covers the request), so a login with no `auth_server.consent.decide` event is explained; a connect start has none | `success` |
| `auth_server.authorization.request` | `/oauth/authorize` refuses a request (unknown client, mismatched redirect URI, invalid request, unsupported response type, refused resource) before anything is stored, or fails to serve it (a failed client lookup, a failed store of the pending authorization, a failed read of the remembered consent) | anonymous, with the claimed `client_id` | `{"type": "authorization_endpoint"}` | `denied` with the OAuth error code, `cimd_rate_limited`, or `rate_limited` when the endpoint's rate limiter refused the request (it answers HTTP 503 `temporarily_unavailable`, but the server is healthy); `error` for any other 5xx |
| `auth_server.authorization.request` | the connect entry point's rate limiter refuses a start, or the server fails to store it or to build the upstream URL | anonymous, with no `client_id` | `{"type": "pending_authorization", "connect": "true", "connect_provider": <name>}`, with no id since nothing was stored | `denied` with `rate_limited`; `error` with `server_error` |
| `auth_server.consent.decide` | the browser approves (and the server redirects it upstream) or declines the consent page | anonymous on an open endpoint, with the authorization's `client_id` | the authorization's `pending_authorization` target, as above, with `remember_consent` `"true"` when an approval is remembered | `success`; `denied` with `access_denied` when declined |
| `auth_server.consent.decide` | `/oauth/consent` refuses the form before taking the decision | anonymous, with the authorization's `client_id` once the form's handle loaded one | `{"type": "pending_authorization"}`, naming no authorization: the form may come from a browser that did not start it | `denied` with `invalid_origin` (posted from another origin), `invalid_request` (a malformed form, or a handle that is unknown, expired, already decided or past the consent stage), `state_mismatch` (a browser that did not start the authorization) or `invalid_client` (its client can no longer be resolved); `error` with `server_error` |
| `auth_server.client.register` | `/oauth/register` (RFC 7591 dynamic client registration) registers a client or refuses the registration | anonymous on an open endpoint | `{"type": "client", "id": <client_id>, "client_name": ..., "grant_types": ..., "token_endpoint_auth_method": ...}`; a refusal names no client. Never the client secret | `success`; `denied` with `invalid_client_metadata` or `invalid_redirect_uri`, `registration_cap_reached` (the server holds as many registered clients as it allows; the response is a 503) or `rate_limited`; `error` with `server_error` |
| `auth_server.device_authorization.request` | `/oauth/device_authorization` issues a device code and user code, or refuses the request | the client's service account (`principal_kind` `service_account`, `user_id` the client id) for an authenticated confidential client, or, for a SPIFFE workload, the service account named by its SPIFFE ID, with `issuer` and the association's `client_id`, as at the token endpoint; anonymous on an open endpoint, with the `client_id` when the request names one, for a public client and for a request refused before a client authenticated | `{"type": "device_request", "id": <digest>, "scope": ...}`, the same digest of the device code `auth_server.device_authorization.approve` names; a refusal names no request. Never the device or user code | `success`; `denied` with the OAuth error code, `rate_limited` or `cimd_rate_limited`; `error` for a 5xx |
| `auth_server.device_authorization.approve` | the signed-in user approves or declines a pending device request, or the server denies it after the upstream login started for it failed; a submitted user code matches nothing | the user; anonymous, naming the device request's client, for a denial after an upstream error; anonymous for an unknown code | `{"type": "device_request", "id": <digest>}`, where the id is the first 128 bits of the hex SHA-256 digest of the device code, never the device or user code; the `invalid_user_code` refusal names no request, so its target has no id | `success`; `denied` with `access_denied` when declined; an anonymous `denied` with `upstream_error` when the server denied the request after an upstream error, and with `invalid_user_code` |
| `auth_server.upstream_token.refresh` | a refresh of a session's upstream tokens reaches the upstream IdP: once per real refresh, not once per caller waiting on it | the user the tokens belong to | `{"type": "upstream_session", "id": <tsid>, "upstream_provider": <name>}`; the id is empty with user-keyed upstream storage, whose rows belong to the user | `success` once the session holds the refreshed tokens (stored, or not stored while the old refresh token stays valid); `error` with `storage_error` when the IdP answered but its rotated tokens could not be stored, so the session has no usable tokens (a replica that loses the race to store writes nothing, since the winner writes the event); `failure` with `invalid_grant` (the IdP rejected the refresh token); `upstream_unavailable` only when no working IdP answered (a transport error, a 5xx, or an upstream still waiting for discovery); the IdP's own OAuth error code when it sent one (for example `invalid_client` after a client secret rotation); `subject_mismatch` (the refreshed ID token names a different user), `id_token_invalid` or `identity_resolution_failed` when the refreshed ID token fails the identity checks; otherwise `upstream_error`. A `failure` is bounded per replica (see Bounded repeated failures below) |
| `auth_server.grant.revoke` | the refresh guard revokes a grant whose upstream credential can no longer be used | the user | `{"type": "grant", "id": <request id>, "upstream_provider": <name>}` | `success`, or `error` when the revocation failed; reason `upstream_refresh_rejected` when the IdP's rejection of the upstream refresh was confirmed, or `upstream_credential_unusable` when the stored credential alone shows it can never be used (no access token, or an expired one with no refresh token) and the IdP rejected nothing |

- **Component**: `toolhive-authserver`, unless the audit config sets `component`, which then names these events too. `thv vmcp serve --enable-audit` sets `vmcp-server`, and for a `VirtualMCPServer` the operator sets the resource's name, so a filter on `toolhive-authserver` does not see those events. To select the auth server's events wherever it runs, match the `auth_server.` prefix of the event `type`, which every one of them carries whatever the component.
- **Actor**: `subjects` holds `principal_kind`, and for a user or a SPIFFE workload `user_id`, `issuer` and `client_id`. `user_id` is the `sub` of the tokens the server issues, which is also the `user_id` the audit middleware records for MCP calls made with those tokens, so the two join on it. `issuer` is the auth server's issuer. A service account that is not a SPIFFE workload (a confidential client, see below) has only `user_id`, its client id.
- **Refusal actors**: at the token endpoint, a request refused after the server verified the caller names that caller. A confidential client whose secret or client assertion the server verified is a `service_account` with `user_id` its client id; a SPIFFE workload is the `service_account` named by its SPIFFE ID described above; for a JWT-bearer request that is the confidential client named in the success row. A `refresh_token` grant whose refresh token and client binding passed, refused afterwards (by the upstream refresh guard, for example), is the user's. Refusals of a verified caller are bounded per actor rather than sharing the anonymous budget. A token exchange refused after the server built the token's delegation chain carries that chain as `delegation`.
- **Anonymous refusals**: every other token endpoint refusal (a bad code or PKCE verifier for a public client, an unknown or unauthenticated client, a replayed or rejected refresh token) has `principal_kind` `anonymous`. Its `subjects.client_id` names the public client the server looked up by its id before it refused the request, as for a bad code or PKCE verifier or a rejected refresh token. When the server refused the request before authenticating a client, it is the client id the request *claims*: its `client_id` form value, else the user name of its HTTP Basic credentials, the order in which the server reads them (it refuses a request whose two ids differ, and does not read the id inside a client assertion). The other anonymous events name a client id only when the server knows one: `/oauth/authorize` names the claimed `client_id`, `auth_server.consent.decide` the client of the pending authorization, `auth_server.device_authorization.request` the claimed or authenticated `client_id` (none when the request names none or its body does not parse), a failed login leg the client of the pending authorization or device request the server loaded for it, if any, and an unknown callback state or user code, a registration and a connect start none.
- **Target**: a token endpoint `success` event targets `{"type": "access_token", "id": <the token's jti>}`, with `grant_type`, plus `requested_token_type` for a token exchange, `scope`, `audience` and `tsid` (the upstream session id) when set, and `upstream_issuer` when the session records a verified upstream login. A token exchange `success` event also records the upstream provider (`upstream_provider`) when the exchange releases upstream credentials; no token exchange does today, since a delegated token links no upstream session (it carries no `tsid`), so the field is absent. A token endpoint `denied` or `error` event targets `{"type": "token_endpoint"}`; a refused token exchange or JWT-bearer request is written like any other refusal, with the OAuth error code as the reason and the actor the refusal bullets above describe.
- **Reason**: token endpoint `denied` and `error` events carry the OAuth error code (`invalid_grant`, `invalid_client`, `invalid_request`, `unauthorized_client`, `invalid_scope`, `invalid_target`, `server_error`, ...) or `cimd_rate_limited` in `metadata.extra.reason`.
- **Source**: `success` events (an open endpoint's anonymous successes included), and `failure` and `error` events for a known user, record the connection address (`RemoteAddr`); `X-Forwarded-For` is kept only as the client's claim in `source.extra.forwarded_for`. Refusals, and `error` events for an anonymous actor, go through the refusal limiter and record the server's local source. `auth_server.upstream_token.refresh` records the server's local source, since the refresh outlives, and may be shared by, the requests that started it.
- **Request id**: `metadata.extra.request_id` is the id the auth server mints for each request it serves. An upstream refresh started inside an auth server request (an authorize or callback chain, or a `refresh_token` grant) carries that request's id; one started by an MCP request's upstream token swap has none, since that request never passed through the auth server. A refresh shared by several callers carries the id of the caller that ran it.
- **Open endpoints**: `/oauth/register`, `/oauth/authorize`, `/oauth/consent`, the connect entry point, and `/oauth/device_authorization` for a public client act for a caller nobody has authenticated. Their successes are written with `principal_kind` `anonymous` and outcome `success`, and carry `metadata.extra.open_endpoint` `true`, the mark that allows an anonymous success (toolhive-core's `audit.WithOpenEndpoint`). Their audited refusals are ordinary anonymous refusals without the mark. Not every rejection at these endpoints is audited: the connect entry point writes none for a provider that cannot be connected; and a failure to store the upstream leg or build the upstream URL, for a consent-exempt or remembered request at `/oauth/authorize` or on a consent approval, writes none. A failed store of an authorization that awaits consent is audited, as an `error` of `auth_server.authorization.request`.
- **Bounded refusals**: refusals and anonymous events go through a refusal limiter. Every anonymous auth server refusal and error in the process shares one budget of 100 lines a minute; past it they are counted in one `audit.anonymous_refusal.overflow` summary. An anonymous `success` on an open endpoint is not a refusal: it is written every time and does not spend the budget, so its volume is bounded by the endpoint's own rate limit (`/oauth/register`, `/oauth/authorize`, the connect entry point and `/oauth/device_authorization` each have one; a consent decision needs an authorization `/oauth/authorize` stored). Repeated refusals of one user for one reason are written once a minute and then summarized.
- **Bounded repeated failures**: an `auth_server.upstream_token.refresh` `failure` names a known user and is not a refusal, so it does not go through the refusal limiter and every one would be written, and a failure can repeat on every request (an IdP outage, or an ID token that keeps naming another subject). Each replica therefore writes the failure of one upstream token row for one reason at most once a minute. Only the events are bounded: when the server calls the IdP does not change. (A refresh token the IdP already rejected is remembered for five minutes and not sent again, and that writes no event; this predates the bound.) The failures it did not write are counted, and the next `failure` it writes for that row and reason carries the count in `metadata.extra.suppressed_repeats`. A count is lost when no further failure of the row and reason follows, or when the replica forgets the pair (it remembers up to 10,000 row-and-reason pairs). Successes and `error` events are not bounded.
- Events never contain a token, an authorization code, a device or user code, a PKCE verifier, an assertion, a client secret, or the storage key of a pending authorization (its consent handle or upstream state).

#### Configuration

The audit middleware is configured via the `audit-config` parameter:

```bash
# CLI usage
thv run --transport sse --name my-server --audit-config audit.json my-image:latest
```

**Configuration File Format** (`audit.json`):

```json
{
  "component": "my-service",
  "logFile": "/var/log/audit/audit.log",
  "eventTypes": ["mcp_tool_call", "mcp_resource_read"],
  "excludeEventTypes": ["mcp_ping"],
  "includeRequestData": true,
  "includeResponseData": true,
  "maxDataSize": 4096
}
```

**Configuration Options**:

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `component` | string | No | `"toolhive-api"` | Component name to include in audit logs |
| `logFile` | string | No | stdout | Path to audit log file (file created with 0600 permissions; parent directory must exist) |
| `eventTypes` | []string | No | all events | Whitelist of event types to audit (empty = audit all) |
| `excludeEventTypes` | []string | No | none | Blacklist of event types to exclude (takes precedence) |
| `includeRequestData` | bool | No | `false` | Include request body in audit logs |
| `includeResponseData` | bool | No | `false` | Include response body in audit logs |
| `maxDataSize` | int | No | `1024` | Maximum bytes to capture for request/response data |

**Important Notes**:
- `excludeEventTypes` takes precedence over `eventTypes`
- Requests rejected before the MCP parser runs (e.g. authentication failures) are typed `http_request`, not `mcp_*`. An `eventTypes` allowlist containing only `mcp_*` types will drop those rejection events — include `http_request` to keep them.
- The `auth_server.*` events of the embedded auth server follow the same filter, and `Validate` accepts their types in both lists. An `eventTypes` allowlist that omits them drops them.
- **Upgrade note:** MCP Events requests (`events/*`) used to be typed `mcp_request`. They are now `mcp_event_subscribe` (`events/poll`, `events/stream`, `events/subscribe`, `events/unsubscribe`) and `mcp_events_list` (`events/list`). An `eventTypes` allowlist that relies on `mcp_request` to keep them now drops them; add the new types to keep auditing Events, including webhook subscriptions.
- The `obo_token_exchange` events of the On-Behalf-Of exchange follow the same filter. An `eventTypes` allowlist that omits `obo_token_exchange` drops them; list it in `eventTypes` to keep them, or in `excludeEventTypes` to drop them.
- When `includeRequestData` or `includeResponseData` is enabled, **`maxDataSize` must be set** (non-zero) for data capture to work
- A webhook signing secret is not recorded: in a captured request body, `params.delivery.secret`, which an `events/subscribe` or `events/unsubscribe` request carries, is replaced with `"[REDACTED]"` in `data.request`. Member names are matched ignoring letter case, and every request is checked, whatever its method. A body that does not decode as JSON (the MCP parser rejects it before it reaches the server) and contains a `{` is recorded as `"[OMITTED: request body is not valid JSON]"` instead of its text, for every method, because a secret inside it cannot be redacted; a leading UTF-8 byte order mark is accepted, as the parser accepts it. Other bodies that are not JSON are still recorded as a string unchanged
- The limit applies separately to each logged body. A body exactly at the limit is captured. If it exceeds the limit, audit omits the entire body and records the reason in `metadata.extra`. For example, an oversized request with a small response produces these event fields:

  ```json
  {
    "metadata": {"extra": {"request_body_omitted_reason": "max_data_size_exceeded"}},
    "data": {"response": {"result": "ok"}}
  }
  ```
- Log files are created with restrictive permissions (0600) for security
- Logs are written in newline-delimited JSON format for easy parsing

#### Rotating the Log File

Every auditor in a process whose `logFile` names the same path writes through one shared file handle. Paths are compared as absolute paths, so `/var/log/./audit.log` and `/var/log/audit.log` match, and a relative `logFile` is resolved against the working directory when the auditor is created. Symlinks are not resolved, so use one spelling of the path everywhere. A program that embeds ToolHive, for example one that runs the vMCP in-process, can rotate the file by renaming it and then calling `audit.ReopenLogFile(path)`:

- Every event written before the call stays in the renamed file; every later event goes to the file at `path`. An event is never split between the two files.
- If nothing is at `path`, ToolHive creates the file with 0600 permissions. If the rotation tool creates the new file first, ToolHive opens it as it is, so the tool must give it the permissions it needs.
- If the new file cannot be opened, the auditors keep writing to the renamed file and `ReopenLogFile` returns the error.
- If the new file opens but closing the renamed one fails, the auditors already write to the new file and `ReopenLogFile` still returns the error, since some earlier events may not have reached the disk.
- When no auditor in the process has `path` open, `ReopenLogFile` returns an error wrapping `audit.ErrLogFileNotOpen`; test for it with `errors.Is`. Auditors are released when they are closed, which includes stopping a vMCP server and stopping or restarting a workload.
- An auditor created after the file was renamed, with no `ReopenLogFile` call in between, writes to the file now at `path`, and the auditors already writing to that path switch to it too.

ToolHive installs no signal handler for this; the embedding program calls `ReopenLogFile`, for example on `SIGHUP`. Use rename-and-reopen rather than `copytruncate`, which loses any event written between the copy and the truncate.

#### Log Output Format

Audit events are logged as structured JSON objects, one per line. Each line
the audit middleware and the composite-tool workflow auditor write also
carries `"level": "AUDIT"`, `"logger": "audit"`, `"msg": "audit_event"` and a
`time` key, which the example below leaves out; select those records in a log
pipeline with `logger=audit`. The lines are written by toolhive-core's audit
handler middleware (`audit.HandlerMiddleware`), unless an embedder routes the
events through its own logger (see
[Embedder-supplied logger](#embedder-supplied-logger) below).

The `obo_token_exchange` events of the On-Behalf-Of middleware and the vMCP
OBO auth strategy are written by a separate logger: they carry
`"level": "AUDIT"` but no `logger` key, are not routed to an embedder-supplied
logger, and carry no `metadata.extra.request_id`. Select them with
`type=obo_token_exchange`.

Like every audit event, they are written only when audit is enabled: for the
proxy middleware, when the run configuration has audit configured; for the vMCP
strategy, when the vMCP configuration has an `audit` block. The gate is the
presence of the block, as for the audit middleware, so `audit: {enabled: false}`
still turns it on. The event goes where the audit middleware's events go, to the
configured `logFile` or to stdout, and follows the same event filter: it is not
written when `excludeEventTypes` lists `obo_token_exchange`, or when `eventTypes`
is set and omits it. An embedder that builds the strategy itself, or the
outgoing-auth registry, turns the event on with `strategies.WithOBOAudit` or
`factory.WithAudit`, which also take the logger to write it to; it then applies
the audit configuration's event filter itself. Each event is written for a
conditional-access or claims challenge, with outcome `denied`:

- `subjects.user_id` is the user's Entra object id, the `oid` claim, and is
  recorded only when it is a GUID, written in lower case. The `oid` claim is read
  from the inbound token that the authentication middleware has validated; only
  its GUID shape is checked here. For a token that ToolHive's own authorization
  server issued, which has no `oid`, it is the value of the token's
  `https://toolhive.dev/upstream_subject` claim when that claim is keyed on `oid`
  and its `iss` is the issuer of the tenant in the exchange's token URL
  (`<authority>/<tenant>/v2.0`, as `entra.IssuerFromTokenURL` derives it). That
  needs the tenant in the token URL to be the tenant GUID on the authority that
  issues the tokens: a tenant named by a domain name, `common` or
  `organizations`, or a token URL behind a path-prefixed gateway, derives an
  issuer that no token carries, so such a token gets no `user_id` from
  `upstream_subject`.
- `subjects.issuer` is the one canonical v2.0 issuer of the tenant the `user_id`
  belongs to, `<authority>/<tenant>/v2.0`, and is recorded only together with a
  `user_id`. The authority is the one of the exchange's token URL, so a
  sovereign cloud or a path prefix follows the configuration, written with a
  lower-case scheme and host and no trailing slash. For an `oid` claim the
  tenant is the token's `tid` claim, written in lower case; a token with no
  `tid`, or a `tid` that is not a GUID, gets no `issuer`. For an
  `upstream_subject` claim the issuer is the one of the token URL, which the
  claim's `iss` already has to match, with its tenant also written in lower
  case. The token's own `iss` claim is not copied, because it differs between
  token versions: a v1 access token names
  `https://sts.windows.net/<tenant>/` where a v2.0 token names the
  `login.microsoftonline.com` form, so copying it would give one user two
  `issuer` values. An object id is unique only within its tenant (a guest user
  has a different `oid` in each tenant), so `issuer` and `user_id` together
  identify the user. The value is cut to 256 characters.
- `subjects.principal_kind` is `user`, and `subjects.user` is the display name,
  cut to 256 characters, when the identity has one. The `sub` claim is not
  recorded, because Entra issues a different `sub` to each application. An
  identity with no object id is still recorded, without a `user_id` or `issuer`.
  The audit middleware's events for the same request name the user by the
  token's `sub`, so `user_id` differs between the two event types for one user.
- `metadata.extra` holds `reason` (`interaction_required`), `http_status`,
  `claims_challenge_present`, and `oauth_error`, which is one of
  `interaction_required`, `invalid_grant`, `invalid_client` and
  `unauthorized_client`, or `other` for any code the exchanger does not
  classify. It never holds the provider's error description, the user token,
  the client secret, or the claims challenge itself.

The default logger of the audit middleware and the workflow auditor counts
every audit line it fails to write, in full or in part, on the `stacklok.audit.write.failures` counter (no attributes;
Prometheus exports it as `stacklok_audit_write_failures_total`). It is
registered on the process's global OpenTelemetry meter provider, so `thv`,
the proxy runner and the vMCP export it whenever telemetry is enabled. A
failed write is not logged and does not fail the request, so alert on any
increase of this counter to detect lost audit records. An embedder-supplied
logger is not counted, unless its handler counts its own failures (see
[Observability](observability.md#audit-metrics)).

```json
{
  "audit_id": "01be8d47-3ab0-4aa9-ad14-bd5bb408005d",
  "type": "mcp_tool_call",
  "logged_at": "2025-12-15T10:38:32.164124Z",
  "outcome": "success",
  "component": "vmcp-server",
  "source": {
    "type": "network",
    "value": "192.168.1.100",
    "extra": {
      "user_agent": "mcp-client/1.0",
      "request_id": "5d2c1a9e3b7f4e8a",
      "forwarded_for": "203.0.113.9"
    }
  },
  "subjects": {
    "user_id": "user123",
    "user": "john.doe@example.com",
    "client_name": "my-mcp-client",
    "client_version": "1.0.0"
  },
  "delegation": {
    "chain": [
      {"iss": "https://auth.example.com", "sub": "agent-client-1"},
      {"sub": "agent-client-2"}
    ],
    "truncated": false,
    "omitted": 0,
    "malformed": false
  },
  "target": {
    "endpoint": "/messages",
    "method": "POST",
    "type": "tool",
    "name": "weather_tool"
  },
  "metadata": {
    "extra": {
      "duration_ms": 150,
      "transport": "streamable-http",
      "response_size_bytes": 1024,
      "request_id": "0b6f6f0e-8f8e-4c1e-9a43-6a1f6f3c2d7b"
    }
  },
  "data": {
    "request": {"location": "New York"},
    "response": {"temperature": "22°C", "humidity": "65%"}
  }
}
```

**Field Descriptions** (identity mode, the default; an auditor in builder
mode writes the differences described in
[Builder mode](#builder-mode-embedder-supplied-actor)):

- `audit_id`: Unique identifier for the audit event (UUID format)
- `type`: Event type (one of the event types listed above)
- `logged_at`: ISO 8601 timestamp when the event was logged
- `outcome`: Result of the operation (`success`, `failure`, `denied`, `error`,
  `application_error`). `application_error` marks a 2xx response whose JSON-RPC
  body has a top-level `error` object; it is controlled by
  `detectApplicationErrors` (on by default) and adds `jsonrpc_error_code` and
  `jsonrpc_error_message` (cut to 256 bytes) to `metadata.extra`. Detection
  reads the first 512 bytes of the response, independent of
  `includeResponseData` and `maxDataSize`: an error is found whenever the
  `error` key and the opening `{` of its object fall within them, and the code
  and message are recorded when they too were read in full, otherwise they are
  `0` and empty. In a `text/event-stream` response, detection reads the first
  512 bytes of each event's data instead, one event after another until one is
  an error, so notifications the server sends before its response do not hide
  it. A stream opened with a `GET`, where the responses of the legacy SSE
  transport arrive, is not inspected. When a response is
  cut short by a handler panic (including `http.ErrAbortHandler` when a client
  disconnects mid-response), the audit middleware still records the event in a
  `defer` — with outcome `failure` for `http.ErrAbortHandler` and `error` for
  any other panic — before re-panicking so `net/http` or an outer recovery
  middleware handles it as usual.
  An `events/stream` request answered with a `text/event-stream` push stream
  is the exception: it is recorded once, at the first complete SSE event with
  a non-empty `data:` payload, because the stream lasts until the client closes
  it. Headers, flushes, comments and priming events (an id with empty data) do
  not count, and are not kept in memory: lines other than `data:`, such as
  comments and `id:` or `event:` fields, are dropped as they arrive, however
  long. Lines may end with CRLF, LF or a lone CR, and an event split across
  writes is read whole; one whose data, or unfinished `data:` line, passes 512
  bytes before it completes is recorded as it stands, with the error detection
  reading the data received so far. A stream that ends before its first event
  completes is recorded when it ends, with the error
  detection reading that event's data, not the SSE framing. By then authentication
  and authorization have decided, so the record carries the caller's identity
  and the event name, and a first event that is a JSON-RPC error is recorded as
  an `application_error`. Closing the stream writes no second record, and in
  particular no `failure`. The duration and response size are those at the
  moment the stream opened. The request is
  identified by its parsed JSON-RPC method, not by the `Mcp-Method` header. Any
  other answer to `events/stream`, such as a 403 denial or a JSON-RPC error
  sent as `application/json`, is recorded when it completes, like any other
  request.
- `component`: Service/component that generated the event
- `source`: Information about the request source
  - `type`: Source type (`network` for HTTP requests)
  - `value`: Address of the connection the request arrived on (from the
    connection's remote address). Behind a proxy or load balancer this is the
    proxy's address. `X-Forwarded-For` and `X-Real-IP` are never used for it,
    because a client can set them. To find the original client behind a
    proxy, either:
    - join the event's `source.extra.request_id` to the proxy's access log.
      This works only when the proxy sets `X-Request-ID`, forwards it
      upstream, and logs it, and keeps its access log as long as the audit
      log. Envoy does this by default; nginx needs
      `proxy_set_header X-Request-ID $request_id;` and `$request_id` in its
      `log_format`. Some load balancers, such as the AWS Application Load
      Balancer and the Google Cloud load balancers, set no `X-Request-ID`.
    - or read `source.extra.forwarded_for`. When the proxies in front of
      ToolHive are known to append one entry each, the client is the entry
      that many places from the right end
  - `extra`: Additional source metadata, as the request arrived at the audit
    middleware (an inner middleware that rewrites these headers, such as
    header forwarding to a remote server, does not change them):
    - `user_agent`: The `User-Agent` header
    - `request_id`: The `X-Request-ID` header. It is the client's claim: a
      client can set it to any value, unless a proxy in front of ToolHive
      replaces it. It is never used as `metadata.extra.request_id`
    - `forwarded_for`: The `X-Forwarded-For` header, every header line
      joined with `, `. It is the client's claim: a client can put any
      entries in it, and only the entries a trusted proxy appended, at the
      right end, can be relied on. A value over 512 bytes keeps its last 512
      bytes, starting at the first whole entry within them
- `subjects`: Information about the authenticated user/client
  - `user_id`: User subject identifier from JWT
  - `user`: User display name or identifier, falling back in order: `name`,
    `preferred_username`, `email`, `sub` (subject); defaults to `anonymous`
    only when unauthenticated (no identity present) or none of those fields
    are populated
  - `client_name`: MCP client name (from JWT claims)
  - `client_version`: MCP client version (from JWT claims)
  - Additional keys from [configured identity claims](#additional-subject-claims)
    or from a subject enricher, when a vMCP embedder sets one
    (see [Embedder-supplied subjects](#embedder-supplied-subjects) below)
- `delegation`: RFC 8693 delegation chain (toolhive-core's canonical schema),
  present only when the caller authenticated with a delegated token (i.e. the
  JWT carries an `act` claim). A token a SPIFFE workload obtained by
  exchanging its own `client_credentials` token has no `act` claim, so the
  field is omitted for it
  - `chain`: Delegation hops, outermost (most recent) first — `chain[0]` is
    the direct delegate that presented the token. Always an array, never
    null; empty when `malformed` is `true` and no hop could be parsed at all
    - `iss`: The hop's issuer (from the `act` claim's `iss` member), when
      present and a string. Omitted otherwise
    - `sub`: Acting party identifier (from the `act` claim's `sub` member),
      when present and a string. Omitted otherwise. A non-string `iss` or
      `sub` leaves the field out and flags the chain `malformed` instead.
      Any other `act` claim members are deliberately never serialized
      (data minimization per RFC 8693 §6); per OpenID Connect Core §5.7 the
      (`iss`, `sub`) pair is the stable actor identifier
  - `truncated`: `true` when the chain exceeded the configured maximum depth
    (`maxDelegationDepth` in the audit config, default 16, toolhive-core's
    default) and inner hops were dropped; the outermost hops — including
    `chain[0]`, the current actor — are always kept. Always present. The
    default is above ToolHive's own minting cap of 10 hops, so a recorded
    chain longer than 10 hops was not minted by ToolHive. The default was 10
    before, so with the default `truncated: true` now means more than 16 hops
    rather than more than 10: an alert on `truncated` as the "longer than
    ToolHive mints" signal no longer fires for chains of 11 to 16 hops, which
    are recorded in full; alert on the chain length instead. The CRD default
    was 10 before too. The API server writes a CRD default into an object
    when it is created or updated, and fills a missing field with the current
    default when it reads the object. So an existing `VirtualMCPServer`
    whose `audit` block was written with the old default keeps a stored
    `maxDelegationDepth` of 10 until the field is edited or removed, while
    one whose stored `audit` block has no `maxDelegationDepth` gets 16
  - `omitted`: Number of well-formed hops dropped due to the depth cap.
    Always present; `0` when nothing was dropped
  - `malformed`: `true` when the token's `act` claim violated RFC 8693
    conformance somewhere in the chain (non-object `act`, non-string `iss`
    or `sub`). Always present. Hops already parsed before the violation are
    still reported alongside it. A malformed value sitting immediately past
    the depth cap flags `malformed` but is not a countable hop for `omitted`
  - `malformedReason`: Low-cardinality label for the first conformance
    violation encountered (`act_not_object`, `nested_act_not_object`,
    `iss_not_string`, `sub_not_string`). Present only when `malformed` is
    `true`
- `target`: Information about the operation target
  - `endpoint`: HTTP endpoint path
  - `method`: HTTP method
  - `type`: Target type (`tool`, `resource`, `prompt`, `endpoint`)
  - `name`: MCP resource identifier (tool name, resource URI, etc.)
- `metadata.extra`: Additional operational metadata
  - `duration_ms`: Request duration in milliseconds
  - `transport`: Transport type (`sse`, `streamable-http`, `http`)
  - `response_size_bytes`: Response body size (when capturing response data)
  - `request_id`: The request id the request context carries, present only
    when one was set. A program that embeds the audit middleware generates it
    and stores it with toolhive-core's `audit.ContextWithRequestID` in a
    middleware that wraps the audit middleware; an id set inside the audit
    middleware is never seen. Composite-tool workflow and step events carry
    the request id of the context they are logged with. `thv`, the proxy
    runner and the vMCP set none, and a client-sent `X-Request-ID` is never
    used as this id (it is in `source.extra.request_id`)
  - `trace_id`, `span_id`: W3C trace and span IDs of the request (present only when the request carries a valid span context, such as an inbound `traceparent` with tracing enabled)
  - `denial_reason`: Why an inner check refused the request, when it names a reason. A fixed string that never carries request data. Present only on denied events, including the `sse_connection` event of a refused stream-opening GET. The values are:
    - `invalid_token`: the token validator answered 401, for a missing token, a token it did not accept, or a token session whose upstream credentials are unusable. Recorded when the audit middleware wraps the authentication middleware, as in the vMCP
    - `policy_denied`: the authorization middleware, or the vMCP's authorization gate, refused the request with 403. A request the authorization middleware refuses with 400, because it carries no parsed MCP message or because the arguments it would authorize hold a number a float64 round trip changes, is denied with no reason, and so is a vMCP insufficient-scope refusal (the scope challenge), including the tool-result rendering that answers HTTP 200
    - `unsupported_method`: the authorization middleware refused the request with 403 because its method has no authorization rule (methods not listed in its method table are denied by default), before any policy was consulted
    - `events_webhook_refused`: ToolHive refused an MCP Events `events/subscribe` or `events/unsubscribe` itself, answering `-32024`, because the MCP server cannot see which caller sent it (see [Events](authz.md#events-mcp-events-extension)). On the legacy SSE proxy it is recorded also when the refusal could not be queued on the session's stream and the POST got 503; `events_push_unsupported`: the legacy SSE proxy refused an `events/stream`, answering `-32026`, because it cannot deliver its notifications
    - a vMCP call-binding refusal: `token_reused` or `token_expired`, answered with 401, or `arguments_mismatch`, answered with 403

    The vMCP loopback Host guard's 403 is denied with no reason too. A 401 or 403 that a backend returned has no `denial_reason`: the call reached the backend.
  - `admitted_after_expiry`: `true` when the token validator accepted the request's access token after it expired, as a message of a vMCP call that outlived its token. Present only on such events, whether the vMCP then admitted or refused the request, including the stream-open (`sse_connection`) event of a GET
  - `operation_id`: on an `admitted_after_expiry` event, the operation ID from the token's `mcp_tool_call` entry, which names the call the message belongs to
- `data`: Captured request/response data (only present if enabled)
  - `request`: Request body (parsed as JSON if possible; otherwise the string, or `"[OMITTED: request body is not valid JSON]"` when it contains a `{`)
  - `response`: Response body (parsed as JSON if possible, otherwise string)

#### Additional subject claims

Set `additionalSubjectClaims` in the audit configuration to include selected
claims from the authenticated identity on request and composite-tool workflow
events. For example, on a `VirtualMCPServer`:

```yaml
spec:
  config:
    audit:
      enabled: true
      additionalSubjectClaims: [tenant_id]
```

If a caller authenticated with `tenant_id: "acme"`, its `tools/call` event
includes `subjects.tenant_id: "acme"` alongside the tool name in `target.name`.
This does not require request or response body logging. It does not read tool
arguments, change authorization, or forward any claims to a backend.

Names match top-level claim keys exactly. Missing, empty, and non-string values
are omitted, as are claims on requests without an identity. The claim source is
the gateway's authentication middleware: OIDC supplies validated identity claims;
local and anonymous auth supply their own synthetic identity fields, not OIDC claims.
Select identifiers suitable for your audit log: identity mode records the
values verbatim. In [builder mode](#builder-mode-embedder-supplied-actor),
each string is capped at 256 encoded bytes, and configured claims share the
extra-subject key and byte limits with embedder-supplied subjects. Check
`metadata.extra.truncated` for values that were shortened or omitted.
An omitted or empty list leaves existing output unchanged. Reserved subject
keys cannot be supplied this way, even when absent from the event. If an
embedder supplies a nonempty value for the same extra key, its value wins.

#### Embedder-supplied subjects

A program that embeds vMCP can add its own caller attributes to `subjects`
by setting `AuditSubjectEnricher` (an `audit.SubjectEnricher`) on
`server.Config`, or on both `server.ServerConfig` and `core.Config` when it
calls `core.New` and `server.Serve` directly. Typical keys are the OAuth
client id the token was issued to (`client_id` per RFC 9068, `cid` on Okta,
`azp` on Entra), a workload-versus-user marker, or an internal user id.

```go
cfg.AuditSubjectEnricher = func(ctx context.Context) map[string]string {
	id, ok := auth.IdentityFromContext(ctx)
	if !ok {
		return nil
	}
	cid, _ := id.Claims["azp"].(string)
	return map[string]string{"client_id": cid}
}
```

- It is set from Go only. It has no key in the audit configuration file.
- It applies to the per-request MCP events and to the composite-tool
  workflow events.
- It runs only when `AuditConfig` is set, once per event that passes the
  event-type filter.
- It reads the caller with `auth.IdentityFromContext(ctx)`, which returns
  false when the caller is unauthenticated. The auditor attaches the identity
  to `ctx` itself, so this works even though the audit middleware runs outside
  the auth middleware. On composite-tool workflow events the caller is the
  identity passed to `core.VMCP.CallTool`, even when `ctx` carries none or a
  different one.
- It must be fast, must not block, and must be safe for concurrent use:
  composite-tool workflow steps call it from parallel goroutines. A panic is
  recovered, and the event is still written without the enricher's subjects.
  In identity mode every panic is logged at ERROR with the event type and a
  stack trace. In [builder mode](#builder-mode-embedder-supplied-actor) the
  first panic of each auditor is logged that way and later ones at DEBUG,
  bounded separately from the actor resolver's panics. The logged panic value
  is cut to 256 bytes.
- Returned keys are added to `subjects`. Empty keys and values are dropped.
  The keys the auditor writes itself (`user`, `user_id`, `client_name`,
  `client_version`) are reserved: the enricher can neither overwrite nor
  supply them.
- With no enricher set, only the configured additional claims, if any, are added.

#### Embedder-supplied logger

A program that embeds ToolHive can route the events of the audit middleware
and the composite-tool workflow auditor through its own `*slog.Logger`, for
example one whose handler is built with toolhive-core's
`audit.HandlerMiddleware`, so that ToolHive's audit events and its own reach
the same audit handler. Pass `audit.WithLogger(logger)` to
`audit.NewAuditorWithTransport`, `audit.NewWorkflowAuditor` or
`audit.NewAuthServerAuditor`, or, for the vMCP, set `AuditLogger` on
`server.Config`, or on both `server.ServerConfig` and `core.Config` when it
calls `core.New` and `server.Serve` directly.

- It is set from Go only. It has no key in the audit configuration file.
- Every event of those auditors, including the `sse_connection` event of a
  stream and every composite-tool workflow and step event, is logged to it at
  `audit.LevelAudit`. The `obo_token_exchange` events are not (see
  [Log Output Format](#log-output-format)). The logger's handler decides where the event is written
  and how it is marked: ToolHive adds no `logger=audit` key of its own.
- The auditor then opens no log writer, so closing it releases nothing.
- An audit configuration that sets `logFile` is rejected when a logger is
  given, and no file is opened: the logger decides where events go.
- On the vMCP it has no effect when `AuditConfig` is nil.

#### Builder mode: embedder-supplied actor

By default the audit middleware and the workflow auditor build their events
in **identity mode**, as described above: `subjects` come from the request's
identity, and `user` is `anonymous` when there is none. `thv`, the proxy
runner, the operator and the vMCP's own entry points always use identity
mode.

A program that embeds ToolHive can switch an auditor to **builder mode** by
giving it an actor resolver: `audit.WithActorResolver(resolver)` on
`audit.NewAuditorWithTransport` or `audit.NewWorkflowAuditor`, or, for the
vMCP, `AuditActorResolver` on `server.Config`, or on both
`server.ServerConfig` and `core.Config` when it calls `core.New` and
`server.Serve` directly. The resolver, toolhive-core's
`coreaudit.ActorResolver func(ctx context.Context) (coreaudit.Actor, bool)`,
maps the caller to a toolhive-core audit `Actor`:

```go
cfg.AuditActorResolver = func(ctx context.Context) (coreaudit.Actor, bool) {
	id, ok := auth.IdentityFromContext(ctx)
	if !ok {
		return coreaudit.Actor{}, false
	}
	iss, _ := id.Claims["iss"].(string)
	return coreaudit.NewUserActor(id.Subject, iss), true
}
```

ToolHive does not map identities to an `Actor` itself, because only the
embedder knows which claim its users are keyed on. The auditor attaches the
identity it resolved to `ctx` before calling the resolver, so the resolver
works when the audit middleware wraps the authentication middleware, as in
the vMCP. There, an `Actor` that the authentication middleware stores in its
own context never reaches the auditor. An embedder whose authentication
middleware runs outside the audit middleware and stores the `Actor` with
toolhive-core's `coreaudit.ContextWithActor` can use toolhive-core's
`coreaudit.ContextActorResolver`.

In builder mode every event is built with toolhive-core's
`audit.EventBuilder` and passes toolhive-core's `audittest` conformance
checks, with ToolHive's event types (`mcp_*`, `sse_connection`,
`http_request`, `vmcp_workflow_*`) as its shipped legacy types:

- `subjects` hold the actor keys of the resolver's `Actor`
  (`principal_kind`, `user_id`, `issuer`, and `user`, `client_id`,
  `client_name`, `client_version` or `token_fingerprint` only when the `Actor`
  sets them). The resolver is the only
  actor source: an `Actor` the context carries is ignored unless the resolver
  returns it. Configured identity claims and a subject enricher can add only
  keys outside that set.
- `metadata.extra.schema_version` is `1`, and `target.id` is the MCP resource
  id when there is one, otherwise the endpoint path, or the step or workflow
  id of a workflow event. Every other target, source and `metadata.extra` key
  of identity mode is kept, `trace_id` and `span_id` among them, except
  `denial_reason`.
- A request that a check inside the audit middleware refused and marked (the
  token validator's 401s, `invalid_token`; the authorization middleware's and
  the vMCP gate's policy denials, `policy_denied`; the authorization
  middleware's refusal of a method it has no rule for, `unsupported_method`;
  the proxy's own refusals of MCP Events webhook and push requests,
  `events_webhook_refused` and `events_push_unsupported`; the vMCP call binding's
  refusals; the vMCP scope challenge and loopback Host guard, with no reason)
  is a **refusal**: one
  event with outcome `denied`, the marked reason in `metadata.extra.reason`
  (absent for a refusal with no reason), and a `local` source, since behind a
  proxy the connection address does not tell callers apart. It is built for
  the resolved `Actor`, or for an anonymous one (`principal_kind:
  anonymous`, no `user_id`) when there is none.
- A 401 or 403 that a backend returned is not a refusal, since the call ran:
  it is recorded every time with outcome `denied` and the network source.
- A JSON-RPC error inside a 2xx response has outcome `failure` and
  `metadata.extra.reason` `application_error`, since builder mode keeps the
  outcome set closed. `jsonrpc_error_code` and `jsonrpc_error_message` stay.
- A request with no authenticated identity that fails with outcome `error`,
  such as a 5xx, is written for an anonymous actor.
- Any other request with no valid `Actor` writes **no event**. toolhive-core's
  `stacklok.audit.event.errors` counter counts it with reason `no_actor`, and
  nothing is logged per request: an unresolved actor is a resolver defect,
  which the embedder's own tests should catch. An `Actor` for which toolhive-core's
  `Actor.Valid` reports false (the zero `Actor`, or a non-anonymous one with
  no user id) counts as none, and so
  does a resolver panic, which is recovered: the first is logged at ERROR with
  the event type and a stack trace, and later ones at DEBUG, so a resolver
  that always panics cannot flood the operator log. A resolver that returns an
  anonymous `Actor` gets events only for denied and error outcomes; any other
  event is not written and is counted with reason
  `anonymous_invalid_outcome`, so a resolver should report no actor for a
  caller it cannot name. The request is served either way.
- Besides the identity-mode keys, `metadata.extra` can carry `schema_version`
  (always), `reason`, `request_id` (from the context, as in identity mode),
  `truncated` (each value toolhive-core's builder cut or dropped to keep the
  line within its size limit, with its field and original length), and on
  refusal summaries `suppressed` and `suppressed_by_type` (see the limiter
  below). A non-refusal event that toolhive-core splits because its
  delegation chain does not fit in one line carries `part`, `parts` and
  `hop_offset` on every event of the set, and `cause`, the first event's
  audit id, on each continuation. A refusal is never split.
- The resolver runs once per event, on the request path: it must be fast,
  must not block, and must be safe for concurrent use.

Any caller, an unauthenticated one included, can cause refusals, so an
embedder can bound them with toolhive-core's `audit.RefusalLimiter`:
`audit.WithRefusalLimiter(limiter)` on `audit.NewAuditorWithTransport`, or
`AuditRefusalLimiter` on the vMCP's `server.Config` or `server.ServerConfig`.
Without a limiter, every refusal is written. Either way every other event,
the anonymous `error` events among them, is written directly to the
auditor's logger every time, so a flood of 401s cannot suppress it.

With a limiter:

- Refusals by one actor of one type and reason on one target (its type and
  `id`, the MCP resource id or the endpoint path) within a minute are written
  once, followed, when the minute ends, by one summary of the same type whose
  `metadata.extra.suppressed` counts the rest. A caller refused on many
  targets, such as many endpoint paths, gets one event per target: an
  authenticated caller is accountable, so every target appears. The limiter
  holds windows for at most 10,000 keys (`audit.MaxRefusalKeys`); while it
  holds that many, refusals for new keys are written with no bound.
  Additional subject claims are not part of the grouping key. The summary
  carries the first refusal's subjects, so the same actor refused under two
  different `tenant_id` values can produce one summary. Do not attribute its
  suppressed count to the tenant shown on that summary.
- Anonymous refusals share one budget of 100 lines a minute: at most 99
  refusal events, then one overflow summary when the minute ends that counts
  the rest. The summary has type `audit.anonymous_refusal.overflow`, outcome
  `denied` and an anonymous actor, with `metadata.extra.suppressed` (the
  total) and `suppressed_by_type` (the count per event type, naming at most
  32 types and counting the rest under `other`).

Setting up the limiter:

- The embedder builds one limiter per process, on the same logger it passes
  as the audit logger (the limiter writes refusals and summaries with its own
  logger), with the auditor's component name (the audit config's
  `component`, or `toolhive-api` when it is empty) and the default source
  name, the host name, which the auditor's own events use, so the summaries
  carry the same values. It shares the limiter across every auditor and
  closes it on shutdown, which writes the pending summaries. Stopping a
  server or closing an auditor does not close it.
- The limiter needs an actor resolver: an auditor in identity mode writes no
  refusals, so `audit.NewAuditorWithTransport`, and the vMCP's handler, refuse
  a limiter without one. The workflow auditor writes no refusals and ignores
  it.
- The embedded auth server's auditor (`audit.NewAuthServerAuditor`) also
  takes `audit.WithRefusalLimiter`, and needs no actor resolver, since each
  call names its actor. It writes its refusals and every anonymous event
  through the limiter, which passes an open endpoint's anonymous success
  straight through without counting it. Its component defaults to
  `toolhive-authserver`, so a shared limiter's summaries name the component
  it was built with. Without a limiter it builds its own on its logger and
  closes it when the auditor is closed, so its refusals are bounded either
  way.

#### CLI Usage

**With audit configuration file**:
```bash
thv run --transport sse --name my-server --audit-config audit.json my-image:latest
```

**Minimal audit configuration (stdout)**:
```bash
thv run --transport sse --name my-server --audit-config <(echo '{"component":"my-service"}') my-image:latest
```

**Event filtering example**:
```json
{
  "component": "api-gateway",
  "eventTypes": ["mcp_tool_call", "mcp_resource_read"],
  "excludeEventTypes": ["mcp_ping"],
  "includeRequestData": true,
  "includeResponseData": true,
  "maxDataSize": 2048
}
```

### 11. Recovery Middleware

**Purpose**: Catches panics in HTTP handlers and returns a clean HTTP 500 error response.

**Location**: `pkg/recovery/recovery.go`

**Availability**: All components (`thv`, `thv-proxyrunner`, `vmcp`)

**Responsibilities**:
- Recover from panics in downstream handlers and middleware
- Log the panic message and full stack trace for debugging
- Return HTTP 500 Internal Server Error to the client
- Prevent server crashes from unhandled panics

**Behavior**:
- On the `vmcp` path it is applied explicitly as the outermost wrapper and catches panics from the entire chain. On the `thv`/`thv-proxyrunner` path it is appended last to the config slice, which makes it the innermost wrapper: it catches panics from the proxy handler, but not from middleware that wrap it
- The embedded authorization server's routes (`/oauth/*` and the authorization server's `/.well-known/*` endpoints) are mounted outside the MCP chain: on vMCP's mux, on the proxy runner's prefix handlers, and on the auth server's own TLS listener. `authserver.New` therefore wraps its handler in a per-request ID, its own recovery middleware and the body-size limit, in that order, so a panic in an auth server handler, before it has written a response, also returns 500 and logs one ERROR line instead of dropping the connection
- Logs one ERROR line (`panic recovered`) with the panic value, request method, path and stack trace, through the `slog` default logger in effect when the panic is recovered
- Records the panic on the request's OTel span (with a generic message) and reports it to Sentry when Sentry is configured
- Re-panics `http.ErrAbortHandler` without logging it, so `net/http` closes the connection as designed
- Returns generic "Internal Server Error" message (no sensitive details exposed)

**Configuration**: None required. This middleware is always present and has no configurable parameters.

**Note**: Recovery middleware has no cleanup requirements (`Close()` is a no-op).

### 12. Header Forward Middleware

**Purpose**: Injects custom headers into requests before they are forwarded to remote MCP servers.

**Location**: `pkg/transport/middleware/header_forward.go`

**Availability**: `thv` and `thv-proxyrunner` only (not used by `vmcp`)

**Responsibilities**:
- Inject configured headers into outgoing requests to remote MCP servers
- Validate headers against a security blocklist
- Pre-canonicalize header names at creation time for efficiency
- When it forwards a fixed `Authorization`, answer `events/subscribe` and `events/unsubscribe` from an authenticated caller with JSON-RPC error `-32024` (Forbidden) instead of forwarding them: every caller reaches the server as the same principal, so their webhook subscriptions would not be kept apart. The token injection of `--remote-auth` does the same (see [Events](authz.md#events-mcp-events-extension)). An authenticated caller is one whose identity carries a token, which every authenticator that identifies callers sets today; one that identified callers without a token would count as unauthenticated here and not be refused. Both refuse by the parsed method and the caller's identity, so a RunConfig whose pre-built middleware chain has `auth` and shares a credential this way is refused at startup unless `auth` and `mcp-parser` both come before it; the chains ToolHive builds always have them. A chain with no `auth` starts and forwards these methods under the shared credential, as every caller is then unauthenticated (see the limits in [Events](authz.md#events-mcp-events-extension))

**Configuration**:
- `AddHeaders`: Map of header names to values to inject into requests

**Restricted Headers**:

The following headers cannot be configured for forwarding due to security concerns:

| Category | Headers |
|----------|---------|
| Routing manipulation | `Host` |
| Hop-by-hop (RFC 7230, 7540) | `Connection`, `Keep-Alive`, `Te`, `Trailer`, `Upgrade`, `Http2-Settings`, `Close` |
| Proxy headers | `Proxy-Authorization`, `Proxy-Authenticate`, `Proxy-Connection` |
| Request smuggling vectors | `Transfer-Encoding`, `Content-Length` |
| Identity spoofing | `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-Ip` |

**Behavior**:
- Returns a no-op middleware if no headers are configured
- Logs configured header names at startup (never logs values for security)
- Warns if `Authorization` header is configured (ensure value is appropriate for target)
- Returns error if any restricted header is configured

A client cannot remove injected headers by naming them in its `Connection` header; see [Client `Connection` header](#client-connection-header).

**CLI Usage**:

```bash
# Add custom headers when proxying to a remote MCP server
thv proxy my-server --target-uri https://mcp.example.com --remote-forward-headers "X-Custom-Header=value" --remote-forward-headers "X-API-Key=secret"
```

### 13. Instructions Middleware

**Purpose**: Sets the `instructions` an MCP endpoint returns to clients. Clients add server instructions to the model's context while the server is connected, so an operator can add policy or usage guidance without changing the server.

**Location**: `pkg/mcp/instructions_middleware.go`, with the configuration type in `pkg/mcp/instructions`

**Behavior**:

The middleware rewrites the result of a successful `initialize` request and of a successful `server/discover` request, the 2026-07-28 replacement for `initialize`. The mode decides how the configured value combines with the server's instructions:

- `replace`: the value alone.
- `append` (the default): the server's instructions, a blank line, then the value.
- `prepend`: the value, a blank line, then the server's instructions.

When the server returns no instructions, every mode returns the value alone. The value is used without leading and trailing ASCII white space (tab, LF, FF, CR and space), the same white space the CRD's `\S` pattern recognises, and is at most 65536 characters. Other white space, such as a no-break space, is kept as text.

The instructions are guidance for the model, not a sanitiser. `replace` removes the server's own instructions, but the server still reaches the model through its tool descriptions and tool results.

The transport, fixed when the middleware is configured, decides what it reads:

- On Streamable HTTP it reads the response to a POSTed `initialize` or `server/discover` request, as a JSON body or an event stream, and rewrites the result whose id is the request's. It also reads a GET with `Last-Event-ID`, which resumes a stream and may replay that result. The response to any other request passes through unread, with its `Content-Length`, and so does any other GET stream, on which a Streamable HTTP server sends no response. vMCP serves Streamable HTTP only.
- On the legacy SSE transport (transport `sse`, or `stdio` with proxy mode `sse`) the result arrives on the event stream a GET opened, not in the response to the POST. There the middleware reads GET streams and leaves POST responses alone.

The middleware drops the byte order marks an event stream starts with before it reads lines, as clients drop a leading mark, so that the first event's type is read as they read it. It forwards the stream without them, as the tool filter does, so every client then reads the same events.

On the stream that answers a POST, the middleware reads every event, whatever its `event` type, because some clients dispatch every type as a message: the go-sdk legacy SSE client does. The result in an event of any type is rewritten. Only an event without a type or of type `message`, which every client dispatches, ends the search, and after it the rest of the stream passes through unread. A result in an event of another type therefore cannot let a later result through unread. When only an event of another type carried the result, the stream ends with an error event.

A stream a GET opened answers no single request. On the legacy SSE transport it carries every response of the session, and a resumed Streamable HTTP stream may replay any of them. The middleware reads such a stream for as long as it lasts, and rewrites every result that has `protocolVersion`, `serverInfo` or `supportedVersions`, under any spelling a decoder binds to them, whatever its id or `event` type. A decoy result before the real one therefore changes nothing. This costs a check of every event's bytes for the life of the stream: an event that names none of those members, even through JSON escapes or case folding, passes without being decoded, and only the rest is decoded. Events are held until they end, up to 16 MiB, the size the go-sdk lets one event reach by default. An event that grows past that and names none of those members so far is forwarded as it arrives, while its bytes are still checked, so a large tool or resource result reaches the client intact. The limit that remains is on an event over 16 MiB that may name one of them: it is withheld alone, and the stream goes on. When the name shows only after part of the event has been forwarded, that part cannot be recalled, so the middleware ends the event there with a blank line, which every client reads as the end of an event. The client then holds an event cut short, whose bytes name no result member, followed by the error event when the start of the event named the request it answers, and the rest of the event is skipped.

A rewrite sets the result's `instructions` member and keeps every other member as the server sent it. A body the middleware reads loses its `Content-Length`, since the rewrite changes its length. Error responses and responses with a non-2xx status pass through unchanged.

The middleware fails closed, as the tool filter does, so that a server cannot keep the configured text from clients. It withholds a response it reads but cannot rewrite, logs the cause as a warning once per response, and answers with a JSON-RPC error with code `-32603` and the message `internal error`. That covers:

- a body with a content coding or a charset other than UTF-8, or an ambiguous `Content-Type`;
- a 2xx answer to a POSTed `initialize` or `server/discover` that is neither JSON nor an event stream, or that ends without the result, empty bodies included;
- in the response to a POST, a JSON body or an event that has not ended larger than 1 MiB, and on a stream a GET opened, an event larger than 16 MiB that may name a result member;
- an event that may name a result member and has a line that clients split differently: a bare CR, or VT, FF, FS, GS, RS, NEL, U+2028 or U+2029, outside the value of a data line. Every client agrees where an event ends, so the event is decided alone and the events after it are read as usual. Inside a data value these characters do no harm, so a tool result with a pasted paragraph changes nothing, although such an event does not end the search on the stream that answers a POST, since clients that split lines there cannot decode it;
- a result that does not decode as one unambiguous JSON-RPC message, such as one that spells a member twice or in another case, or that is not an object.

A whole body is answered with the error alone, under HTTP 500 with its own `Content-Length`, without the server's status or `Content-Encoding`. For that reason the client receives nothing of a JSON reply, its status included, until the server has sent all of it. An event stream's status and headers are forwarded at once, and the error event takes the place of the event that carried the result. An event whose request cannot be named, or of a type other than `message`, is dropped rather than replaced, since clients that skip that type would read an error in its place as their answer.

Some failures end the response. On the stream that answers a POST, an event over the bound, or an event not yet ended whose server ends lines with a bare CR, ends the stream after an error event. On a stream a GET opened, an event that may name a result member is withheld alone, as above, and the stream goes on. Only a server that ends lines with a bare CR, which leaves no event end that every client agrees on, gets its GET stream ended, once what it sends may name a result member; until then its events are forwarded as they arrive. A GET whose body cannot be read is answered with the error and ends. Whenever a response ends, the middleware returns an error to the handler's next write, so that the handler stops and the client sees the response end instead of waiting on a connection that delivers nothing more.

Like the tool filter, the middleware forwards a request whose response it reads without the client's `Accept-Encoding`, so the backend answers in the clear. A well-behaved server never meets the cases above.

**Configuration**:
- `thv run --instructions-file <path> [--instructions-mode replace|append|prepend]`
- RunConfig: `instructions` with `mode` and `value`
- Operator: `spec.instructions` on MCPServer, MCPRemoteProxy and VirtualMCPServer
- vMCP: `instructions` in the vMCP configuration. A VirtualMCPServer sets `spec.instructions` or `spec.config.instructions`, not both.

**Placement**: Inside the MCP Parser, whose parse names the `initialize` and `server/discover` requests, so the middleware outside it, such as audit and the tool filter, sees the rewritten result. Behind the stdio streamable HTTP proxy, a later handshake is answered from the cached InitializeResult. The cache holds the backend's own result and the middleware rewrites each response, so every client receives the configured text once.

## Data Flow Through Context

The middleware chain uses Go's `context.Context` to pass data between components:

```mermaid
graph LR
    A[Request Context] --> E[+ Audit holder carriers]
    E --> B[+ JWT Claims]
    B --> C[+ Parsed MCP Data]
    C --> D[+ Authorization Result]
    
    subgraph "Audit"
        E
    end
    
    subgraph "Authentication"
        B
    end
    
    subgraph "MCP Parser"
        C
    end
    
    subgraph "Authorization"
        D
    end
```

## Configuration

### Enabling Middleware

The middleware chain is automatically configured when starting an MCP server with ToolHive:

```bash
# Basic MCP server (Authentication + Parsing + Audit)
thv run --transport sse --name my-server my-image:latest

# With authorization enabled
thv run --transport sse --name my-server --authz-config authz.yaml my-image:latest

# With custom audit configuration
thv run --transport sse --name my-server --audit-config audit.yaml my-image:latest
```

### Middleware Order

The middleware order is critical and enforced by the system:

1. **Audit** - Wraps the rest of the chain so every request outcome is logged, including authentication failures (401) and policy denials (403, outcome `denied`). The identity and parsed MCP data are published back to it by the inner middlewares via holder carriers.
2. **Authentication** - Establishes client identity
3. **MCP Parsing** - Must come after authentication to access JWT context
4. **Authorization** - Must come after parsing to access structured MCP data

## Error Handling

Each middleware component handles errors gracefully:

```mermaid
graph TD
    A[Request] --> B{Auth Valid?}
    B -->|No| C[401 Unauthorized]
    B -->|Yes| D{Valid MCP POST envelope?}
    D -->|No| E[400 Bad Request]
    D -->|Yes| F{Authorized?}
    F -->|No| G[403 Forbidden]
    F -->|Yes| H[Process Request]
    
    style C fill:#ffebee
    style G fill:#ffebee
    style H fill:#e8f5e8
```

**Error Responses**:
- `401 Unauthorized` - Invalid or missing JWT token, or a token session whose upstream credentials can no longer be refreshed or are no longer stored
- `403 Forbidden` - Valid token but insufficient permissions
- `400 Bad Request` - Malformed MCP POST envelope or unreadable body
- `413 Request Entity Too Large` - Request body exceeds the configured limit

## Performance Considerations

### Parsing Optimization

The MCP parsing middleware uses efficient strategies:

- **Map-based method handlers** instead of large switch statements
- **Shared envelope admission** using the standard JSON decoder and ambiguity checks
- **POST-only parsing** independent of endpoint path and media type
- **Context reuse** - parsed data shared across middleware

### Authorization Caching

The authorization middleware optimizes policy evaluation:

- **Policy compilation** happens once at startup
- **Entity creation** is optimized for common patterns
- **Result caching** for repeated identical requests (when enabled)

## Monitoring and Observability

### Audit Events

All middleware components contribute to audit events:

```json
{
  "type": "mcp_tool_call",
  "loggedAt": "2025-06-03T13:02:28Z",
  "source": {"type": "network", "value": "192.0.2.1"},
  "outcome": "success",
  "subjects": {"user": "user123"},
  "component": "toolhive-api",
  "target": {
    "endpoint": "/messages",
    "method": "POST",
    "type": "tool",
    "resource_id": "weather"
  },
  "data": {
    "request": {"location": "New York"},
    "response": {"temperature": "22°C"}
  },
  "metadata": {
    "auditId": "uuid",
    "duration_ms": 150,
    "transport": "http"
  }
}
```

### Metrics

Key metrics tracked by the middleware:

- **Request duration** - Time spent in each middleware component
- **Authorization decisions** - Permit/deny rates and reasons
- **Parsing success rates** - MCP message parsing statistics
- **Error rates** - Authentication and authorization failures

## Middleware Interfaces

ToolHive defines two key interfaces that middleware must implement to integrate with the system:

### Core Middleware Interface

All middleware must implement the `types.Middleware` interface defined in `pkg/transport/types/transport.go:24`:

```go
type Middleware interface {
    // Handler returns the middleware function used by the proxy.
    Handler() MiddlewareFunction
    // Close cleans up any resources used by the middleware.
    Close() error
}
```

The `MiddlewareFunction` type is defined as:

```go
type MiddlewareFunction func(http.Handler) http.Handler
```

### Middleware Configuration

Middleware configuration is handled through the `MiddlewareConfig` struct:

```go
type MiddlewareConfig struct {
    // Type is a string representing the middleware type.
    Type string `json:"type"`
    // Parameters is a JSON object containing the middleware parameters.
    Parameters json.RawMessage `json:"parameters"`
}
```

### Middleware Factory Function

Each middleware must provide a factory function that matches the `MiddlewareFactory` signature:

```go
type MiddlewareFactory func(config *MiddlewareConfig, runner MiddlewareRunner) error
```

The factory function is responsible for:
1. Parsing the middleware parameters from JSON
2. Creating the middleware instance
3. Registering the middleware with the runner
4. Setting up any additional handlers (auth info, metrics, etc.)

### Middleware Runner Interface

Middleware can interact with the runner through the `MiddlewareRunner` interface:

```go
type MiddlewareRunner interface {
    // AddMiddleware adds a middleware instance to the runner's middleware chain
    AddMiddleware(name string, middleware Middleware)

    // SetAuthInfoHandler sets the authentication info handler (used by auth middleware)
    SetAuthInfoHandler(handler http.Handler)

    // SetPrometheusHandler sets the Prometheus metrics handler (used by telemetry middleware)
    SetPrometheusHandler(handler http.Handler)

    // GetConfig returns a config interface for middleware to access runner configuration
    GetConfig() RunnerConfig

    // GetUpstreamTokenReader returns an UpstreamTokenReader for identity enrichment.
    // Returns nil if the embedded auth server is not configured.
    GetUpstreamTokenReader() upstreamtoken.UpstreamTokenReader
}
```

## Extending the Middleware

### Adding New Middleware

To add new middleware to the chain:

1. **Implement the Core Interface**: Create a struct that implements `types.Middleware`
2. **Define Parameters Structure**: Create a parameters struct for configuration
3. **Create Factory Function**: Implement a factory function with the correct signature
4. **Register with Runner**: Add your middleware type to the supported middleware map
5. **Update Configuration**: Add middleware to the configuration population logic
6. **Write Tests**: Include comprehensive tests for your middleware

#### Step-by-Step Implementation

**Step 1: Implement the Middleware Interface**

```go
package yourpackage

import (
    "net/http"
    "github.com/stacklok/toolhive/pkg/transport/types"
)

const (
    MiddlewareType = "your-middleware"
)

// MiddlewareParams defines the configuration parameters
type MiddlewareParams struct {
    SomeConfig string `json:"some_config"`
    Enabled    bool   `json:"enabled"`
}

// Middleware implements the types.Middleware interface
type Middleware struct {
    middleware types.MiddlewareFunction
    params     MiddlewareParams
}

// Handler returns the middleware function
func (m *Middleware) Handler() types.MiddlewareFunction {
    return m.middleware
}

// Close cleans up resources
func (m *Middleware) Close() error {
    // Cleanup logic here
    return nil
}
```

**Step 2: Create the Factory Function**

```go
// CreateMiddleware factory function for your middleware
func CreateMiddleware(config *types.MiddlewareConfig, runner types.MiddlewareRunner) error {
    // Parse parameters
    var params MiddlewareParams
    if err := json.Unmarshal(config.Parameters, &params); err != nil {
        return fmt.Errorf("failed to unmarshal middleware parameters: %w", err)
    }

    // Create the actual HTTP middleware function
    middlewareFunc := func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            // Your middleware logic here
            next.ServeHTTP(w, r)
        })
    }

    // Create middleware instance
    middleware := &Middleware{
        middleware: middlewareFunc,
        params:     params,
    }

    // Add to runner
    runner.AddMiddleware(MiddlewareType, middleware)

    // Set up additional handlers if needed
    // runner.SetPrometheusHandler(someHandler)
    // runner.SetAuthInfoHandler(someHandler)

    return nil
}
```

**Step 3: Register with the System**

Add your middleware to `pkg/runner/middleware.go` in the `GetSupportedMiddlewareFactories()` function:

```go
func GetSupportedMiddlewareFactories() map[string]types.MiddlewareFactory {
    return map[string]types.MiddlewareFactory{
        auth.MiddlewareType:                   auth.CreateMiddleware,
        tokenexchange.MiddlewareType:          tokenexchange.CreateMiddleware,
        upstreamswap.MiddlewareType:           upstreamswap.CreateMiddleware,
        mcp.ParserMiddlewareType:              mcp.CreateParserMiddleware,
        mcp.ToolFilterMiddlewareType:          mcp.CreateToolFilterMiddleware,
        mcp.ToolCallFilterMiddlewareType:      mcp.CreateToolCallFilterMiddleware,
        usagemetrics.MiddlewareType:           usagemetrics.CreateMiddleware,
        telemetry.MiddlewareType:              telemetry.CreateMiddleware,
        authz.MiddlewareType:                  authz.CreateMiddleware,
        audit.MiddlewareType:                  audit.CreateMiddleware,
        recovery.MiddlewareType:               recovery.CreateMiddleware,
        headerfwd.HeaderForwardMiddlewareName: headerfwd.CreateMiddleware,
        yourpackage.MiddlewareType:            yourpackage.CreateMiddleware,
    }
}
```

**Step 4: Update Configuration Population**

Add your middleware to `pkg/runner/middleware.go:27` in the `PopulateMiddlewareConfigs()` function:

```go
// Your middleware (if enabled)
if config.YourMiddlewareConfig != nil {
    yourParams := yourpackage.MiddlewareParams{
        SomeConfig: config.YourMiddlewareConfig.SomeConfig,
        Enabled:    config.YourMiddlewareConfig.Enabled,
    }
    yourConfig, err := types.NewMiddlewareConfig(yourpackage.MiddlewareType, yourParams)
    if err != nil {
        return fmt.Errorf("failed to create your middleware config: %w", err)
    }
    middlewareConfigs = append(middlewareConfigs, *yourConfig)
}
```

#### Example: Authentication Middleware Implementation

For reference, here's how the authentication middleware is implemented:

```go
// pkg/auth/middleware.go
func CreateMiddleware(config *types.MiddlewareConfig, runner types.MiddlewareRunner) error {
    var params MiddlewareParams
    if err := json.Unmarshal(config.Parameters, &params); err != nil {
        return fmt.Errorf("failed to unmarshal auth middleware parameters: %w", err)
    }

    // Create token validator
    validator, err := NewTokenValidator(params.OIDCConfig)
    if err != nil {
        return fmt.Errorf("failed to create token validator: %w", err)
    }

    // Create middleware function
    middlewareFunc := createAuthMiddleware(validator)

    // Create middleware instance
    middleware := &Middleware{
        middleware:      middlewareFunc,
        authInfoHandler: createAuthInfoHandler(params.OIDCConfig),
    }

    // Register with runner
    runner.AddMiddleware(auth.MiddlewareType, middleware)
    runner.SetAuthInfoHandler(middleware.AuthInfoHandler())

    return nil
}
```

### Middleware Execution Order

The middleware chain execution order is critical and controlled by the order in `PopulateMiddlewareConfigs()` in `pkg/runner/middleware.go`.

1. **Audit Middleware** (if enabled) - Request logging; wraps everything below so every rejection is audited
2. **Authentication Middleware** (always present) - Validates JWT tokens and extracts claims
3. **Upstream Token Swap Middleware** (if embedded auth server configured) - Swaps ToolHive JWT for upstream IdP token
4. **Token Exchange Middleware** (if enabled) - Exchanges JWT for external service tokens via OAuth 2.0 Token Exchange
5. **Tool Filter Middleware** (if enabled) - Filters available tools in list responses
6. **Tool Call Filter Middleware** (if enabled) - Filters tool call requests
7. **MCP Parser Middleware** (always present) - Parses JSON-RPC MCP requests
8. **Instructions Middleware** (if configured) - Sets the instructions of `initialize` and `server/discover` results
9. **Telemetry Middleware** (if enabled) - Starts the request span; finalizes MCP identity after the inner chain returns
10. **Rate Limit Middleware** (if configured) - Enforces per-identity/tool limits using the parsed request; see [Rate-limited methods](#rate-limited-methods)
11. **Mutating Webhook Middleware** (if configured) - Patches the parsed MCP request and republishes the parse
12. **Validating Webhook Middleware** (if configured) - Approves or denies the (possibly mutated) request
13. **Usage Metrics Middleware** (if enabled) - Tracks tool call counts
14. **Authorization Middleware** (if enabled) - Cedar policy evaluation
15. **Header Forward Middleware** (if configured for remote servers) - Injects custom headers
16. **On-Behalf-Of (OBO) Middleware** (if an `obo` external auth config is referenced) - Exchanges the user's token at Entra and replaces `Authorization`; spliced in from `AdditionalMiddlewareConfigs`
17. **Recovery Middleware** (always present) - Catches panics

**Important Ordering Rules**:
- Audit wraps the whole chain (directly inside the body-size limit): every request that passes the size cap produces an audit event no matter which middleware rejects it. It does not need to run inside auth or the parser — those publish the identity and parsed MCP data back to it via `auth.IdentityHolder` and `mcp.ParsedRequestHolder`.
  - Tradeoff: with `includeRequestData` enabled (default off), audit reads the request body *before* authentication, so unauthenticated requests that will 401 also pay the buffer cost. It checks `maxDataSize` after reading. Configure the request body-size limit to bound that memory use.
- Authentication must come before the other middlewares to establish client identity
- Upstream Token Swap must come after Authentication (requires `tsid` claim) and before Token Exchange (so it can read the original JWT)
- Token Exchange must come after Upstream Swap if both are used (can further transform the upstream IdP token)
- Tool filters should come before MCP Parser to operate on raw requests
- MCP Parser must come before Authorization (provides structured MCP data)
- Instructions must come after the MCP Parser, whose parse names the `initialize` and `server/discover` requests whose results it rewrites. On the CLI flag path, `addCoreMiddlewares` adds Usage Metrics right after the parser when it is enabled, so there Instructions follows Usage Metrics
- Telemetry must come before Rate Limiting so the limiter can annotate the active request span; telemetry finalizes MCP names, attributes, and metrics after downstream processing from the shared parsed-request holder
- Rate Limiting must come before webhooks so rejected traffic does not invoke outbound webhook requests
- Mutating webhooks must come before Validating webhooks and before Authorization, so policy evaluation sees the patched request
- Middleware that rewrites the request body must republish the parsed request via `mcp.RepublishParsedMCPRequest` and refresh `r.ContentLength` — `ParsingMiddleware` deliberately parses only once, so downstream consumers read the refreshed context while outer audit and telemetry wrappers read the refreshed `mcp.ParsedRequestHolder` after the inner chain returns
- Header Forward executes close to the backend handler (innermost position)
- OBO comes after Header Forward and before Recovery, so it has the final say on the outbound `Authorization` header; it needs the identity the Authentication Middleware publishes, which is why the operator requires `oidcConfigRef` alongside an `obo` config
- Recovery is always last in config, making it the innermost wrapper (the chain wraps in reverse config order, so the first entry is the outermost and runs first)
- Body-size limit and Origin validation stay OUTSIDE audit: oversized bodies must be rejected before audit buffers request data, and origin validation is a pre-auth DNS-rebind guard. The transparent proxy's `Connection` header check (see [Client `Connection` header](#client-connection-header)) runs before all of them. Their rejections (400/413/403) are the only ones not audited.
- The list above (steps 1-17) describes the operator/proxyrunner path (`PopulateMiddlewareConfigs` in `pkg/runner/middleware.go`). The CLI flag path (`WithMiddlewareFromFlags` in `pkg/runner/config_builder.go`) has no rate limiting at all, and orders Usage Metrics before the webhooks rather than after (see the comment in `WithMiddlewareFromFlags`) — both paths still run Mutating before Validating webhooks and both before Authorization.

### Rate-limited methods

The rate limit middleware (`pkg/ratelimit/middleware.go`) applies the configured `rateLimiting` buckets to these MCP methods only:

| Method | Limited as |
|--------|------------|
| `tools/call` | the tool `params.name` |
| `events/poll`, `events/stream` (each stream open), `events/subscribe` (refreshes included) | the event `params.name` |

Every other method, including `tools/list`, `events/list` and `events/unsubscribe`, is never limited. Unsubscribing is cleanup and must not be blockable. A limited request over its budget gets HTTP 429 with a `Retry-After` header and a JSON-RPC error with code `429`, whatever its method.

Events have server-level `shared` and `perUser` buckets of their own, with the limits configured for `shared` and `perUser`, kept in separate Redis keys (`shared:events`, `user-event:<user>`). So a client polling at the pace the server sets with `nextPollMs` cannot spend the budget of tool calls, and tool calls cannot starve events; the total a server admits is up to the configured limit for tools plus the same limit for events. A `rateLimiting.tools[]` entry never matches an event, even one with the same name as the tool. Inside the limiter, each request has a key that tells the two apart: an event is keyed `event:<name>`, a tool whose name starts with `event:` or `tool:` is keyed `tool:<name>`, and any other tool is keyed by its name. So a tool literally named `event:x` keeps its own `tools[]` entry and is never mistaken for the event `x`. This key is internal: the Redis buckets of a `tools[]` entry are still named after the tool (`shared:tool:<name>`, `user-tool:<name>:<user>`), so every tool, including one named `event:x` or `tool:x`, keeps the Redis keys it had before events were limited. There is no per-event limit yet.

### Origin validation

The MCP proxies (`thv run`, `thv proxy`, `thv-proxyrunner`) prepend the Origin
middleware (`pkg/transport/middleware/origin`) as a pre-auth DNS-rebind guard
per MCP 2025-11-25 §"Security Warning". A request whose Origin header is
present and not on the allowlist gets HTTP 403 with a JSON-RPC error body;
a request without Origin passes. `--allowed-origins` on `thv run` and
`thv proxy`, or the RunConfig `allowed_origins` field (which is how
`thv-proxyrunner` receives it), sets the allowlist. A loopback bind with no `--allowed-origins` derives `http://localhost:PORT`,
`http://127.0.0.1:PORT` and `http://[::1]:PORT`. An empty RunConfig `host`
(for example in a file passed to `thv run --from-config`) means `127.0.0.1`,
for both the proxy's listener and its Origin allowlist.
A non-loopback bind without `--allowed-origins` skips the middleware and logs
a WARN.

The `thv serve` management API and the `thv llm` proxy use a stricter variant
that also rejects cross-site requests without an Origin; see
[Deployment Modes](arch/01-deployment-modes.md#browser-protections-on-a-tcp-listener).

### Client `Connection` header

This applies to the transparent proxy (`pkg/transport/proxy/transparent`), which serves remote MCP servers and container servers that use the SSE or streamable HTTP transport. The stdio proxies build their own requests and are not affected.

Before any middleware runs, the transparent proxy rejects with `400 Bad Request` any request whose `Connection` header names something other than `close` or a standard hop-by-hop header (`Keep-Alive`, `Upgrade`, `Te`, `Trailer`, `Transfer-Encoding`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `HTTP2-Settings`). It logs each rejection at WARN with the header name. Requests such as `Connection: keep-alive` or `Connection: Upgrade` pass unchanged, so WebSocket upgrades still work.

The reverse proxy removes every header named in `Connection` (RFC 9110 §7.6.1), and it does so after the middlewares have run. Without this check, a client could send `Connection: X-Tenant-ID` or `Connection: Authorization` and have a header or token injected by a middleware (Header Forward, token injection, Token Exchange, Upstream Token Swap) removed before the request reached the upstream. The proxy rejects these requests instead of removing the named headers itself, because removing them would also hide them from middlewares that check a header only when it is present. For example, `Origin: <disallowed>` together with `Connection: Origin` would then pass Origin validation.

### Custom Authorization Policies

See the [Authorization Framework](authz.md) documentation for details on writing Cedar policies.

### Custom Audit Events

The audit middleware can be extended to capture additional event types and data fields based on your requirements.

## Troubleshooting

### Common Issues

**Middleware Order Problems**:
- Ensure authentication runs before authorization
- Ensure MCP parsing runs before authorization
- Check that all required middleware is included in tests

**Context Data Missing**:
- Verify middleware order is correct
- Check that upstream middleware completed successfully
- Ensure context keys are correctly defined and used

**Performance Issues**:
- Monitor middleware execution time
- Check for inefficient policy evaluation
- Consider enabling authorization result caching

### Debug Information

Enable debug logging to see middleware execution:

```bash
export LOG_LEVEL=debug
thv run --transport sse --name my-server my-image:latest
```

This will show detailed information about each middleware component's execution and data flow.
