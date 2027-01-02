# Transport Architecture

ToolHive's transport layer provides a flexible proxy architecture that handles communication between MCP clients and MCP servers. This document explains how ToolHive proxies MCP traffic, supports multiple transport types, and enables remote MCP server proxying.

## Overview

ToolHive doesn't just run containers - it **proxies** all MCP traffic through a middleware-enabled layer. This enables:

- Authentication and authorization
- Request logging and audit
- Tool filtering and remapping
- Telemetry and monitoring
- Remote server proxying
- Protocol translation (for stdio transport)

## Transport Types

ToolHive supports three MCP transport protocols as defined in the [MCP Specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports):

### 1. Stdio Transport

**Use case**: Direct stdin/stdout communication with containerized MCP servers

**How it works:**
- Container runs with stdio transport (`MCP_TRANSPORT=stdio`)
- ToolHive attaches to container's stdin/stdout
- Proxy layer translates between HTTP (client) and stdio (container)
- User chooses proxy mode: SSE or Streamable HTTP

```mermaid
sequenceDiagram
    participant Client as MCP Client
    participant Proxy as HTTP Proxy<br/>(SSE or Streamable)
    participant Container as MCP Server<br/>(stdio)

    Client->>Proxy: HTTP Request
    Proxy->>Proxy: Apply Middleware
    Proxy->>Proxy: Serialize to JSON-RPC
    Proxy->>Container: Write to stdin
    Container->>Container: Process request
    Container->>Proxy: Write to stdout
    Proxy->>Proxy: Parse JSON-RPC
    Proxy->>Proxy: Apply Middleware
    Proxy->>Client: HTTP Response
```

**Implementation:**
- `pkg/transport/stdio.go` - Stdio transport
- `pkg/transport/proxy/httpsse/http_proxy.go` - SSE proxy for stdio
- `pkg/transport/proxy/streamable/streamable_proxy.go` - Streamable HTTP proxy for stdio

**Key features:**
- Bi-directional JSON-RPC over stdin/stdout
- Proxy mode selection (SSE or streamable-http)
- Automatic newline-delimited message framing
- Container monitoring and restart on exit

### 2. SSE (Server-Sent Events) Transport

> **Note**: SSE transport is deprecated in the MCP specification in favor of streamable-http. ToolHive will continue to support SSE but may transition away from it in future releases.

**Use case**: Container runs HTTP server with SSE endpoints

**How it works:**
- Container runs HTTP server listening on target port
- Container handles SSE protocol internally
- ToolHive uses **transparent proxy** to forward HTTP traffic
- Middleware applied to all requests

```mermaid
sequenceDiagram
    participant Client as MCP Client
    participant Proxy as Transparent Proxy<br/>(with middleware)
    participant Container as MCP Server<br/>(SSE HTTP)

    Client->>Proxy: GET /sse (establish SSE)
    Proxy->>Proxy: Apply Middleware
    Proxy->>Container: Forward GET /sse
    Container->>Proxy: SSE stream established
    Proxy->>Client: Forward SSE stream

    Client->>Proxy: POST /messages (JSON-RPC)
    Proxy->>Proxy: Apply Middleware
    Proxy->>Container: Forward POST
    Container->>Proxy: 202 Accepted
    Proxy->>Client: Forward response

    Container->>Proxy: SSE event (JSON-RPC response)
    Proxy->>Client: Forward SSE event
```

**Implementation:**
- `pkg/transport/http.go` - HTTP transport (SSE + Streamable HTTP)
- `pkg/transport/proxy/transparent/transparent_proxy.go` - Transparent HTTP proxy

**Key features:**
- Transparent HTTP proxying with MCP envelope admission
- Middleware applied to all requests
- Session tracking from headers
- Keep-alive support

### 3. Streamable HTTP Transport

**Use case**: Container runs HTTP server with `/mcp` endpoint

**How it works:**
- Container runs HTTP server listening on target port
- Container implements [Streamable HTTP spec](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports#streamable-http)
- ToolHive uses **transparent proxy** (same as SSE)
- Middleware applied to all requests

```mermaid
sequenceDiagram
    participant Client as MCP Client
    participant Proxy as Transparent Proxy<br/>(with middleware)
    participant Container as MCP Server<br/>(Streamable HTTP)

    Client->>Proxy: POST /mcp (initialize)
    Proxy->>Proxy: Apply Middleware
    Proxy->>Container: Forward POST
    Container->>Proxy: Response with session
    Proxy->>Client: Forward response + Mcp-Session-Id

    Client->>Proxy: POST /mcp (with session)
    Proxy->>Proxy: Apply Middleware
    Proxy->>Container: Forward POST
    Container->>Proxy: Response
    Proxy->>Client: Forward response

    Client->>Proxy: DELETE /mcp
    Proxy->>Container: Forward DELETE
    Proxy->>Client: 204 No Content
```

**Implementation:**
- `pkg/transport/http.go` - HTTP transport (SSE + Streamable HTTP)
- `pkg/transport/proxy/transparent/transparent_proxy.go` - Transparent HTTP proxy (same as SSE)

**Key features:**
- Transparent HTTP proxying
- Session management via `Mcp-Session-Id` header
- Batch requests rejected
- Notification and client response handling

## Proxy Architecture

### Key Insight: Two Proxy Types

ToolHive uses two different proxy implementations:

#### 1. Transparent Proxy (for SSE and Streamable HTTP)

**Used by:** SSE transport, Streamable HTTP transport

**Location:** `pkg/transport/proxy/transparent/transparent_proxy.go`

**How it works:**
- Uses Go's `httputil.ReverseProxy`
- Validates every POST routed to the backend-forwarding MCP handler with shared MCP message admission, regardless of path or Content-Type
- Forwards admitted body bytes and headers without reserializing the envelope.
  The one exception is `Accept-Encoding`, which the proxy itself withholds on
  every id-bearing request (see [Upstream response validation](#upstream-response-validation)),
  and which the authorization middleware (on requests whose response it filters)
  and the tool filter (on every request) also withhold, so that Go's
  transport negotiates and decodes the encoding itself (see
  [Middleware Architecture](../middleware.md))
- Applies the MCP middleware chain only to traffic routed to the backend-forwarding handler
- Detects session IDs from headers/body for tracking
- Rejects malformed, trailing, batched, ambiguous, or mixed JSON-RPC envelopes before forwarding

##### POST compatibility

Every POST routed to the backend-forwarding MCP handler requires a single MCP envelope, regardless of path or Content-Type, including `thv proxy` with an unspecified transport type. This handler is not generic non-MCP HTTP forwarding.

Local mux routes sit outside this handler and its MCP admission and middleware chain:
- Configured prefix handlers, including embedded auth routes such as `/oauth/token`, `/oauth/register`, and auth server well-known endpoints.
- `/health`, which always stays local: a health handler when enabled, otherwise `404`.
- `/metrics`, which uses a metrics handler when provided, otherwise a local response.
- `/.well-known/` discovery, which is always registered, even when auth is disabled.

These local routes retain their own method, body, and authentication behavior; being outside MCP admission does not mean they accept every POST or require no authentication.

Current admission is stricter than base JSON-RPC:
- Request and notification `params` must be omitted or an object; `null` and arrays are rejected.
- IDs, when present, must be strings or signed-int64 values written as lexical JSON integers. `null`, fractional spellings such as `1.0`, and exponent spellings such as `1e0` are rejected.
- Valid client error responses may omit the ID, as MCP permits; successful responses require an ID. Client responses remain subject to transport and authorization handling.
- Invalid envelopes and unreadable bodies return `400`; bodies exceeding the configured limit return `413`.
- The body must be UTF-8 JSON as sent. A POST whose `Content-Type` declares a charset other than UTF-8 or US-ASCII (such as `charset=utf-7`, `charset=utf-16` or an empty `charset=""`), names the charset in a form parsers disagree on (two charsets, a malformed parameter, or the RFC 2231 `charset*=` form), or whose `Content-Encoding` is anything other than `identity` is rejected with `400` and JSON-RPC error `-32600` before the body is read. The body is forwarded with the client's headers unchanged, so a backend that decoded it by the declared encoding would read a different message than the one authorized. A missing `Content-Type`, or one without a charset, is still accepted. A body that is not well-formed UTF-8 is a parse error (`-32700`).
- Only a `POST` body is parsed as an MCP message. A request carrying a body on any other method (matched case-sensitively, so `post` is not `POST`) is rejected with `400` rather than forwarded unparsed: forwarding it would skip the request-level middleware that act on the parsed message. Bodyless `GET` (SSE stream), `DELETE` (session termination), and `OPTIONS` (CORS preflight) pass through unchanged; method-specific `405`/`Allow` responses stay with the transport handlers, which know the methods their endpoint serves.

##### Request methods

The backend-forwarding handler accepts only the methods an MCP HTTP transport
uses: `GET`, `POST`, `DELETE`, `OPTIONS` and `HEAD`, matched case-sensitively.
Any other method, including a lower-case spelling such as `get`, is answered
with `405 Method Not Allowed` and an `Allow` header before any middleware runs,
and never reaches the backend. A workload on the legacy `sse` transport also
refuses `DELETE`, which that transport does not use, so its `Allow` header
lists `GET, HEAD, POST, OPTIONS`; `streamable-http` workloads, and `thv proxy`
with no transport type, keep `DELETE`. When the proxy runs `--stateless`, or a
request carries the Modern (2026-07-28) `MCP-Protocol-Version`, `GET`, `HEAD`
and `DELETE` are refused too, with `Allow: POST, OPTIONS`.

The check (`methodGate`) reads only the request line and headers, never the
body. It exists because Go forwards a method verbatim, and a backend that
serves its event stream without checking the method would answer `get` or
`DELETE` with that stream. Middleware that act on the stream match `GET`
exactly (the authorization stream filter, the instructions middleware and
audit), so such a stream would reach the client unfiltered. The local routes
listed above (prefix handlers, `/health`, `/metrics` and `/.well-known/`) sit
outside the check and keep their own method handling.

The proxy also checks the backend's answer against the request method. A 2xx
response whose `Content-Type` (any of its values) names `text/event-stream` is
refused with `502 Bad Gateway` and a plain-text body when the method has no use
for an event stream: on a legacy `sse` workload, any method other than `GET`,
`POST` included, since legacy SSE answers a POST with `202` and delivers the
result on the GET stream; on any other transport type (`streamable-http`, and
`thv proxy` with no transport type), `OPTIONS`, `DELETE` or `HEAD`. `GET` and
`POST` keep their event streams there. The refusal happens in the proxy's
transport (`refuseUnexpectedEventStream`, applied to every response
`RoundTrip` returns, including recovery replays) before any byte reaches the
client, and the backend's stream is closed. It is logged at DEBUG. This covers a
backend that serves its stream whatever the method, which would otherwise hand
it out on a method the stream middleware do not act on.

##### Upstream response validation

When a POST carries a JSON-RPC request with an `id`, the proxy checks the
backend's answer before forwarding it. A `200` response labeled
`application/json` (media type matched case-insensitively, parameters ignored)
must hold a single structurally valid JSON-RPC response, as checked by
`mcp.ValidateResponse` with the envelope rules used for client messages: a
leading UTF-8 BOM, string or integer ids, and an error response without an `id`
are accepted, as is an explicit `null` for the member a response does not use
(`"error":null` beside a result, or `"result":null` beside an error), which
serializers that do not omit nulls emit. Invalid JSON, an empty body, batches, requests,
notifications, `null` or fractional ids, and an envelope that repeats a member
or aliases a reserved one by case are rejected. Only the envelope is checked:
member names inside `result` and `error.data` may differ only by case, as JSON
permits. A valid body is forwarded byte for byte, BOM included. The body is
buffered up to 100 MiB, so a larger response that was previously streamed
through is now rejected.

A response that fails the check, exceeds the limit, cannot be read, or still
carries a content coding is replaced with HTTP `502 Bad Gateway` and a JSON-RPC
error that echoes the client's request `id`:

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"Invalid upstream JSON-RPC response"}}
```

The replacement carries none of the backend's headers (no `Mcp-Session-Id` or
`Set-Cookie`), and the proxy logs one warning naming the cause, the method and
the target. A rejected `initialize` response registers no proxy session and does
not mark the server initialized. The proxy does not send the backend a `DELETE`
for a session id that rejected response carried, so that backend session stays
open until the backend's own idle timeout; clients never receive its id and
cannot reuse it.

So that the body can be read, the proxy forwards id-bearing requests without the
client's `Accept-Encoding`. Go's transport then asks for gzip itself and decodes
it, so the client receives an uncompressed response. A body that still arrives
with a content coding (one the backend applied unprompted, or one the transport
does not decode, such as `br` or `zstd`) is rejected rather than forwarded
unchecked.

Scope: SSE (`text/event-stream`) responses, non-`200` statuses, other media
types, responses to notifications and client responses, bodiless `GET`/`DELETE`,
and the requests replayed during backend session recovery are not validated.
This is a best-effort structural check that keeps a broken backend's output
from reaching clients as a successful response. It is not a security control:
a well-formed response with malicious content passes.

**Why transparent:**
- Container already speaks HTTP
- MCP operations are handled by the container
- Proxy validates envelopes, routes traffic, and applies middleware

#### 2. Protocol-Specific Proxies (for Stdio)

**Used by:** Stdio transport only

**Locations:**
- SSE mode: `pkg/transport/proxy/httpsse/http_proxy.go`
- Streamable mode: `pkg/transport/proxy/streamable/streamable_proxy.go`

**How it works:**
- Reads JSON-RPC from container stdout
- Parses and validates messages
- Exposes HTTP endpoints for clients
- Translates between HTTP and stdio
- Manages sessions explicitly

**Why protocol-specific:**
- Container speaks stdio (not HTTP)
- Proxy must implement MCP transport protocol
- Must parse/serialize JSON-RPC messages

### Proxy Mode Selection (Stdio Transport)

When stdio transport is selected, the proxy mode determines which HTTP protocol clients use to communicate:

- **Streamable HTTP Mode**: Default mode, modern streaming protocol following MCP specification
- **SSE Mode**: Legacy mode (deprecated), provides SSE endpoints for clients

**Implementation:**
- `pkg/runner/config.go` - ProxyMode configuration
- `pkg/transport/stdio.go` - SetProxyMode method

### Transport Decision Matrix

| Transport | Container Protocol | Proxy Type | Proxy Implementation |
|-----------|-------------------|------------|---------------------|
| **stdio** | stdin/stdout | Protocol-specific (SSE or Streamable) | `http_proxy.go` or `streamable_proxy.go` |
| **sse** | HTTP (SSE) | Transparent | `transparent_proxy.go` |
| **streamable-http** | HTTP (Streamable) | Transparent | `transparent_proxy.go` |

### Session Ownership

Ordinary proxies and vMCP use `pkg/auth/sessionbinding` to bind sessions to the
validated request identity under `vmcp.identity.binding`. Interactive and
unspecified routes, including sessionless grants without the delegated-access
marker (RFC 8693 token exchange and unmarked JWT-bearer), keep the two-field
`iss + "\x00" + sub` binding. The delegated binding (`AdmissionRouteDelegated`)
contains `iss`, `sub`, the `delegated` route tag, `client_id`, and, when present,
the current actor's `act.iss` and `act.sub`. It excludes `jti`, `exp`, and
`authorization_details`, so renewed tokens work if the full binding matches.
Delegated sessions cannot be reused by interactive or unspecified callers, and
vice versa, even for the same issuer and user. See the
[admission route rules](17-token-exchange-delegation.md#delegated-access-marker)
for the validator configuration this isolation requires.

Tokens on unrecognised routes cannot create or use sessions. Delegated tokens
with a missing or invalid `client_id`, a malformed `act` (including a malformed
nested actor) or an explicit `act: null` are also refused. `client_id` must be a nonempty string without NUL
bytes. An absent `act` is allowed; a present `act` requires nonempty `iss` and
`sub` strings without NUL bytes. Ordinary proxies insert the complete bound
record conditionally (memory/Redis SET NX) before publishing an ID or SSE endpoint.

Ownership is checked after authentication, before forwarding, stream replacement,
delete, or backend recovery. SSE-to-stdio uses the `session_id` query parameter;
direct Streamable HTTP uses `Mcp-Session-Id` and validates a session query
parameter the same way, as the authz middleware scopes tool hints by it (an unknown
one gets 404, not sessionless handling); transparent proxies validate both
that header and the backend SSE `sessionId` query parameter, rejecting ambiguous
carriers, including a query key that a backend's parser may read as a known
spelling: one that differs only in case or in `_` and `-` (such as `SessionId` or
`session-id`), a bracket or dot form (`sessionId[]`, `sessionId[0]`, `[sessionId]`,
`sessionId.x`), a name with `.`, a space or an unmatched `[` inside it, which PHP
reads as `_` (`session.id`, `session[id`), a Unicode case variant such as the dotless
`ı` (`sessıonId`), and an empty name (`?=sessionId=...`). Such a request gets 404, and
the parameter name is logged at DEBUG. Transparent requests that forward a backend SID are checked even for
Modern MCP. Direct Modern POST requests intentionally ignore the SID and retain
fresh per-request routing tokens; truly sessionless requests remain unaffected.

Missing, foreign, and legacy unowned sessions all return a non-disclosing 404;
legacy clients must reinitialize. Session IDs are never taken from the client.
On the stdio streamable proxy, an `initialize` that carries an `Mcp-Session-Id`
is accepted only on the caller's own live session, and gets the same 404 for an
expired or unknown ID instead of starting a session under it. That proxy's
per-session routing state (resource subscriptions, standalone GET streams) is
reaped on its own ticker and can briefly outlive the session record, so a
session started under a reused ID would pick that state up. Storage
failures return 503 before streaming; a binding failure discovered inside an upstream SSE stream terminates it without
publishing the conflicting endpoint. Rejection does not delete or close the owner's session. With authentication disabled, only an
actually absent identity uses the unauthenticated sentinel. Non-nil identities
(including synthetic anonymous/local identities) require valid nonempty string
`iss` and `sub` claims without NUL bytes. Ownership never comes from outbound
Authorization headers. Shared metadata does not replace live-stream affinity.

Ownership alone does not tie a session to a workload: one principal may use
several workloads that share a Redis server, and a proxy record carries the
backend it routes to. The operator therefore always derives the session key
prefix from the resource kind, namespace and name,
`<keyPrefix or default>{mcpserver|mcpremoteproxy|virtualmcpserver:<ns>:<name>}:`
(`runner.ScopedSessionKeyPrefix` in `pkg/runner/session_key_prefix.go`; the
default is `thv:proxy:session:` for proxies and `thv:vmcp:session:` for vMCP),
matching the auth server (`thv:auth:{ns:name}:`) and rate limiter
(`thv:rl:{ns:name}:`) layouts. Replicas of one resource share sessions; a
session ID presented to a different resource is looked up under that
resource's prefix, is not found, and gets the usual 404. The scope has no UID,
so a resource recreated under the same name reaches sessions still inside their
TTL. `ScopedSessionKeyPrefix` refuses a namespace or name containing `:`, `{`
or `}`, so one scoped prefix never starts another, and a base prefix containing
`{` or `}`, so the per-resource segment stays the key's Redis Cluster hash tag. Both Redis session stores,
the proxy's (`redisstore.RedisStorage`) and vMCP's
(`redisstore.RedisSessionDataStorage`), only build a key from the canonical
`uuid.String()` form of an ID and treat any other spelling (`{...}`,
`urn:uuid:...`, upper case) as a missing session, so no client-supplied ID can
name a key under a nested prefix, whichever proxy or vMCP passes it in. This
matters for vMCP in particular, which checks ownership only after reading a
record. The transparent proxy keeps an upstream ID that is already canonical and
maps every other spelling to a UUID v5 of its exact bytes
(`normalizeSessionID`), so distinct upstream tokens stay distinct sessions.
The client still sees the upstream ID as issued. An upstream that issues IDs in
another form (the Python MCP SDK's 32 hex characters, upper case) therefore had
its records stored under the raw ID before this mapping and under the v5 UUID
after it, which resets those sessions once on upgrade, and again on a rollback
of the proxy runner alone.

A RunConfig without `scaling_config.session_redis.key_prefix`, such as a
hand-written one passed to `thv run --from-config`, gets the same protection:
the proxy runner defaults to `thv:proxy:session:{workload:<ns>:<name>}:`, with
an empty namespace outside Kubernetes (`proxySessionKeyPrefix`). In Kubernetes
the namespace must come from the service account mount or `POD_NAMESPACE`
(`k8s.GetPodNamespace`), and the runner refuses to start when it cannot read it
or the workload has no name, instead of deriving a prefix that another workload
could derive too. It resolves the prefix before deploying the workload, so a
refused start leaves no backend behind. The `workload` kind is never written by the operator, whose
configs always carry an explicit, already-scoped prefix and are used unchanged.
An explicit prefix is never extended, so workloads given the same explicit
prefix share sessions by the user's choice. User-facing effects, including the
one-time session reset on upgrade, are in
[Redis session storage](../session-storage.md).

vMCP applies the same check (`sessionbinding.Validate`) to every Legacy request
carrying `Mcp-Session-Id`, with the shared carrier parsing. Its 404 is a plain-text
`Session terminated` rather than the proxies' JSON-RPC body, so go-sdk clients
re-initialize. See [vMCP Session Ownership](10-virtual-mcp-architecture.md#session-ownership).

**Rolling upgrades.** Older replicas do not understand a delegated binding, and
how they react depends on the version:

- Ordinary proxies (streamable, transparent and HTTP+SSE) check session owners
  only from v0.51.0. Before that they did not read the binding at all, so a
  streamable `DELETE` removed a session without checking who owned it.
- vMCP rejects an unparsable binding when it restores a session, and on each
  per-operation check, since v0.29.0. It answers 404 to every session request
  with such a binding only since v0.57.0.

A proxy replica older than v0.51.0, or a vMCP replica older than v0.57.0, that
shares the session store may serve, change or delete a delegated session. Do
not serve delegated sessions from a store that such replicas share.

In the other direction, an older replica that creates a session for a delegated
token writes the two-field binding, the same one the user's interactive session
has. Plan the rollout by case:

1. First-time enablement: upgrade every replica before enabling delegated
   subject resolution (`SubjectMode` set to `resolve`, a Go-only setting; see
   [Subject mode](17-token-exchange-delegation.md#subject-mode-go-only)).
2. Delegated subject resolution was already enabled while older replicas ran:
   the sessions those replicas created for delegated tokens carry the two-field
   binding, and an interactive token of the same user still matches it after the
   upgrade. Invalidate those sessions, or wait for them to expire, before
   relying on cross-route isolation. Do not rewrite two-field records as
   delegated ones: the original route cannot be recovered.

### Middleware Integration

Token exchange's host adapter and host tests live in `pkg/auth/tokenexchange`;
`factory.go` handles runner setup and lifecycle, while `middleware.go` holds
runtime behavior and configuration. Reusable RFC 8693 exchange and normalization
remain in `pkg/oauthproto/tokenexchange`.
The host depends on the reusable package, never the reverse. Runner startup uses
`GetSupportedMiddlewareFactories` to select the host factory by `tokenexchange`;
there is no token-exchange `init()` registration. See the
[Go API migration](../middleware.md#8-token-exchange-middleware) for moved symbols.

All proxy types integrate with the middleware chain:

```mermaid
graph LR
    Client[Client Request] --> MW1[Middleware 1<br/>Audit]
    MW1 --> MW2[Middleware 2<br/>Auth]
    MW2 --> MW3[Middleware 3<br/>Parser]
    MW3 --> MW4[Middleware 4<br/>Authz]
    MW4 --> Proxy[Proxy Handler]
    Proxy --> Container[MCP Server]

    style MW1 fill:#e3f2fd
    style MW2 fill:#f3e5f5
    style MW3 fill:#fff3e0
    style MW4 fill:#e8f5e9
    style Proxy fill:#90caf9
```

**Implementation:**
- `pkg/transport/types/transport.go` - `MiddlewareFunction` and `NamedMiddleware` types
- Middleware wraps the handler in reverse registration order, so the first registered entry is the outermost wrapper and runs first at request time
- Each transport type accepts `[]NamedMiddleware` in constructor (each wraps a `MiddlewareFunction` with its name for logging)

## Remote MCP Server Proxying

ToolHive can proxy to **remote MCP servers** without running containers. This is a fifth way to run MCP servers.

### Architecture

```mermaid
graph TB
    Client[MCP Client] -->|Local HTTP| Proxy[ToolHive Proxy<br/>with Middleware]
    Proxy -->|Remote HTTP/HTTPS| Remote[Remote MCP Server<br/>https://example.com]

    subgraph "ToolHive (Local)"
        Proxy
        Config[RunConfig<br/>RemoteURL set]
        State[Workload State]
    end

    subgraph "Remote Host"
        Remote
    end

    Proxy -.->|reads| Config
    Proxy -.->|updates| State

    style Proxy fill:#81c784
    style Remote fill:#ffb74d
    style Config fill:#e3f2fd
```

### How Remote Proxying Works

**Remote server architecture:**

When a remote URL is configured in RunConfig:

**What happens:**

1. **No container created** - ToolHive recognizes URL as remote endpoint
2. **Proxy started** - Local HTTP proxy on specified port (or auto-assigned)
3. **Transparent proxy used** - Same proxy as SSE/Streamable transports
4. **RunConfig saved** - Contains `RemoteURL` field: `pkg/runner/config.go`
5. **Middleware applied** - Auth, authz, audit, etc. applied to remote traffic
6. **Client config generated** - Local clients use local proxy URL

**Implementation:**
- `pkg/transport/http.go` - `SetRemoteURL` method
- `pkg/transport/http.go` - Remote detection in Setup
- `pkg/transport/http.go` - Remote URL handling in Start
- `pkg/transport/proxy/transparent/transparent_proxy.go` - Host header fix for remote

### Remote Authentication

Remote MCP servers can require OAuth 2.0 authentication. The architecture uses:

**Token management pattern:**

1. **OAuth flow initiated** - Authorization code or device flow
2. **TokenSource pattern** - Access tokens managed in-memory by `oauth2.ReuseTokenSource`
3. **Automatic refresh** - Tokens refreshed on-demand using refresh tokens (not persisted)
4. **Token injection middleware** - Bearer token added to Authorization header
5. **Client credentials storage** - Only OAuth client secrets stored in secrets provider (not access tokens)

**Endpoint trust:** the remote MCP server drives discovery, so `pkg/auth/remote` and `pkg/auth/discovery` do not let its metadata choose where a static client secret goes. A static client secret is only used when the operator configured the issuer or the token URL. Operator-pinned endpoints are never replaced by discovered ones. Public clients (no secret, DCR, CIMD) follow discovered endpoints unchanged. See [Remote MCP Authentication](../remote-mcp-authentication.md#trust-in-discovered-endpoints-and-client-secrets).

**Implementation:**
- `pkg/runner/config.go` - `RemoteAuthConfig` struct
- `pkg/transport/http.go` - `SetTokenSource` method
- `pkg/auth/oauth/flow.go` - OAuth flow and TokenSource creation

**Private targets:** discovery and renewal requests whose URLs the remote server supplies are refused on private addresses unless the configured remote is internal: an IP literal or `localhost`, or a name whose every DNS answer is private and whose detection request was answered from a private address (`networking.TargetIsPrivate`, `discovery.AuthInfo.ReachedPublicAddress`). See [Remote MCP Authentication](../remote-mcp-authentication.md#private-network-targets).

**Authorization server mix-up defense (RFC 9207):** the callback of the authorization code flow checks the `iss` parameter of the authorization response, error responses included, before it reads the code, and a response that fails the check is not redeemed (RFC 9700 section 4.4). `state` cannot do this: the server the flow starts at sees it and can replay it in a request to any other server. The expected issuer (`oauth.Config.Issuer`) for endpoints from metadata that a remote MCP server points at is the metadata's `issuer` when that is the URL the metadata was discovered at. When the metadata names another issuer, that issuer's own metadata is fetched with the same discovery client and private-address policy, must name it (RFC 8414 section 3.3), and must list identical authorization and token endpoints in one of its two documents, which then also supply the RFC 9207 flag; otherwise, or if the fetch fails, responses must name the metadata URL (`discovery.AuthServerInfo.ResponseIssuer`). At most five entries of a protected resource's `authorization_servers` list are tried. Metadata of an operator-configured issuer is taken as published (`discovery.DiscoverConfiguredAuthServer`). A missing `iss` is refused only when the metadata advertises `authorization_response_iss_parameter_supported` (in either the OpenID Connect or the OAuth document of the same issuer). With both endpoints pinned by the operator, `iss` is compared only when an issuer is configured as well, and is never required. With only one pinned, the other endpoint is discovered from the issuer (the operator's, or else the one the remote server names), from that issuer's own verified metadata, and responses are checked against that issuer (required only when the pinned endpoint is the token endpoint and the issuer advertises it); the pinned endpoint itself may be on any host. The browser sign-in of `thv registry login` and `thv llm` (`pkg/auth/tokensource`) checks `iss` the same way against the configured issuer as its verified metadata names it. An authorization server that does not send `iss` is not protected by this check.

### TLS and CA trust

Outgoing HTTPS clients can use either a **pinned** or an **additive** CA bundle:

- `WithCABundle` replaces the system root pool. Only certificates chaining to the supplied bundle are trusted.
- `WithSystemRootsPlusCABundle` starts with the system root pool and appends the supplied certificates. This supports an upstream that may use either a publicly trusted certificate or a private CA.

The `caBundleRef` fields on embedded auth-server upstreams and trusted issuers use additive trust. A referenced ConfigMap augments, rather than replaces, the system roots for an upstream's OAuth/OIDC requests or a trusted issuer's discovery and JWKS requests. The reference is per provider or issuer, so a bundle is not implicitly trusted for other clients or unrelated ToolHive traffic. Existing callers that need strict CA pinning continue to use the pinned mode.

In Kubernetes, the operator projects each selected ConfigMap key as a read-only `ca.crt` file in the proxyrunner pod and passes its path to the upstream client. The ConfigMap must contain PEM-encoded CA certificates.

**Implementation:** `pkg/networking/http_client.go`, `pkg/authserver/upstream/`, and `pkg/auth/dcr/`

### Remote vs Container Workloads

| Feature | Container Workload | Remote Workload |
|---------|-------------------|-----------------|
| **Container Created** | Yes | No |
| **Proxy Process** | Yes | Yes |
| **Proxy Type** | Depends on transport | Transparent |
| **Middleware** | Yes | Yes |
| **State Saved** | Yes | Yes (`RemoteURL` set) |
| **Client Config** | Yes | Yes |
| **Start/Stop/Restart** | Yes | Yes (proxy only) |
| **Logs** | Container logs | N/A |
| **Permission Profile** | Yes | N/A |
| **Health Checks** | Always enabled | Enabled by default (opt out with `TOOLHIVE_REMOTE_HEALTHCHECKS=false`) |

### Health Checks

**Implementation**: `pkg/transport/proxy/transparent/transparent_proxy.go:monitorHealth`

ToolHive performs health checks to verify that workloads are running and responding correctly. Health checks are **always enabled** for local workloads and **enabled by default** for remote workloads (see the opt-out below).

**Local workloads (containers):**
- Verifies the container is running and responding
- Critical for detecting container failures

**Remote workloads:**
- Verifies the upstream server is reachable and not answering with a 5xx status. The check goes to the remote URL's path and query, not the host's root, so a failing MCP endpoint on a shared host is detected; any status below 500, including 401, counts as healthy
- Each check is a plain `GET` to the remote MCP endpoint (a `POST` of an MCP `ping` when the server is run with `--stateless`), sent every `TOOLHIVE_HEALTH_CHECK_INTERVAL` (default: 10s). For an SSE remote, the `GET` opens an SSE connection and drops it once the response headers arrive, so every check is a new stream on the remote server
- Failures count from the first interval check, without waiting for initialization, because a remote server that keeps failing never completes it
- After `TOOLHIVE_HEALTH_CHECK_FAILURE_THRESHOLD` consecutive failures (default: 5), the workload transitions to `unhealthy` with the status context "Remote server failed health checks", but the proxy keeps running and checking, since ToolHive does not own the remote server's lifecycle
- When a later check passes, the workload returns to `running` without a restart (for example, a scale-to-zero backend after a cold start)
- While the server stays unhealthy, every failed check notifies the runner again. The runner re-reads the stored status and writes `unhealthy` only if it is something else; it keeps an `unauthenticated` status, because a health check cannot tell that the credentials work again, and keeps `stopping`, `stopped`, and `removing`, nor recreates the status of a deleted workload. A check that finishes after the proxy starts shutting down does not notify the runner. These are best-effort: the workload manager writes from another process, so a write can still land between the runner's read and write, though `thv stop` writes `stopped` last, after signalling the proxy. If writing `running` on recovery fails, each later passing check retries it until it is recorded
- `thv list` shows unhealthy remote workloads, with that context, without `-a`
- A failed check's error, reported in the `mcp.error` member of the proxy's unauthenticated `/health` response and in the pinger's debug logs, names the remote URL by scheme and host only (for example, `https://example.com`), because a remote URL's path or query can carry secrets
- Setting `TOOLHIVE_REMOTE_HEALTHCHECKS=false` (or `0`) turns the checks off for remote workloads, for a server that answers the health check request badly while serving MCP requests normally, or where a request every interval is unwanted (for example, an SSE server that should not see a new connection per check)

### Proxy Request Timeout (Stdio Transport)

**Implementation**: `pkg/transport/proxy/streamable/streamable_proxy.go:resolveRequestTimeout`

The streamable HTTP proxy (used by stdio transport) has a configurable timeout for MCP requests.

**Default:** 60 seconds — consistent with the [MCP SDK default](https://github.com/modelcontextprotocol/typescript-sdk/blob/b0ef89ffaf6db8b3c52cd8919e8949b0f1da9ca4/packages/core/src/shared/protocol.ts#L110).

**Override:** Set `TOOLHIVE_PROXY_REQUEST_TIMEOUT` to any valid Go duration string (e.g., `2m`, `120s`). Invalid or non-positive values are ignored with a warning, and the default is used.

**Usage example:**
```bash
# Use a 5-minute timeout for very slow MCP tools
export TOOLHIVE_PROXY_REQUEST_TIMEOUT=5m
thv run my-slow-server
```

An `events/stream` or `subscriptions/listen` request with an SSE response is exempt: it stays open until the client or the server ends it.
When a request times out, the proxy sends the backend `notifications/cancelled` for it
(see [Server->Client Routing (Streamable HTTP)](#server-client-routing-streamable-http)).

**Note:** This MCP response-correlation timeout only affects the streamable HTTP proxy used with stdio transport.
The transparent proxy used by SSE and streamable-http transports (where the container runs its own HTTP server)
does not impose an MCP response-correlation timeout, but it does enforce the HTTP request read timeout described below.

### Proxy Request Body Size Limit (All Proxy Transports)

ToolHive proxy listeners reject request bodies larger than 8 MiB by default,
before authentication or MCP parsing can buffer them. This bounds the memory a
single inbound request may consume. Operators can override the limit with
`thv run --max-request-body-size`, `thv proxy --max-request-body-size`, or
MCPServer `spec.maxRequestBodySize`. RunConfig stores the workload setting as
`max_request_body_size`, expressed as a number of bytes.

Omitting the setting or specifying zero retains the 8 MiB default; zero never
disables the limit. Raising the limit supports unusually large `tools/call`
payloads, such as inline images or documents, but also increases the memory
available to each concurrent request. The setting applies only to inbound MCP
proxy requests. Response bodies, the management API's 1 MiB cap, the embedded
auth server's 64 KiB cap, and vMCP's 8 MiB cap are unaffected.

**Implementation**: `pkg/bodylimit`, `pkg/runner/middleware.go`

### Proxy Request Read Timeout (All Transports)

Every proxy HTTP server limits reading a complete inbound request, including its body, to 30 seconds by default.
This prevents a slow or stalled upload from holding a connection open indefinitely.
Operators can override the limit per workload with `thv run --proxy-read-timeout` or the MCPServer `spec.proxyReadTimeout` field.
RunConfig stores the same setting as `proxy_read_timeout`, using a Go duration string such as `45s` or `2m`.

Omitting the setting or specifying zero retains the 30-second default; it never disables the timeout.
The read timeout does not limit response streaming, so long-lived SSE responses remain unaffected.

This setting is distinct from `TOOLHIVE_PROXY_REQUEST_TIMEOUT` above: the read timeout bounds the client-to-proxy HTTP upload,
while the stdio proxy request timeout bounds how long an MCP request waits for its correlated server response.

### Health Check Tuning Parameters

**Implementation**: `pkg/transport/proxy/transparent/transparent_proxy.go`

The transparent proxy health check behavior can be tuned via environment variables. These control how the proxy detects and responds to unhealthy backends:

| Environment Variable | Description | Default | Type |
|---|---|---|---|
| `TOOLHIVE_HEALTH_CHECK_INTERVAL` | How often to run health checks | `10s` | duration |
| `TOOLHIVE_HEALTH_CHECK_PING_TIMEOUT` | Timeout for each health check ping | `5s` | duration |
| `TOOLHIVE_HEALTH_CHECK_RETRY_DELAY` | Delay between retry attempts after a failure | `5s` | duration |
| `TOOLHIVE_HEALTH_CHECK_FAILURE_THRESHOLD` | Consecutive failures before the workload is marked unhealthy (and, for local workloads, the proxy shuts down) | `5` | integer |

Duration values use Go's `time.ParseDuration` format (e.g., `10s`, `500ms`, `1m30s`). Invalid values are ignored with a warning log, and the default is used instead.

**Threshold of 1**: Setting `TOOLHIVE_HEALTH_CHECK_FAILURE_THRESHOLD=1` means the workload is marked unhealthy (and a local workload's proxy shuts down) on the first health check failure with no retries.

**Failure window**: With the defaults, the proxy tolerates roughly `(threshold-1) × (interval + retryDelay)` before marking the workload unhealthy — approximately 60 seconds with default values. This is designed to survive transient network disruptions without prematurely killing healthy backends. If `TOOLHIVE_HEALTH_CHECK_PING_TIMEOUT` exceeds `TOOLHIVE_HEALTH_CHECK_INTERVAL`, each health check cycle takes longer than one interval tick, extending the failure window beyond what the formula predicts.

**Before initialization**: The background monitor checks the backend when the proxy starts and on every interval tick from then on, but for a local workload a failure counts toward the threshold only once the MCP server has been initialized: a successful `initialize` exchange, or, for a server on the stateless 2026-07-28 revision, its first successful request. Before that, the checks only keep the `/health` answer current. A remote workload's failures count from the first interval check; the check at startup only feeds `/health`.

**What `/health` answers**: With health checks enabled, `/health` answers from the monitor's most recent check instead of pinging the backend for each request, so a backend that is slow to answer cannot hold a Kubernetes probe past its timeout, and the ping timeout no longer has to stay below the probe timeouts. The answer is at most about one interval plus one ping timeout old, or two ping timeouts if the ping timeout exceeds the interval; once failures count toward the threshold, a failed check that is retried can instead leave the answer up to two ping timeouts plus the retry delay old, whichever is longer (15 seconds with the defaults); its `timestamp` and `mcp.last_checked` members say when the check started. Until the first check completes, `/health` reports `healthy` without the `mcp` member. A failed check is reported as `degraded` with HTTP 200, as before. With health checks disabled, `/health` reports the proxy alone. The HTTP-SSE and streamable HTTP proxies, whose `/health` never waits on a backend, still build their answer per request.

**Usage example** (increase tolerance for a flaky network):
```bash
export TOOLHIVE_HEALTH_CHECK_FAILURE_THRESHOLD=10
export TOOLHIVE_HEALTH_CHECK_RETRY_DELAY=10s
```

> **Note**: These parameters only affect the transparent proxy (used by SSE and streamable HTTP transports). The stdio transport's streamable HTTP proxy uses separate timeout settings. The vMCP server uses its own circuit breaker pattern.

### Kubernetes Support for Remote MCPs

**Implementation**: [PR #2151](https://github.com/stacklok/toolhive/pull/2151)

Remote MCP servers will be supported in Kubernetes mode by:

1. **MCPServer CRD** with `remoteUrl` field
2. **Operator creates Deployment** with proxy-runner
3. **No StatefulSet created** - proxy forwards to remote URL
4. **Service exposes proxy** - Clients use ClusterIP/LoadBalancer

For complete CRD examples, see [`examples/operator/mcp-servers/`](../../examples/operator/mcp-servers/).

## Transport Selection Guide

### Use Stdio When:
- Container only provides stdio interface
- Maximum portability (no HTTP server in container)
- Simplest container implementation

### Use SSE When:
- Container provides HTTP server
- Need server-initiated messages
- Want to avoid stdio complexity
- Following traditional SSE patterns

### Use Streamable HTTP When:
- Container provides HTTP server
- Need bidirectional streaming
- Want modern HTTP/2+ features
- Following MCP Streamable HTTP spec

### Use Remote When:
- MCP server runs on different host
- No container control/access
- Want to apply middleware to existing server
- Need to proxy to cloud-hosted MCP

## Port Management

### Port Architecture

**Implementation**: `pkg/runner/config.go`

ToolHive uses two port concepts:

1. **Proxy Port (Host Port)**: Port where the proxy listens for client connections
   - User-specified or auto-assigned from available ports
   - Validated for availability in CLI mode
   - In Kubernetes: ClusterIP or LoadBalancer port

2. **Target Port (Container Port)**: Port where MCP server listens inside container
   - Specified by container image or runtime configuration
   - For SSE/Streamable HTTP transports only
   - Port mapping: ProxyPort (host) → TargetPort (container)

**Port assignment strategy:**
- If port specified in config, verify availability (CLI mode only)
- If not specified, find available port dynamically
- Random port selection: Request port 0 to get next available
- Kubernetes mode: No host port validation (uses service abstraction)

### MCP Environment Variables

**Implementation**: `pkg/environment/environment.go` sets `MCP_TRANSPORT`, `MCP_PORT`, and `FASTMCP_PORT` for the CLI/local path. `pkg/runtime/setup.go` sets all four variables (`MCP_TRANSPORT`, `MCP_PORT`, `FASTMCP_PORT`, and `MCP_HOST`) when deploying workloads through the runtime (used by both local and Kubernetes/proxy-runner paths). The `TargetHost` default of `127.0.0.1` (`transport.LocalhostIPv4`) is established by `WithTargetHost` in `pkg/runner/config_builder.go` (around line 204), not by the env-emitting code — both code paths simply read `RunConfig.TargetHost`.

Environment variables set automatically for container configuration:

- `MCP_TRANSPORT`: Transport type (stdio, sse, streamable-http)
- `MCP_PORT`: Target port (for SSE/Streamable HTTP)
- `MCP_HOST`: Target host - defaults to `127.0.0.1` (`transport.LocalhostIPv4`), with the default applied by `WithTargetHost` in `pkg/runner/config_builder.go` when `RunConfig.TargetHost` is empty
- `FASTMCP_PORT`: Alias for `MCP_PORT` (legacy support)

**Architecture distinction:**
- **Target host** (`MCP_HOST` env var): Where the container's MCP server listens - defaults to `127.0.0.1`
- **Proxy host**: Where the proxy binds - `127.0.0.1` in local mode, `0.0.0.0` in Kubernetes for cluster access

**Merge strategy**:
- User-provided values take precedence
- ToolHive sets deployment-appropriate defaults

## Container Attach (Stdio Transport)

For stdio transport, ToolHive attaches to container stdin/stdout:

**Implementation**: `pkg/transport/stdio.go`

```go
stdin, stdout, err := t.deployer.AttachToWorkload(ctx, t.containerName)
```

**What happens:**

1. **Container created** with `AttachStdin=true`, `AttachStdout=true`
2. **Container started** by runtime
3. **Streams opened** - stdin (write), stdout (read)
4. **Message loop** - Read from stdout, write to stdin
5. **Framing** - Newline-delimited JSON-RPC messages

**Monitoring:**
- Container monitor detects exit: `pkg/container/runtime/monitor.go`
- Proxy automatically stopped on container exit
- Workload status updated

## Session Management

### SSE/Streamable HTTP Transports (Transparent Proxy)

**Implementation**: `pkg/transport/proxy/transparent/transparent_proxy.go`

- Session ID detection from headers (`Mcp-Session-Id`)
- Session ID detection from SSE body (`sessionId` field)
- Automatic session tracking via `pkg/transport/session/manager.go`
- Session cleanup after TTL

### Stdio Transport - SSE Mode

**Implementation**: `pkg/transport/session/sse_session.go`,
`pkg/transport/proxy/httpsse/routing.go`

- Unique client ID per connection, used as the `session_id` in the POST endpoint
- One middleware chain serves both `/sse` and `/messages`, so a stateful
  middleware sees a client's stream and its posts through the same instance:
  the authorization middleware applies tool annotations learned from a
  `tools/list` answer on the stream to `tools/call` requests posted to
  `/messages` in the same session. It learns the stream's session from the
  `endpoint` event, so hints never cross sessions (see
  [Tool annotation attributes](../authz.md#tool-annotation-attributes)).
  `/health`, `/metrics` and `/.well-known/` stay outside the chain
- Message channel per client
- `events/subscribe` and `events/unsubscribe` are never forwarded: the stdio
  backend cannot see the caller, so the proxy answers them on the session's
  stream with `-32024` (Forbidden), as the streamable proxy does (see
  [Events](../authz.md#events-mcp-events-extension)). Both stdio proxies mark
  each request (`mcp.WithEventsWebhookRefusalByTransport`) so the parser and the
  shared-credential middleware in front of them leave the refusal to the proxy:
  authorization and the session checks run first, and a legacy SSE client,
  which ignores a refusal written as the POST body, gets it on its stream
- `events/stream` is never forwarded either: the proxy cannot attribute a
  `notifications/events/*` message to a session and drops every one, so it
  answers with `-32026` (Unsupported, `data.value` `push`) and the client
  falls back to `events/poll`
- No replay buffer: a message the backend emits while no client is connected
  reaches nobody, then or later (same as the streamable proxy)
- Automatic cleanup after TTL

#### Server->Client Routing (Legacy SSE)

The legacy SSE proxy sits in front of the same single shared stdio backend as
the streamable proxy (see the next section) and faces the same problem: every
message the backend emits arrives untagged, and a message delivered to the
wrong session is a cross-user disclosure (GHSA-wm2j-ch74-276r).

Responses are routed statelessly. `handleOwnedPostRequest` rewrites each
call's wire ID to `<session_id>|n:<int64>` or `<session_id>|s:<string>`
(`encodeRoutedID`), where `session_id` is the value the ownership middleware
just validated for that request. The backend echoes it, `routeResponse` parses
it back (`decodeRoutedID`), restores the client's original ID with its
original type, and delivers only to that session's live stream. Because the
destination is derivable from the echoed ID alone, there is no pending-request
table to evict on response, disconnect, or timeout. A response whose ID the
proxy did not mint, or whose session has disconnected, is dropped at Debug and
is never queued or broadcast. Shared admission (`mcp.DecodeMessage`) preserves
exact integer IDs rather than rounding through `float64`; fractional and
out-of-range IDs are rejected with 400. A client's
`notifications/cancelled` names its target request in `params.requestId`; the
proxy rewrites that value the same way (`rewriteCancelledRequestID`) so the
backend can match it. A JSON-RPC response sent by a client is refused with
400: the proxy answers or rejects every server-initiated request itself, so a
client response could only be an attempt to answer backend work belonging to
another session.

| Backend message | Destination |
|---|---|
| Response with a routed ID for a live session | that session only, original ID restored |
| Response otherwise (unrouted ID, session gone, health-check ping echo) | dropped |
| `notifications/tools\|resources\|prompts/list_changed` | every live session, rebuilt from the method with no params (the spec allows `_meta`, which could carry one session's data) |
| Server-initiated `ping` | answered by the proxy with an empty result, written back to the backend |
| `notifications/message`, `notifications/progress`, `notifications/resources/updated`, anything else | dropped; same SECURE-DROP rationale as the streamable table |
| Any other server-initiated request (`sampling/createMessage`, `elicitation/create`, ...) | JSON-RPC `-32601` written back to the backend |

The first drop or rejection of each method is logged at Warn so the missing
capability is diagnosable; later ones at Debug so a chatty backend cannot
flood the log.

Progress routing by a proxy-minted token and subscription-scoped
`resources/updated` delivery exist in the streamable proxy and are not yet
ported to the legacy SSE proxy; SSE clients receive neither until then.
Server-initiated requests are rejected even when a single client is connected:
a request emitted on behalf of a session that has since disconnected would
otherwise be delivered to whichever session remains.

### Stdio Transport - Streamable Mode

**Implementation**: `pkg/transport/session/streamable_session.go`

- Session ID in `Mcp-Session-Id` header
- Request ID correlation per session
- Ephemeral sessions for sessionless requests
- DELETE `/mcp` to explicitly close session

### Server->Client Routing (Streamable HTTP)

**Implementation**: `pkg/transport/proxy/streamable/streamable_proxy.go`,
`pkg/transport/proxy/streamable/dispatcher.go`,
`pkg/transport/proxy/streamable/dispatcher_streams.go`,
`pkg/transport/proxy/streamable/dispatcher_routing.go`,
`pkg/transport/proxy/streamable/subscription_streams.go`

The streamable HTTP proxy sits in front of a single shared backend process
(one container, one stdio pipe -- see `pkg/transport/stdio.go`) that may be
serving many concurrent MCP sessions. Every server->client message the
backend emits arrives on one shared channel with **no built-in session
attribution**, so the proxy must reconstruct "which session does this belong
to" itself before it can deliver anything, and must drop -- never guess or
broadcast -- whatever it cannot attribute. `dispatchResponses`
(`dispatcher.go`) is the single place every such message passes through; it
routes by concrete JSON-RPC type and method:

- `*jsonrpc2.Response` -> the waiter-correlation path (`routeResponseToWaiter`,
  unchanged): responses are matched back to the in-flight HTTP request that
  sent them via a composite key (`compositeKey(sessID, idKey)`) baked into the
  outgoing request's wire ID and echoed back by the backend.
- `*jsonrpc2.Request` with no valid ID (a **notification**) -> routed by
  method (`routeNotification`), described in detail below.
- `*jsonrpc2.Request` with a valid ID (a server->client **request**, e.g.
  `sampling/createMessage`, `elicitation/create`) -> `rejectServerRequestToBackend`
  writes a JSON-RPC error (code `-32601`) back to the **backend** (not to any
  client) via `SendMessageToDestination`, so the backend's own blocking call
  unblocks instead of hanging until its own timeout. The shared-backend proxy
  has no way to route a client's reply back to the correct originating backend
  call across potentially many sessions, so it cannot forward this to any
  client without either guessing (misdelivery) or broadcasting (cross-session
  leakage). Per-session backends -- see the [Virtual MCP
  architecture](10-virtual-mcp-architecture.md) -- are the correct place to
  support server->client requests; tracked as a follow-up in #5744.

#### Notification routing table

| Method | Destination | Mechanism |
|---|---|---|
| any except `notifications/progress`, tagged with the `_meta["io.modelcontextprotocol/subscriptionId"]` of a `subscriptions/listen` request | that ONE request's POST SSE stream | `routeSubscriptionNotification` + `subscriptionStreamRegistry`; checked before the rows below, and dropped if no in-flight stream takes it |
| `notifications/tools\|resources\|prompts/list_changed` | every connected session's standalone GET stream | `serverStreams.broadcast` -- GLOBAL, no session-specific payload |
| `notifications/progress` | the ONE originating request's POST SSE stream | `routeProgress` + `sessionRouter`'s progress-token table |
| `notifications/resources/updated` | only sessions subscribed to the notification's `uri` | `routeResourceUpdated` + `sessionRouter`'s subscription table |
| `notifications/events/*` except `list_changed` | the ONE `events/stream` request named by the notification's `_meta["io.modelcontextprotocol/subscriptionId"]` | `routeSubscriptionNotification` + `subscriptionStreamRegistry` |
| `notifications/message` (logging) | nobody -- **SECURE-DROP** | shared-backend log content is unattributable to any session |
| anything else, including `notifications/events/list_changed` | nobody | dropped, logged at Debug |

**Progress correlation.** A client that wants progress for a request sets
`params._meta.progressToken` and sends the request with
`Accept: text/event-stream` (`handleSingleRequestSSE`). Before forwarding
upstream, the proxy mints a fresh, proxy-only token (`ptGlobal`, a UUID),
rewrites `_meta.progressToken` to it (`rewriteMetaProgressToken`, which copies
rather than mutates the caller's request), and records a `progressRoute`
(delivery channel + the client's *original* token) keyed by `ptGlobal` in
`sessionRouter`. `handleSingleRequestSSE`'s response loop then `select`s over
both that delivery channel and the final response's waiter channel,
interleaving every progress notification the backend sends as its own SSE
`data:` frame (with the original client token restored) and only returning
once the final response (or a context/shutdown signal) arrives. The route is
dropped as soon as the request completes (`defer`), so it can never be reused
by a later, unrelated notification. A request with **no** `Accept:
text/event-stream` (a plain JSON POST) gets no progress route at all -- its
token is forwarded unrewritten, and any progress the backend sends for it is
correctly dropped (no route is ever registered for it), since a non-streaming
client has no channel to receive interim progress on anyway.

Because `ptGlobal` is unique per request regardless of what token value the
client chose, two different sessions asking for progress with the identical
client-visible token can never cross-deliver: each is keyed internally by its
own UUID.

**Subscription streams (MCP Events).** An `events/stream` request sent with
`Accept: text/event-stream` opens a subscription stream: its POST SSE response
stays open while the server pushes `notifications/events/active`, `event` and
`heartbeat`, each tagged with `_meta["io.modelcontextprotocol/subscriptionId"]`
set to the id of the request that opened the stream. On the backend side of the
proxy that id is the request's composite key, so `handleSingleRequestSSE`
registers a `subscriptionStream` (delivery channel + the client's *original*
JSON-RPC id) under that key in `subscriptionStreamRegistry`
(`subscription_streams.go`). The route is registered by a hook that
`sendCorrelatedRequest` runs after `createWaiter` mints the key and **before**
the request is sent, because the server may notify before it answers.
`routeSubscriptionNotification` looks the tag up, puts the client's own id
(string or number) back in it, and hands the notification to that one stream.
A notification with no tag, or a tag that matches no in-flight stream, is
dropped, never fanned out. Because the key is unique per request, two clients
that open streams with the same JSON-RPC id each receive only their own
notifications. The route is retired when the stream's final response is routed,
so a notification after it is dropped, and removed with the request's waiter.
The string id of a request that opens a stream over SSE is limited to 256
bytes (the proxy answers 400 beyond it): every queued notification carries it, so one as
large as the request body limit would be copied 256 times per stalled stream.
`notifications/events/list_changed` carries no subscription id and is not
routed. A plain JSON POST of `events/stream` gets no route and keeps
`requestTimeout`, since it has no stream to push notifications on.

**Listen streams.** A Modern `subscriptions/listen` request sent with
`Accept: text/event-stream` uses the same registry, so routing, the id limit,
back-pressure and cancellation below apply to it as well. It differs in two
ways:

- `subscriptionStream.takes` decides by the kind of stream. A listen stream
  takes every notification tagged for it, such as
  `notifications/subscriptions/acknowledged`, `*/list_changed` and
  `resources/updated`, while an `events/stream` takes only
  `notifications/events/*` other than `list_changed`. `notifications/progress`
  keeps its token route in both cases. A tagged notification that its stream
  does not take, or that names no in-flight stream, is dropped: it never falls
  back to the sessions' standalone GET streams.
- The server sends no heartbeats on it, so the proxy writes SSE keep-alive
  comments (`requestKeepAlive`), at the interval of the standalone GET stream.
  A keep-alive that cannot be written ends the stream and cancels it upstream.

An `events/stream` request on the SSE path is exempt from the proxy request
timeout (`requestContext`): it lives until the client closes it or the server
ends it, and the server's heartbeat frames are its liveness signal. The proxy
writes no SSE keep-alive comments on it, so the wire matches a direct
connection to the server. A listen stream is exempt as well; every other request
keeps `requestTimeout`.

**Back-pressure.** Each subscription stream has a delivery buffer of 256
notifications (`subscriptionStreamBufferSize`). The handler writes each one to
the client as it arrives, so the buffer fills when the client stops reading,
or when the server sends faster than the client takes them, as in a replay
burst. A full buffer does not leave a silent gap in the middle of the stream:
`subscriptionStreamRegistry.offer` removes the route, so the notification that
did not fit and every later one are dropped as unmatched, and the routing side
logs a warning and sends `notifications/cancelled` upstream at once, even if
the handler is still blocked writing to the stalled client. The handler then
writes the notifications already queued, a final `-32000` error event ("stream
ended: messages for it were dropped"), and closes the client's response,
without sending a second cancellation. If the server answers right after the
overflow, as it does once cancelled, the overflow error still ends the stream:
the result does not hide the gap. The client reconnects with the last
cursor it received and the server replays from there. An event type without
replay support has no cursor, so what was dropped is lost.

When the client disconnects from an SSE response before the final response,
the handler aborts with `http.ErrAbortHandler`, as `httputil.ReverseProxy` does
for a cut-off response; it writes no error event, since nobody reads it. Audit
records that abort as a failure for an ordinary SSE request, and for an
`events/stream` whose client leaves before its first data event. An
`events/stream` already recorded at that first event keeps its opening record:
closing a push stream writes no second record (see the audit middleware in
`docs/middleware.md`).

**Cancellation on client abandonment.** When the proxy stops waiting for a
request before its response arrives, it can send the backend
`notifications/cancelled` with `requestId` set to the request's composite key
and a fixed reason (`abandonRequest`), on both the SSE path
(`handleSingleRequestSSE`) and the JSON path (`doRequest`):

- the request timeout firing, a full subscription stream buffer (cancelled by
  the routing side, see above) and proxy shutdown cancel every request;
- the client disconnecting, or a failed write to the client's SSE stream,
  cancels only a subscription stream (`events/stream`, `subscriptions/listen`).
  MCP Streamable HTTP says a disconnect is not a cancellation, so a tool call
  keeps running as it did before; a push stream has no other way to end, and the
  server would keep it until it restarts.

Internal round trips that use `doRequest`, such as forwarded
`resources/subscribe` and the `logging/setLevel` reconcile, are cancelled the
same way on timeout. The cancellation is best effort: on proxy shutdown the
stdio transport stops reading the proxy's outgoing messages before the proxy
stops, so a shutdown cancellation does not reach the server today. A request
whose response is already queued sends no cancellation, and neither does
`initialize`, which MCP forbids cancelling. A subscription stream sends at most
one: a per-stream once-guard (`subscriptionStream.claimCancel`) is claimed by
whichever comes first of the overflow cancel, the handler abandoning the
request, or the response arriving, which claims it without sending anything.
The send never blocks: if the backend is gone or its channel is full, the
failure is logged at Warn.

**Messages dropped before routing.** The stdio transport hands each server
message to the proxy over one channel shared by every session. If that channel
is full, for example during a large replay burst, the message is dropped with
an error log before it reaches a stream's buffer. This is the same channel, and
the same drop, as for any other server message on stdio. When the dropped
message belongs to a subscription stream, the proxy ends that stream as on
overflow (`endStreamOfDroppedMessage`): the client gets the queued
notifications and the same `-32000` error event, and reconnects with its last
cursor, so the gap is replayed rather than skipped. A listen stream has no
cursor: its client learns that it missed something and can read the lists again.
That holds for:

- a notification the stream takes (`subscriptionStream.takes`),
  found by its `_meta` subscription tag: the stream is also cancelled upstream
  once, with the reason "proxy dropped a message for the stream";
- the stream's final response, which has no `requestTimeout` to end the wait:
  no cancellation is sent, since the server already answered.

Other dropped messages, such as an untagged `list_changed` or a notification for
no in-flight stream, are lost as before.

**Limit: a stalled writer.** The proxy sets no write deadline on SSE responses
(they end through request contexts, see `WriteTimeout`). A client that keeps
its connection open but stops reading blocks the handler in `Write`, so the
overflow cancel reaches the server but the handler, its waiter and the
notifications queued for it stay until the connection closes. This holds for
every SSE response of the proxy, not only `events/stream`.

**Subscriptions.** `resources/subscribe` and `resources/unsubscribe` are
ref-counted per `uri` in `sessionRouter`'s subscription table, for **Legacy,
session-bearing requests only** (a request with no real, persisted session --
Modern, or Legacy sessionless -- has nothing durable to track, so it always
forwards upstream unmodified). The interception happens in `handlePost`
*after* `applyMiddlewares`/authz has admitted the request, so an
authorization-denied subscribe is never recorded. A `resources/subscribe` for
a `uri` with no existing subscriber is forwarded upstream (`interceptSubscribe`,
via `doRequest`, under `uriLocks` for that `uri`), and is recorded in the
subscription table **only if that upstream call succeeds**: a backend
rejection, error, or timeout is returned to the client as-is (a call the
client cancels gets no response, see **Cancellation** below) and leaves no
trace in the subscription table, so a later session's subscribe for the same
`uri` is free to try again upstream rather than being dedup-served a
synthesized success for a subscription the backend never actually granted. A
`resources/subscribe` for a `uri` that already has a recorded subscriber is
answered with a locally synthesized success and never reaches the backend at
all, avoiding redundant upstream subscribe calls -- this dedup is safe
specifically because the entry it is deduping against is known to have
succeeded upstream. Symmetrically, `resources/unsubscribe` only reaches the
backend once the **last** subscriber for a `uri` leaves. `notifications/resources/updated`
is then delivered only to that `uri`'s current subscribers' standalone GET
streams (`serverStreams.deliverToMany`).

**Trust-boundary note.** Because identical-`uri` subscriptions are ref-counted
down to a single upstream `resources/subscribe`, a backend that performs its
*own* per-resource access control inside its subscribe handler only ever sees
and evaluates the **first** subscriber for a given `uri` -- sessions 2..N are
served a synthesized success without the backend's handler ever running for
them. ToolHive's own per-session middleware/authz still runs in front of
*every* subscribe attempt regardless of dedup (see the authz-non-bypass note
above), so this is not a bypass of ToolHive's own controls. It is a
characteristic of the shared-backend proxy design worth calling out
explicitly: any authorization a backend implements *inside its own
subscribe handler*, keyed on the resource `uri`, is not re-invoked for the
2nd..Nth subscriber of that `uri`. Deployments relying on backend-side,
per-resource access control for `resources/subscribe` should account for this
when sharing one backend across sessions with different resource
entitlements.

**Cancellation.** The backend knows each request only by its composite key, so
a client's `notifications/cancelled` is forwarded with `params.requestId`
rewritten to the composite key of the request it names in the client's own
session (`forwardCancellation`). The lookup uses a per-session index from the
client's id to the composite key (`cancelIndex`), kept apart from the waiter:
an entry is added when the request is sent upstream and removed when the
backend answers, when a cancellation for it is forwarded, or after twice the
request timeout, so a client that closes its POST before cancelling (as the
go-sdk client does) still reaches the backend. Forwarding the cancellation
also completes the request locally, since a backend that honours it never
answers: a JSON response ends with `202 Accepted` and no body, and an SSE
response stream ends without a final event, instead of a timeout after the
request timeout. A first `resources/subscribe` or last `resources/unsubscribe`
cancelled this way is treated like a failed forward: it releases `uriLocks`
at once and is not recorded. A cancellation that matches no request in flight
in the session (already answered, or never sent) is dropped rather than
forwarded verbatim: the backend could not match the client's id to anything,
and a client-chosen `requestId` passed through unchanged could name another
session's composite key.

**Logging.** `logging/setLevel` is intercepted the same way: the client's
requested level is recorded per-session, and if it changes the **maximum**
verbosity requested across all sessions, a reconciled `logging/setLevel` is
sent upstream with that maximum (see `logLevelRank`, aligned with RFC 5424
syslog severity numbers) so no session is under-served by another session's
less-verbose request silently overriding it. The client always gets an
immediate synthesized success. The resulting `notifications/message` the
backend then emits is dropped per the routing table above -- there is
currently no way to safely forward it to the session that actually wanted
that verbosity.

**Lifecycle.** `sessionRouter`'s three tables (progress tokens, subscriptions,
log levels) each have their own mutex (no shared locking). Progress tokens are
request-scoped and dropped when their request completes.
Subscriptions/log-levels are session-scoped and are purged in three ways:
(1) explicitly, by `handleDelete` (`purgeSession`); (2) by an open standalone
GET stream, which on each keep-alive tick (every 30 seconds, or every
`sessionTTL/2` when that is shorter) refreshes its session's TTL through
`session.Manager`'s `Get`, so a client that only listens keeps its session,
and, once the session record is gone (expired, deleted on another replica, or
evicted from shared storage), purges the session's routing state and ends the
stream, so it stops receiving broadcasts and subscription notifications within
one tick; and (3) periodically, by a reaper goroutine (`reapRoutingState`,
started alongside `dispatchResponses` in `Start`) that ticks at `sessionTTL/2`
(matching `session.Manager`'s own cleanup cadence) and drops state, and closes
any stream, for every session whose record `LookupOwner` no longer finds. The
reaper's check does not refresh the TTL, so reaping never keeps an idle
session alive. A storage error during a stream's check is not treated as
expiry: the stream stays open and the next tick checks again.

Because the GET handler (and every POST) is registered through the same
`applyMiddlewares` chain, tool-filter and other response-shaping middleware
see every frame written to any stream -- there is no separate, unfiltered code
path for server->client messages.

**Behavior and configuration:**

- Standalone SSE is **on by default**. Pass `WithStandaloneSSE(false)` to
  restore the prior behavior (GET returns 405).
- Delivery is **best-effort and non-blocking** throughout: a stream (or
  progress delivery channel) whose buffer is full has its message dropped
  (logged) rather than blocking delivery to anything else. A subscription
  stream is the exception: a full buffer ends the stream instead (see
  back-pressure above).
- A notification dispatched while no GET stream is connected for its target
  session is dropped. There is no replay buffer or pending-message queue -- a
  client that wants server->client notifications must keep a GET stream open.
- Per MCP 2025-11-25, a server MUST NOT deliver the same notification to a
  session more than once, so `serverStreamRegistry` allows **at most one
  stream per session**: a second concurrent GET for the same session evicts
  the first (its handler observes a closed per-stream `stop` signal and
  returns). Each registered stream has two channels: a buffered `data` channel
  that is **never closed** (only ever read from or sent to), and a `stop`
  channel closed exactly once -- by an evicting `register` call or by proxy
  `Stop`'s `closeAll` -- to signal the consumer to return. This avoids a
  send-on-closed-channel panic if a concurrent broadcast/dispatch races
  eviction/shutdown.

**Relationship to Modern `subscriptions/listen`**: the 2026-07-28 (Modern)
revision (see `mcp.MCPVersionModern` and `pkg/mcp/revision.go`) replaces the
standalone GET with `subscriptions/listen`, a POST method whose response stream
stays open for server-pushed subscription events. The streamable proxy in front
of a stdio server relays such a stream through `subscriptionStreamRegistry` (see
**Listen streams** above): the server filters and tags, the proxy only routes.

vMCP now **serves** that method on its client edge
(`pkg/vmcp/server/modern_subscriptions.go`), and deliberately does **not** use
`serverStreamRegistry`. The reason is that the handler honors no subscriptions:
the honored set is intersected against the capabilities `server/discover`
advertises, every push flag there is false, so the acknowledged set is always
empty and the stream terminates immediately. With nothing to fan out, wiring in a
fan-out registry from another package would add an abstraction with zero
consumers. What the handler does implement is the wire contract — a long-lived
POST rather than a GET, keyed per-subscription-id (the listen request's own
JSON-RPC id) rather than per session ID since Modern has no sessions, an initial
`notifications/subscriptions/acknowledged`, and
`io.modelcontextprotocol/subscriptionId` tagging.

`serverStreamRegistry` remains the sensible seam for the piece still missing:
actual **delivery** of notifications on a Modern listen stream (#5743). That work
needs per-notification-type AND per-URI opt-in filtering rather than blanket
fan-out, and per `schema/2026-07-28/schema.ts` must tag *every* notification with the
subscription id, not just the acknowledgement. `dispatcher_streams.go` is
therefore still intentionally kept transport-agnostic (no HTTP types), so that
when delivery lands it does not also require rewriting the fan-out primitives.

## Error Handling

### Connection Failures

**Stdio Transport:**
- Container exit → Proxy stops
- Stdin/stdout errors → Logged, proxy continues
- JSON-RPC parse errors → Skipped, logged

**SSE/Streamable HTTP Transports:**
- Upstream connection failure → 502 Bad Gateway
- Upstream timeout → 504 Gateway Timeout
- Middleware rejection → Appropriate HTTP status

**Remote Servers:**
- DNS resolution failure → 502 Bad Gateway
- TLS errors → 502 Bad Gateway with details
- Authentication failures → Forwarded from remote

### Middleware Errors

- **Authentication failure** → 401 Unauthorized
- **Authorization failure** → 403 Forbidden
- **Parse error** → Request continues (best effort)
- **Audit error** → Logged, request continues

## Performance Considerations

### Buffering

**Stdio transport:**
- **Message channel size**: 100 (configurable)
- **Response channel size**: 100 (configurable)
- **Backpressure**: Channels block when full

**Transparent proxy:**
- **No buffering**: Direct streaming via `httputil.ReverseProxy`
- **Flush interval**: -1 (flush immediately)

### Connection Pooling

**Transparent proxy:**
- Uses `http.DefaultTransport`
- Keep-alive enabled by default
- Connection reuse across requests
- Idle timeout: 90 seconds (Go default)

### Throughput

- **No artificial rate limiting** - Middleware can add rate limiting
- **Async processing**: Requests processed concurrently
- **Streamable HTTP**: Pipelined requests supported

## Security

### Network Isolation

**Implementation**: [`toolhive-core/permissions`](https://github.com/stacklok/toolhive-core/tree/main/permissions)

- MCP servers can run in isolated networks
- Egress proxy for allowed destinations
- No internet access by default (unless using `network` profile)

### TLS Support

**Architecture:**
- **Remote MCP servers**: Full HTTPS support with certificate validation
- **Custom CA bundles**: Configurable for clients that connect to private-CA or self-signed endpoints
- **Local proxy**: HTTP only (localhost binding for security). The embedded auth server can run a separate TLS listener on port 8443 for SPIFFE X.509 client authentication; MCP traffic stays on the plain HTTP port. See [Auth Server TLS Listener](19-auth-server-tls-listener.md).
- **Trust store**: Clients either use the system CA bundle, a pinned custom bundle, or (for embedded auth-server upstreams and trusted issuers) system roots plus a custom bundle

A custom CA bundle does not disable the HTTPS and network protections applied to the client. In particular, the server-supplied endpoint paths retain redirect and private-IP safeguards unless the corresponding explicit development or in-cluster options are configured.

See [TLS and CA trust](#tls-and-ca-trust) for the distinction between pinned and additive trust and the Kubernetes `caBundleRef` configuration.

### Trust Proxy Headers

**Implementation**: `pkg/transport/proxy/httpsse/http_proxy.go`, `pkg/transport/proxy/transparent/transparent_proxy.go`

For deployment behind reverse proxy, proxies respect X-Forwarded headers (Host, Port, Proto, Prefix).

**Security**: Only enable if ToolHive is behind trusted reverse proxy.

### MCP-Protocol-Version Validation (Streamable HTTP)

**Implementation**: `pkg/transport/proxy/streamable/streamable_proxy.go`, `pkg/transport/proxy/streamable/utils.go`

By default, the streamable HTTP proxy is version-agnostic: it accepts any
`MCP-Protocol-Version` header value (including an absent header, per the
streamable HTTP spec's rule to assume `2025-03-26`). This is intentional --
the proxy is transport-level and does not depend on a specific MCP revision,
so it avoids being pedantic and breaking on new protocol dates.

**Opt-in strict mode**: `thv run --strict-protocol-validation` rejects a
request whose `MCP-Protocol-Version` header names an unknown/unsupported MCP
revision with HTTP 400. An absent header is still accepted in strict mode.
The set of recognized revisions is `supportedMCPVersions` in
`pkg/transport/proxy/streamable/utils.go`. This is wired through
`runner.WithStrictProtocolValidation` -> `RunConfig.StrictProtocolValidation`
-> `types.Config.StrictProtocolValidation` -> `StdioTransport.SetStrictProtocolValidation`
-> `streamable.WithStrictProtocolValidation`.

### SSE Endpoint URL Rewriting

**Problem**: When using path-based ingress routing that strips path prefixes:

1. Ingress receives `GET /playwright/sse`, rewrites to `GET /sse`
2. Backend MCP server responds with `event: endpoint\ndata: /sse?sessionId=abc`
3. Client constructs incorrect URL without prefix

**Solution**: The transparent proxy rewrites SSE endpoint URLs with the correct prefix.

**Priority order for prefix determination:**
1. Explicit `--endpoint-prefix` configuration (highest priority)
2. `X-Forwarded-Prefix` header (when `--trust-proxy-headers` is true)
3. No rewriting (default)

**Example:**
```bash
thv run --transport sse --endpoint-prefix /playwright playwright
```

**Kubernetes CRD:**
```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPServer
spec:
  endpointPrefix: /playwright
  trustProxyHeaders: true
```

**Implementation**: `pkg/transport/proxy/transparent/sse_response_processor.go` - `rewriteEndpointURL()`, `getSSERewriteConfig()`

## Transport Factory

**Implementation**: `pkg/transport/factory.go`

```go
func (*Factory) Create(config types.Config) (types.Transport, error) {
    switch config.Type {
    case types.TransportTypeStdio:
        // Create stdio transport with proxy mode
        tr := NewStdioTransport(...)
        tr.SetProxyMode(config.ProxyMode)
        return tr, nil
    case types.TransportTypeSSE:
        // Create HTTP transport (transparent proxy)
        return NewHTTPTransport(types.TransportTypeSSE, ...), nil
    case types.TransportTypeStreamableHTTP:
        // Create HTTP transport (transparent proxy)
        return NewHTTPTransport(types.TransportTypeStreamableHTTP, ...), nil
    }
}
```

**Key insight**: SSE and Streamable HTTP use the same `NewHTTPTransport` function, which creates a transparent proxy.

## Related Documentation

- [Middleware](../middleware.md) - Middleware chain details
- [Deployment Modes](01-deployment-modes.md) - How transports work in each mode
- [RunConfig and Permissions](05-runconfig-and-permissions.md) - Transport configuration
- [Core Concepts](02-core-concepts.md) - Transport concepts and terminology
- [Operator Architecture](09-operator-architecture.md) - How the operator and proxy-runner set up transports in Kubernetes
