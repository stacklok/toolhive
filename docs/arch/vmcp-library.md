# vMCP Library Embedding

## Overview

The `pkg/vmcp/` packages provide a stable Go library for embedding vMCP functionality into downstream projects. The library is designed for import — not just for internal use — and `github.com/stacklok/brood-box` is the reference production embedder.

## Why a Stability Table

Downstream consumers like `brood-box` need predictability across ToolHive releases. Without explicit stability guarantees, any refactor in `pkg/vmcp/` could silently break embedders. The stability table below formalises the contract: **Stable** packages have semver-aligned compatibility guarantees; **Experimental** packages may change before stabilising; **Internal** packages are not for external use.

## Library Embedding Pattern

### Importing `pkg/vmcp/`

```go
import (
    vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
    "github.com/stacklok/toolhive/pkg/vmcp/server"
    "github.com/stacklok/toolhive/pkg/vmcp/aggregator"
    "github.com/stacklok/toolhive/pkg/vmcp/router"
)
```

The `pkg/vmcp/` root package (`github.com/stacklok/toolhive/pkg/vmcp`) contains only shared domain types (`types.go`, `errors.go`) and is always safe to import.

### Backends linked by import

Kubernetes-, Redis- and SQLite-backed implementations live in their own packages, so an embedder that keeps state in memory compiles none of them. Import the package (a blank import is enough) to use the backend; without it, the constructor returns an error naming the package.

| Backend | Import |
|---------|--------|
| Redis session storage (`sessionStorage.provider: redis`) and Redis-shared optimizer embeddings | `pkg/vmcp/server/redisstorage` |
| Optimizer tool store (`optimizer.NewOptimizerFactory`) | `pkg/vmcp/optimizer/sqlitestore` |
| Runtime workload discovery (`aggregator.NewBackendDiscoverer`) | `pkg/vmcp/discovery/environment` |
| Redis auth server storage (storage type `redis`) | `pkg/authserver/storage/redisstore` |

### Reference Implementation: brood-box

[`github.com/stacklok/brood-box`](https://github.com/stacklok/brood-box) embeds `pkg/vmcp/` under `internal/infra/mcp/`. It demonstrates the recommended pattern:

1. Load a `vmcpconfig.Config` from YAML or programmatically.
2. Instantiate a `discovery.Manager`, `vmcp.BackendRegistry`, router, and backend client.
3. Build a `server.Server` via `server.New(ctx, cfg, router, backendClient, discoveryMgr, backendRegistry, workflowDefs)`.
4. Call `server.Start(ctx)` and `server.Stop(ctx)` for lifecycle management.

This is the same path used by `pkg/vmcp/cli/serve.go` in the `thv vmcp serve` command; the library has no CLI-specific coupling.

### Shutdown ownership and incomplete drains

When serving the handler returned by `Server.Handler` in another HTTP server or
framework, embedders **must stop accepting requests and fully drain that hosting
server before calling `Server.Stop`**. `Stop` cannot drain an externally hosted
handler. If the hosting server's drain is incomplete, leave vMCP cleanup pending
and retry that drain with a fresh context before calling `Stop`.

For the HTTP server owned by `Server.Start`, `Stop` allows up to 10 seconds (or the
caller's earlier context deadline) for HTTP draining. This is **not a bound on total
cleanup time**. If HTTP shutdown fails, `Stop` returns the error without
force-closing active connections or closing request-used resources, including the
core, workflow audit writer, and session storage. The listener is closed, but
cleanup remains pending. The caller may retry `Stop` serially with a fresh context
to finish draining and then release resources. This retry contract applies only to
incomplete HTTP drains: `Stop` does not support arbitrary repeated or concurrent
calls; the session manager's `Stop` is not idempotent.

Direct core callers must prevent new calls and wait for in-flight calls to finish
before `core.VMCP.Close`; `Close` does not drain calls itself.

The CLI retains its existing error-and-exit policy rather than retrying an
incomplete drain. Pending cleanup does not guarantee terminal workflow audit
records will be written if the process terminates before requests finish.

### Host Header Check

When vMCP is reached over a loopback connection, MCP requests whose `Host`
header is not `localhost` or a loopback IP get `403 Forbidden: invalid Host
header`. This protects against DNS rebinding. It applies to both MCP protocol
revisions (go-sdk already rejected such 2025-11-25 and earlier requests in most
cases; vMCP now applies the check itself, ahead of both revisions).

A tunnel or reverse proxy that forwards to 127.0.0.1 and keeps the client's
`Host` (for example cloudflared, Caddy, Traefik or oauth2-proxy) must rewrite
`Host` to a loopback name such as `localhost:4483`. In cloudflared, set
`originRequest.httpHostHeader` to `localhost:4483`. In Caddy, use
`header_up Host {upstream_hostport}`. In oauth2-proxy, use
`--pass-host-header=false`. nginx's default `proxy_pass` to 127.0.0.1 sends a
loopback `Host` and works; `proxy_set_header Host $host` (or `$http_host`)
passes the client's `Host` and gets 403.

Clients configured with `http://host.docker.internal:PORT` (for example from a
Docker Desktop container) or `http://0.0.0.0:PORT`, or with an `/etc/hosts`
alias, also get 403. Use `localhost` or `127.0.0.1`.

`/health`, `/ping`, `/readyz`, `/status`, `/api/backends/health`, `/metrics`,
`/.well-known/` and the embedded auth server routes are not affected. Every
other path is served by the MCP handler and is checked.

When incoming auth is configured, an unauthenticated request with a non-loopback
`Host` is answered 401 by auth before the Host check runs.

The check only applies to connections that arrive over loopback. A vMCP bound to
0.0.0.0 with anonymous auth and reached through a LAN IP is not protected by it
(go-sdk behaves the same), so do not combine a non-loopback bind with anonymous
auth.

The guard reads the connection's local address from the request context
(`http.LocalAddrContextKey`, set by net/http's server). When an embedder invokes
the handler without it (not through net/http), the guard lets the request
through, as go-sdk does. Embedders serving the handler some other way must
provide their own Host check.

### Anonymous Usage Metrics

An embedded vMCP sends no anonymous usage metrics and no update checks. Only
ToolHive's own entry points, `thv vmcp serve` and the `vmcp` binary (which the
operator deploys), report them, through `pkg/vmcp/cli.Serve`; see the
[usage metrics middleware](../middleware.md#6-usage-metrics-middleware) for
what they send. `server.New` and `server.Serve` start no collector, and
`ServerConfig.UsageMetricsMiddleware` is nil unless the embedder sets it.
Embedders should leave it unset: reports from an embedding product would reach
ToolHive under opt-outs that product's users have not been told about.

### Call-bound access tokens

The vMCP always enforces an access token that carries an `authorization_details`
entry of type `https://toolhive.dev/mcp_tool_call`: with a tool-call entry it may
start only the one `tools/call` the entry names, once (a retried call needs a fresh
token); with a list-call entry it may send only the list method the entry names, once,
answered with only that backend's items.
`server.Config.CallBinding` (a `*callbinding.Binding`, built by `callbinding.New`
from a `callbinding.Config`) adds the clients whose tokens
must carry an entry (matched on `client_id`, or `azp` when `client_id` is absent),
the maximum call duration, the single-use record, and the `realm`,
`resource_metadata` and `scope` of the 401 challenge. Set `Challenge` to what the
token validator in front of the vMCP sends, so a refused token gets the same
challenge from both: call binding answers a refusal that describes the token with
401 and `invalid_token`, and a refusal of the request with 403 and no challenge. The
default record is in memory and covers one replica; with sessions in Redis, supply a
shared `Record`. Give the same `Binding` to the incoming auth factory
(`factory.WithCallBinding`). By default `exp` is strict. With
`callbinding.Config.ExpiredTokenAdmission`, a list of `{Issuer, ClientID, Grace}`
entries that `vmcp serve` and the operator never set, the token validator accepts,
for a matching token and for the entry's grace after `exp`, the messages of a call
that outlives its token (a cancellation, an elicitation answer, a GET or DELETE on
the call's session); if the factory was not given the `Binding`, they get 401 once
the token expires, and the vMCP logs a warning when a call-bound tool call starts.
`Serve` refuses a `Binding` that `callbinding.New` did not build.

Upgrading an embedder from the previous call-binding API:

| Before | After |
|--------|-------|
| `ServerConfig.CallBinding: callbinding.Config{...}` | `b, err := callbinding.New(callbinding.Config{...})`, then `ServerConfig.CallBinding: b` |
| `factory.NewIncomingAuthMiddleware(ctx, cfg, ...)` | `factory.NewIncomingAuthMiddleware(ctx, cfg, ..., factory.WithCallBinding(b))`, with the same `b` | List a client only once the authorization servers
in front of the vMCP put the entry into that client's access tokens; otherwise every
call from it is refused. See
[Call-bound access tokens](10-virtual-mcp-architecture.md#call-bound-access-tokens).

### Delegated upstream credentials

Build an outgoing auth registry with `vmcpauth.NewDefaultOutgoingAuthRegistry()`
and pass an `upstreamtoken.UserCredentialReader` to the strategies you register:

```go
registry := vmcpauth.NewDefaultOutgoingAuthRegistry()
withReader := strategies.WithUserCredentialReader(reader)
for _, strategy := range []vmcpauth.Strategy{
	strategies.NewUpstreamInjectStrategy(withReader),
	strategies.NewTokenExchangeStrategy(envReader, withReader),
	strategies.NewAwsStsStrategy(withReader),
	strategies.NewOBOStrategy(envReader, withReader),
	strategies.NewXAAStrategy(envReader, withReader),
} {
	if err := registry.RegisterStrategy(strategy.Name(), strategy); err != nil {
		return fmt.Errorf("register %s strategy: %w", strategy.Name(), err)
	}
}
```

On `AdmissionRouteDelegated`, `upstream_inject` reads the provider's access
token, as do `token_exchange`, `aws_sts`, and `obo` when a subject provider is
named. When no subject provider is named, those three exchange strategies use
`Identity.Token` and do not need a reader. `xaa` reads the provider's ID token
and checks its expiry locally with zero clock skew before exchanging it.

`factory.NewOutgoingAuthRegistry`, and therefore the stock `thv vmcp serve`,
does not pass a reader yet. All five strategies fail closed there when a
delegated request requires a provider credential. `RegisterStrategy` rejects
names that are already registered, so build a new registry rather than trying
to replace strategies in the factory's registry.

When a reader is required but missing, the strategy fails with `upstream
credential unavailable` rather than falling back to the identity's token maps.
Interactive and unspecified routes still use `Identity.UpstreamTokens` for
provider access tokens and `Identity.UpstreamIDTokens` for provider ID tokens.

The reader must read user-keyed storage, because the strategy looks credentials
up by platform user ID. ToolHive's in-process reader over storage that is not
user-keyed is refused when you pass it to `WithUserCredentialReader`, and
delegated requests then fail closed with `upstream credential unavailable`. A
reader you write yourself must read by user ID; the strategy cannot check this
unless the reader implements `upstreamtoken.UserKeyedReader`. When using
ToolHive's in-process reader over user-keyed storage, follow the [incoming validator startup requirements](11-auth-server-storage.md#validator-rule-for-embedded-issuer-tokens).
See [delegated credential failures](../error-handling.md#vmcp-delegated-credential-failures)
for how missing or unavailable credentials affect discovery and tool calls.

### Direct admission

To use direct admission, call `Identity.AdmitDirect(provider)` after verifying
a third-party access token and before publishing the identity to the request
context. Check the returned error: `AdmitDirect` leaves the identity unchanged
on error, so stop without publishing it if admission fails. Keep the direct
provider out of both `UpstreamTokens` and `UpstreamIDTokens`. Do not call
`AdmissionPolicy.LoadUpstreamTokens` for a direct identity (with a reader it
returns an error) or set Cedar's `primaryUpstreamProvider` to the direct
provider.
See [Direct admission for embedders](17-token-exchange-delegation.md#direct-admission-for-embedders).

### Sign-in tools for pending backends

When a delegated user has not connected a backend's provider, vMCP keeps the
backend in the view with no tools. To list a sign-in tool for it instead, pass
`aggregator.WithSignInTools` as an option to `NewDefaultAggregator`:

```go
agg := aggregator.NewDefaultAggregator(
	backendClient, resolver, aggCfg, tracerProvider,
	aggregator.WithSignInTools(nil), // nil: default naming
)
```

The option is off unless you pass it, and there is no config field or CRD
setting for it. The default name is the backend's prefix format applied to
`sign_in` (for example `github_sign_in`) under the `prefix` strategy, and
`<backend ID>_sign_in` under `priority` and `manual`. If you prefix backend
tools yourself, pass a function so the sign-in names follow your prefix. The
same applies if you build your own prefix conflict resolver or name tools
differently from the aggregation config: the default naming reads the prefix
format of the aggregation config, so it would not match your tool names. If two
or more backends map to the same sign-in name, none of them gets a sign-in tool
for it, but the name stays reserved. A name that is not 1 to 128 characters of
letters, digits, underscore, dot and hyphen is skipped.

```go
aggregator.WithSignInTools(func(backendID string) string {
	return myServedToolName(backendID, "sign_in")
})
```

A call to a sign-in tool returns the backend's delegated authorization error
from `VMCP.CallTool` while the backend is pending, and never reaches a
`BackendClient`. The exception is a connect answerer that returns an answer:
then `CallTool` returns the URL elicitation answer, and a decorator no longer
sees `DelegatedAuthRequiredError`. The simpler way to answer with your own link
is to set a `ConnectAnswerer`; see
[Letting vMCP produce the answer](#letting-vmcp-produce-the-answer). You can
also decorate `VMCP.CallTool` as described in
[Answering a call with a URL elicitation](#answering-a-call-with-a-url-elicitation),
but a decorator that wants to win must answer before calling the core.
For the name reservation, caching, the marker on list items, and what happens
after a connect, see
[Sign-in tools for pending backends](10-virtual-mcp-architecture.md#sign-in-tools-for-pending-backends).

`NewDefaultAggregator` takes a trailing `opts ...Option` parameter. Calls
that pass the four existing arguments compile unchanged. Code that assigns the
function to a variable or field of a non-variadic function type no longer
compiles; wrap it in a closure.

### Per-backend list exclusions

vMCP lists every kind a backend advertises: tools, prompts, resources, and
resource templates. (Persistent 2025-11-25 session initialization lists only
tools, prompts and resources, so `ResourceTemplates` has no effect there.) To
stop vMCP from listing some of them for one backend, set `ListExclusions` on
the `vmcp.Backend` you register:

```go
backend := vmcp.Backend{
	ID:      "inventory",
	BaseURL: "https://inventory.example.com/mcp",
	// ...
	ListExclusions: vmcp.ListExclusions{
		Prompts:           true,
		Resources:         true,
		ResourceTemplates: true,
	},
}
```

This is useful when a backend serves some lists under different credentials
than others, for example when its tool list is open but its other lists need
authentication.

- The zero value excludes nothing, so a backend that does not set the field
  keeps listing everything it advertises.
- vMCP never sends the list request for an excluded kind. This holds on the
  2025-11-25 and 2026-07-28 listing paths, on refresh, when a persistent
  2025-11-25 session initializes, and in health probes. Filtering the results
  afterwards would still send the request.
- An excluded kind adds no items and no routes for that backend. Exclusions
  do not change the requests vMCP sends to other backends; conflict
  resolution still applies to what is left.
- `Resources` and `ResourceTemplates` are separate. Either can be excluded
  while the other is still listed.
- Protocol negotiation, outbound credentials, and authorization do not change.
- There is no config field or CRD setting for it. Set it only in Go.
- A persistent 2025-11-25 session lists the backend once, when the session
  opens. After you change a backend's exclusions, reconnect sessions that are
  already open to drop entries listed before the change.
- A persistent 2025-11-25 session ignores `list_changed` notifications for
  excluded kinds, so they do not trigger a resync. A
  `notifications/resources/list_changed` covers both resources and resource
  templates, so it is ignored only when both are excluded.
- Aggregated capabilities are cached (30 seconds by default), so new requests
  can see the old view until the cache entry expires or
  `InvalidateCapabilityCache` is called.
- Health probes pick up a change only when the backend list is refreshed
  through `UpdateBackends`.
- A backend that is waiting for the user to connect still shows its sign-in
  tool when `Tools` is excluded.

For where the exclusion applies, see
[Aggregation Pipeline](10-virtual-mcp-architecture.md#aggregation-pipeline).

## `pkg/vmcp/` Stability Table

The table below maps every sub-package to its stability level per RFC THV-0059. Verify against the merged RFC if there is a discrepancy.

| Package | Stability | Notes |
|---------|-----------|-------|
| `pkg/vmcp` (root) | Stable | Shared domain types (`BackendTarget`, `Tool`, etc.) and errors; public API |
| `pkg/vmcp/config` | Stable | Config structs and YAML loader; `Config`, `BackendConfig`, `OptimizerConfig` |
| `pkg/vmcp/aggregator` | Stable | Backend discovery and capability merge; `Aggregator` interface |
| `pkg/vmcp/router` | Stable | Request routing and tool name translation; `Router` interface |
| `pkg/vmcp/server` | Stable | Server constructor and lifecycle; `New`, `Start`, `Stop` |
| `pkg/vmcp/session` | Stable | Session factory and per-session routing table |
| `pkg/vmcp/auth` | Stable | Incoming/outgoing auth interfaces; `IncomingAuthenticator`, `OutgoingAuthRegistry` |
| `pkg/vmcp/client` | Stable | Backend HTTP client; used for all backend MCP calls |
| `pkg/vmcp/health` | Stable | Health monitor; `HealthMonitor` interface and implementations |
| `pkg/vmcp/status` | Stable | `Reporter` (alias of `vmcp.StatusReporter`); CLI and K8s reporter implementations |
| `pkg/vmcp/optimizer` | Experimental | Optimizer interface and TEI integration; tier API may evolve |
| `pkg/vmcp/optimizer/sqlitestore` | Experimental | Links the SQLite tool store into `NewOptimizerFactory`; `WithSharedEmbeddings` |
| `pkg/vmcp/cli` | Experimental | New in Phase 4; `Serve`, `Init`, `Validate` entry points may change before stabilisation |
| `pkg/vmcp/callbinding` | Experimental | Call-bound access tokens: `Config`, `New` and `Binding` (shared by the server and the token validator through `Binding.TokenValidatorOption`), `ExpiredTokenAdmission` and `ValidateExpiredTokenAdmission` (admission after `exp`, off by default and set only in Go), the `Record` interface and `MemoryRecord`, `FromClaims` and `Token`, `ReadListResponse`, `ListResponse` and `ListParamsCarryCursor`, the refusal reasons. `ArgumentsSHA256` is a wire contract shared with the clients that request these tokens: it changes only with a new entry type |
| `pkg/vmcp/composer` | Experimental | Composite tool DAG executor; workflow API not yet stable |
| `pkg/vmcp/discovery` | Experimental | Workload `Discoverer` contract and the runtime discoverer registry |
| `pkg/vmcp/discovery/environment` | Experimental | Links runtime workload discovery: Kubernetes workloads or the local workload manager |
| `pkg/vmcp/server/redisstorage` | Experimental | Links Redis session storage and Redis-shared optimizer embeddings into the server |
| `pkg/vmcp/conversion` | Internal | CRD-to-config conversion; K8s-specific, not for local embedding |
| `pkg/vmcp/headerforward` | Internal | Per-backend HTTP header-forwarding round-tripper; the root `headerforward` package only; `pkg/vmcp/headerforward/wirefmt` is a separate wire-format helper used by aggregator/workloads/cli/operator |
| `pkg/vmcp/k8s` | Internal | Kubernetes-specific discovery; not for local embedding |
| `pkg/vmcp/workloads` | Internal | Kubernetes workload discoverer; aliases the `pkg/vmcp/discovery` contract; not for local embedding |
| `pkg/vmcp/schema` | Internal | MCP schema parsing; subject to change |

## Stability Declaration Convention

The `pkg/vmcp/` sub-packages do not currently carry in-source stability annotations. The stability levels in the table above are derived from RFC THV-0059 and are documented here as the authoritative reference for downstream consumers. Reviewers should consult this table (and the RFC) when evaluating whether a proposed change to a `pkg/vmcp/` package constitutes a breaking change.

## Compatibility Guarantees for Stable Packages

For packages marked **Stable**:

- **No breaking API changes** between patch and minor releases.
- **No import-path renames** without a compatibility shim and deprecation notice.
- **Deprecation policy**: a package or function is deprecated with a `// Deprecated:` comment for at least one minor release before removal.
- **Semver alignment**: breaking changes (if ever necessary) are reserved for major version bumps.

For packages marked **Experimental**:

- The API may change in any minor release.
- Changes will be noted in the release changelog.
- Callers should pin to a specific minor version until the package stabilises.

For packages marked **Internal**:

- No compatibility guarantees of any kind.
- These packages may be reorganised, merged, or removed at any time.

## Guidance for Downstream Embedders

### Pinning

Pin to a specific ToolHive minor version in your `go.mod`:

```
require github.com/stacklok/toolhive v0.Y.Z
```

Watch the [ToolHive changelog](https://github.com/stacklok/toolhive/releases) for Experimental package changes before upgrading.

### Upgrading

1. Check the release notes for any changes to packages you import.
2. Run `go mod tidy` after updating the version.
3. Ensure your tests cover the vMCP integration paths so breaking changes are caught early.

### Answering a call with a URL elicitation

To send the user to a page of yours (for example, to reconnect one backend's
credential) and then have the client retry, return the URL elicitation answer
from a `BackendClient` or `VMCP` decorator's `CallTool` (the two differ in
telemetry, below). The example is a `BackendClient` decorator, which keys
off the backend target:

```go
func (d *connectDecorator) CallTool(ctx context.Context, target *vmcp.BackendTarget,
	name string, args, meta map[string]any, headers map[string]string,
) (*vmcp.ToolCallResult, error) {
	if !d.store.HasCredential(ctx, target.WorkloadID) {
		e, err := vmcp.NewURLElicitation(target.WorkloadID,
			"https://connect.example.com/"+target.WorkloadID, "Reconnect "+target.WorkloadName)
		if err != nil {
			return nil, err
		}
		answer, err := vmcp.NewURLElicitationRequiredError(e)
		if err != nil {
			return nil, err
		}
		return nil, answer
	}
	return d.BackendClient.CallTool(ctx, target, name, args, meta, headers)
}
```

A `VMCP` decorator returns the same answer from
`CallTool(ctx, identity, name, args, meta)`. It has no backend target, so it
decides from the tool `name` and the caller's `identity`.

vMCP renders the answer per protocol. A client that declared
`elicitation.url` gets the URL: a Modern client as `input_required`, a Legacy
(2025-11-25) client as the `-32042` error, which also carries your
elicitation ID. By default every other client gets a fallback carrying your
elicitation messages and not the URL, and so does a Legacy session served by
a replica that did not see its `initialize`. If a client without URL mode
still needs a way to reach your page, set your own text for those fallbacks.
`WithFallback` returns a copy, so keep the result and check the error:

```go
answer, err = answer.WithFallback(text)
if err != nil {
	return nil, err
}
return nil, answer
```

It sets the Legacy `isError` text and, for a Modern (2026-07-28) client
without URL mode, an `isError` result at HTTP 200 in place of `-32021`. That
client then no longer learns that declaring `elicitation.url` would work, and
the audit log records the call as a success. `answer.WithLegacyFallback(text)`
sets only the Legacy text and keeps `-32021` on Modern. vMCP renders the text
as given, so whatever you write into it, a link included, is shown to the
model. See
[10-virtual-mcp-architecture.md](10-virtual-mcp-architecture.md#answering-a-call-with-a-url-elicitation)
for the render table. You own the connect page, its identity check, and the
credential store; vMCP owns only the protocol rendering. Your obligations:

- **Put nothing sensitive in the URL.** No credentials, tokens, PII, or
  pre-authenticated links. A client that declared URL mode shows the URL to
  the user and may log it, and with audit `includeResponseData` on, vMCP's
  own audit log stores it too. The same rules apply to a link you write into
  fallback text, and more so: it goes to the model as tool output and lands
  in the audit log the same way, and vMCP does not check it (use https).
- **Expect your decorator to be called on the retry.** vMCP does not pass the
  client's `inputResponses` to your decorator, so it answers the retry from
  its own state. If it answers again after the user declined or cancelled,
  vMCP ends the loop with an `isError` result carrying your message instead
  of asking again, even if your elicitation ID changed between the two
  calls. If it answers again after an accept, the user is asked again, until
  the client's retry cap. The elicitation ID must be unique within the answer;
  any unique value works, and a per-call random ID is fine. vMCP does not
  compare IDs across calls and never sends `notifications/elicitation/complete`.
- **Verify who opens the page.** The page must check that the user who opens
  it is the same vMCP-authenticated subject the answer was issued to (for
  example, by requiring the same sign-in and comparing the issuer and
  subject), so a forwarded or leaked link cannot bind a credential to the
  wrong user.
- **Know how telemetry sees it.** With telemetry enabled
  (`core.Config.TelemetryProvider` set), vMCP's backend telemetry wraps the
  `BackendClient` you pass as `core.Config.BackendClient`, so an answer
  returned from that decorator is recorded as a failed backend call: it
  increments the error counter and marks the span as an error. The
  `mcp.client.operation.duration` histogram carries `error.type`, the Go
  type of the returned error (`*vmcp.URLElicitationRequiredError` when
  returned unwrapped), and the span's `exception` event carries the same
  type as `exception.type`, so both tell an answer apart from a real backend
  failure. `exception.message` is `Error()`, which has no URL. Only the
  legacy error counter has no type label. A `VMCP` decorator sits above
  the core, so its answers never reach backend telemetry, and without
  telemetry nothing is recorded. Count answers in your decorator if you need
  a dedicated metric.

#### Letting vMCP produce the answer

Instead of a decorator, you can set a `ConnectAnswerer` on `server.Config` or
`core.Config`. When a `tools/call` fails because the user has not connected
the provider (a listed sign-in tool, or a real tool whose credential read
needs authorization), the core calls it and returns the answer it gives:

```go
cfg.ConnectAnswerer = func(ctx context.Context, req vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
	e, err := vmcp.NewURLElicitation("connect-"+req.Provider+"-"+newID(),
		"https://connect.example.com/"+req.Provider,
		"Connect your "+req.Provider+" account to use the "+req.BackendID+" server.")
	if err != nil {
		return nil, err
	}
	return vmcp.NewURLElicitationRequiredError(e)
}
```

`ConnectRequest` has the caller's `Identity` (nil for an anonymous caller),
the `Provider`, the `BackendID` and the `ToolName`. Treat the identity as
read-only and do not log it. The function runs on every call that needs a
connect, so it must be safe for concurrent use. Return nil to keep the plain
"requires upstream authorization" result. An error is treated like nil and
logged at `DEBUG`. Put nothing sensitive in the URL, as above.

- **The default.** When `server.Config.AuthServer` is set and `ConnectAnswerer`
  is nil, `server.New` answers with the embedded auth server's fixed
  `/oauth/connect?provider=<name>` link, only for tokens that auth server
  issued, when the auth server was built with `runner.WithUserKeyedUpstreamStorage`
  and `runner.WithConnectEntryPoint`; otherwise it gives no answer. It sets a
  plain-text fallback that names the provider and the
  backend and says how to connect without giving a link, so clients
  without URL mode get a readable `isError` result and not a protocol error.
  An explicit `ConnectAnswerer` always wins. To keep the plain `isError` when
  `AuthServer` is set, set a `ConnectAnswerer` that returns `nil, nil`. The
  default link's auth server stores the row under whoever signs in at the
  identity provider, without checking that this is the user whose call was
  answered. That is the accepted trade-off described in
  [Who gets connected](11-auth-server-storage.md#who-gets-connected).
- **No default with `core.New`.** An embedder that builds the core with
  `core.New` and serves it with `Serve` gets no default answerer. Set
  `core.Config.ConnectAnswerer` if you want one.
- **Decorators.** The core's answer replaces the error unwrapped, and
  `URLElicitationRequiredError` has no `Unwrap`. So when an answerer is set, a
  `VMCP` decorator that inspects the core's error for
  `DelegatedAuthRequiredError` no longer finds it. Only a decorator that
  answers before, or instead of, calling the core still wins. A
  `BackendClient` decorator sits below the conversion, so an answer it returns
  is not passed to the connect answerer.
- **Code mode.** A script's tool call goes through the core, so the answerer
  runs, but a script cannot carry an elicitation. When the answerer returns an
  answer, the script receives its `Error()` text, `URL elicitation required:
  <messages>` (with the default answerer, "URL elicitation required: Connect
  your X account to use the Y server."), never the URL. Otherwise it receives
  the provider-named error.
- **Not converted.** Composite tools, `resources/read`, `prompts/get` and an
  unavailable credential (`-32603`) keep their current answers. See
  [the architecture page](10-virtual-mcp-architecture.md#answering-an-authorization-required-call-with-a-connect-link).

vMCP delivers the answer in-band, on the same authenticated request, and keeps
no state to resume: there is no elicitation ID to look up later and nothing a
different caller can resume. That is delivery, not binding. Binding who
completes the page is the page's job: the "Verify who opens the page"
obligation above applies to the answers you write. The default answerer's link
deliberately does not check it. That is an accepted deviation from the MCP
spec's requirement that the user who completes the flow is the user who
started it, until the binding follow-up. The retry is an ordinary
`tools/call`, which your decorator or answerer answers again from its own
state.

### Writing a `VMCP` decorator

A `VMCP` decorator usually embeds `core.VMCP` and overrides the methods it
changes. List calls (call-bound tokens that list one backend) are answered from
one aggregation through the optional `core.BackendCapabilitiesLookup` interface,
when the `VMCP` the server serves implements it. Embedding does not promote that
method, so a decorator that does not implement it gets list calls answered from
its own `LookupBackend` and `List*` methods: what it filters stays filtered, at the
cost of separate aggregations that can disagree. To keep the single aggregation:

- If your decorator narrows no list, forward the lookup. When the inner `VMCP`
  does not implement it either, `core.LookupBackendCapabilities` returns
  `core.ErrBackendCapabilitiesLookupUnsupported`, and the list call falls back as
  above.

  ```go
  func (d *myDecorator) LookupBackendCapabilities(ctx context.Context,
  	identity *auth.Identity, backendID string,
  ) (*core.AdmittedBackendCapabilities, error) {
  	return core.LookupBackendCapabilities(ctx, d.VMCP, identity, backendID)
  }
  ```

- If it narrows a list, narrow the same items in the result, or refuse that
  list method by setting its entry in `ListErrors`, which a list call answers
  with 503.

### What ToolHive Does Not Provide for Embedders

- Goroutine leak protection in Experimental/Internal packages — test your shutdown paths.
- Guarantees about the behaviour of K8s-internal packages (`k8s`, `workloads`, `conversion`) outside a Kubernetes environment.

## Related Documentation

- [Local vMCP CLI Mode](vmcp-local.md) — `thv vmcp` CLI surface and optimizer lifecycle
- [Virtual MCP Server Architecture](10-virtual-mcp-architecture.md) — Kubernetes-side vMCP (CRD, operator)
- [Groups](07-groups.md) — ToolHive groups used as vMCP backend source
