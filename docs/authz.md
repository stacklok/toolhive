# Authorization framework

This document describes the authorization framework for MCP servers managed by
ToolHive. The framework uses a pluggable architecture that allows different
authorization backends to be used based on configuration.

## Overview

ToolHive supports adding authorization to MCP servers it manages through a
pluggable authorizer system. The framework is designed to be extensible,
allowing different authorization engines to be implemented and registered.

### Architecture

The authorization framework consists of the following components:

1. **Authorizer interface**: A common interface (`pkg/authz/authorizers/core.go`)
   that all authorization backends must implement.
2. **AuthorizerFactory interface**: A factory interface for creating and
   validating authorizer instances from configuration.
3. **Registry**: A global registry (`pkg/authz/authorizers/registry.go`) where
   authorizer factories register themselves.
4. **Authorization middleware**: HTTP middleware that extracts information from
   MCP requests and delegates authorization decisions to the configured
   authorizer.
5. **Configuration**: A configuration file (JSON or YAML) that specifies which
   authorizer to use and its settings.

### Available authorizers

ToolHive provides the following authorizer implementations:

| Type | Description                                                                                      |
|------|--------------------------------------------------------------------------------------------------|
| `cedarv1` | Authorization using [Cedar](https://www.cedarpolicy.com/), a policy language developed by Amazon |
| `httpv1` | Authorization using an external HTTP-based Policy Decision Point (PDP) with PORC model           |

The framework is designed to support additional authorizers (e.g., OPA, Casbin,
or custom implementations).

## How it works

When an MCP server is started with authorization enabled, the following process
occurs:

1. The JWT middleware authenticates the client and adds the JWT claims to the
   request context.
2. The authorization middleware extracts information from the MCP request,
   including the feature, operation, and resource ID.
3. The configured authorizer evaluates the request against its policies.
4. If the request is authorized, it is passed to the next handler. Otherwise, a
   403 Forbidden response is returned.

MCP parsing validates every POST in an MCP middleware chain, on any path and
regardless of Content-Type. Missing or non-JSON media types do not bypass
request-level controls. Malformed, trailing, batched, ambiguous, or mixed
JSON-RPC envelopes are rejected before dispatch (HTTP 400; body-size failures
remain 413). So is a request whose `params` spell a member the parser reads in
another form that some decoders accept, such as `Arguments` or `argu-ments` for
`arguments`: the policy would otherwise see no arguments while the backend
reads them (see the parsing middleware in [middleware.md](middleware.md)).
Two member names in one object that differ only by Turkish dotted or dotless i
(`kır` and `kir`) are refused like a case variant, because Java and .NET
upper-casing merge them, so such a pair can no longer both be keys in tool
arguments or in an elicitation schema.
Valid client responses do not populate `ParsedMCPRequest`; their handling
remains transport-specific. Authorization middleware still refuses POSTs
without a parsed request, including client responses.

### What authorization decides on

Authorization decides on the request: the caller's claims, the operation, the
resource ID, and the arguments. When a mutating webhook rewrites the request,
authorization evaluates the rewritten version (see
[Dynamic webhook middleware](middleware.md#dynamic-webhook-middleware)). It does not see or limit
what the MCP server or its backend does while carrying out a permitted call,
and the only responses it filters are the list operations (see
[List operations](#list-operations)).

This matters when an MCP server reaches its backend with one shared credential
for every caller, such as a static API key or service account token. A policy
that pins a tool to one object, for example `issue_read` on a given issue, can
still permit a call whose result includes other objects the backend resolves
on its own, such as linked or blocking issues the shared credential can see.
A permitted write can also cause backend side effects outside the pinned
object, such as cross-references the backend adds to other issues. The request
looks the same whether or not this happens, so no request-level policy can
tell the two apart.

To keep callers apart at the data level, have each call reach the backend with
the caller's own credential, so the backend's access controls decide what each
caller can see and change. ToolHive supports this through token exchange and
through the embedded authorization server's per-user upstream tokens (see
[Understanding Auth, Upstream Swap, and Token Exchange Middleware](middleware.md#understanding-auth-upstream-swap-and-token-exchange-middleware)
and the user guide's
[Backend authentication](https://docs.stacklok.com/toolhive/concepts/backend-auth)). Confining
an agent to a subset of its own user's objects needs narrower credentials from
the backend itself, such as a token scoped to one repository.

### Numbers authorization cannot read exactly

Authorizers read every JSON number in a request's arguments as a 64-bit
floating-point value: Cedar converts that value to a `decimal`, and the HTTP
PDP authorizer (`httpv1`) re-encodes it in the PORC it sends. The MCP server,
however, receives the request's original bytes. For a number that does not
survive that reading, such as the integer 9007199254740993 (above 2^53, read as
9007199254740992) or 0.10000000000000000001 (read as 0.1), a policy would
decide on one value while a backend that parses numbers exactly executes
another.

When authorization is enabled, the authorization middleware therefore refuses
a request that hands its arguments to the authorizer (`tools/call`, including
the tool a `call_tool` meta-tool names, `prompts/get`, and `events/poll`,
`events/stream`, `events/subscribe` and `events/unsubscribe`) when a number in its
`params.arguments` is changed by that reading. This holds even when no policy
reads that argument: a `tools/call` carrying a 64-bit ID such as a snowflake ID,
or a nanosecond timestamp, as a JSON number is refused. Numbers elsewhere in
`params`, such as a numeric `_meta.progressToken`, are not checked, and neither
are requests that hand the authorizer no arguments: `resources/read`,
`resources/subscribe`, `skills/get`, `completion/complete`, list operations,
`find_tool`, and protocol messages such as `ping` and notifications. The
refusal is HTTP 400 with JSON-RPC error `-32600` (`Invalid Request`) and the
request's id, before any authorizer or the backend sees the request, and it is
recorded by the audit middleware as a denial. ToolHive logs one warning,
`rejected invalid MCP JSON-RPC message` with `reason=inexact_number` and the
method; the number itself is not logged. It applies to Cedar and `httpv1`
alike. A number whose shortest decimal form reads back unchanged, such as
`0.1`, `1e2`, `1.0` or `9007199254740992`, is not affected. A number literal
longer than 1 KiB is refused without being compared; no number that reads back
unchanged needs that many characters. Without authorization, nothing is checked
and such a request is forwarded unchanged.

Virtual MCP does not refuse these requests: it decodes each request and
re-encodes the arguments it sends to the backend, so its Cedar policies and the
backend act on the same rounded value.

Clients should send large integer IDs, and any value that needs more than about
15 significant digits, as JSON strings.

### Virtual MCP parity

Virtual MCP (`vmcp`) enforces the same Cedar policies through its core admission
seam rather than HTTP middleware, but the client-facing behavior matches a
single-server `thv run`: a denied `tools/call`, `resources/read`, or `prompts/get`
is rejected with **HTTP 403** and a JSON-RPC error whose code is `403`, and the
denied request is audited with outcome `denied` and
`metadata.extra.denial_reason` `policy_denied`, as the single-server
authorization middleware records its denials. The denial message is kind-only
(for example, `call denied by authorization policy`) and never reveals the
capability name or whether it exists, so it cannot be used to enumerate the
server.

Virtual MCP applies the same resource URI rules (see [MCP entities](#mcp-entities)) to
`resources/read` and to `completion/complete` with a `ref/resource`: a read of a URI
that is not in canonical form is denied, and a completion ref is refused only when it
is empty or contains a space or control character. For `completion/complete` the denial
is a JSON-RPC error, not an HTTP 403.

One ordering differs from the direct `thv run` proxies, where authorization runs
first: Legacy vMCP checks session ownership before the authorization gate. A request that
carries an `Mcp-Session-Id` the caller does not own, or that does not exist, gets
**HTTP 404** before any Cedar 403. A denied call on the caller's own session still gets
403. Two checks run before session ownership: the loopback `Host` guard, and call
binding. A request with an access token bound to one MCP call that the token does not
permit gets its 401 or 403 from call binding whatever session it names.

Call binding is not a Cedar policy and runs whether or not Cedar is configured. An
access token that carries an `authorization_details` entry of type
`https://toolhive.dev/mcp_tool_call` may start only the one `tools/call` its entry
names, once. A retried call, such as the retry after a URL elicitation, is a second
call and needs a fresh token. An entry that names a list call (a backend and a list
method) instead lets the token send that list method once, answered
with only that backend's items, all in one response without `nextCursor`; it cannot
start a `tools/call`. Before that list call, a `tools/call` or another list method gets
**HTTP 403** `method_mismatch`, and a list request that carries a `cursor` gets 403
`invalid_params`. A backend the caller is not admitted to anything of, including one
that does not exist or that cannot be discovered now, gets 403 `server_not_found`; one
the caller can see but that is not served now, for its health status or because listing
that kind of item failed for now, gets **HTTP 503**. The 403 `server_not_found` and the
503 for a backend's health status run the same authorization checks, over every
backend's items, whichever backend they name, so the time they take does not tell which
backends exist. A backend the user has not connected, which vMCP keeps
with no items, counts as discovered, so when every backend is in that state, and
sign-in tools are off, the answer is 403 `server_not_found`. While no backend of a non-empty group
can be discovered, a valid list call that has to discover backends gets **HTTP 503**,
whatever backend it names; a caller whose view is still cached is answered from it. None
of these uses up the token. Before its `exp`, such a token may also send, to the MCP endpoint:

- the handshake (`initialize`, `notifications/initialized`), the Modern
  `server/discover` probe and `ping`; `initialize` only until the token has started
  its call;
- `tools/list`, with a tool-call entry, filtered by Cedar as usual; it does not use
  up the token;
- GET and DELETE on sessions its principal owns, and once the token has started its
  call, only on that call's session;
- on the Legacy session of its tool call, while the call is open (its request is
  open, or its dispatch still runs, as after the client closes the call's POST): a
  `notifications/cancelled` for the call and any JSON-RPC response, such as an
  elicitation answer.

Call binding refuses everything else on the MCP endpoint. A refusal that describes the
token gets **HTTP 401** with `WWW-Authenticate: Bearer error="invalid_token"` (with the
same `realm` and `resource_metadata` as the token validator's challenges) and an RFC
6750 error body: the token has expired (`token_expired`), has already started its call
(`token_reused`), or its `authorization_details` or claims are unusable
(`malformed_entry`, `single_entry_required`, `claims_required`). The client needs a
new token. Any other refusal is about the request and gets **HTTP 403** with a JSON-RPC
error and no `WWW-Authenticate`, like a Cedar denial. In both cases the message ends
with the reason, and the request is audited as `denied` with
`metadata.extra.denial_reason`.

A client that acts on the reason reads it from a field rather than from the message
text, which may change:

- On a 401, the reason is a `reason` auth-param on the challenge, after
  `error_description`, and a `reason` member of the JSON body. `error` stays
  `invalid_token`. For example:

  ```text
  WWW-Authenticate: Bearer error="invalid_token", error_description="the access token is not accepted (token_reused)", reason="token_reused"

  {"error":"invalid_token","error_description":"the access token is not accepted (token_reused)","reason":"token_reused"}
  ```

- On a 403, the reason is `error.data.reason`:

  ```json
  {"jsonrpc":"2.0","id":2,"error":{"code":403,"message":"Forbidden: the access token does not permit this request (arguments_mismatch)","data":{"reason":"arguments_mismatch"}}}
  ```

The reasons are fixed strings, the `callbinding.Reason*` constants:

| Reason | Status | Meaning |
|--------|--------|---------|
| `token_expired` | 401 | The token's `exp` has passed. |
| `token_reused` | 401 | The token has already started its call, and the request would start another call or a new session. The first call may have run, so a client that cannot tell who sent it should not retry. |
| `malformed_entry` | 401 | The `authorization_details` claim, or its `mcp_tool_call` entry, does not have the required shape. |
| `single_entry_required` | 401 | The token carries more than one `mcp_tool_call` entry. |
| `claims_required` | 401 | A call-bound token has no usable `jti`, `iss` or `exp`. |
| `entry_required` | 403 | The token's client must use call-bound tokens, and the token has no `mcp_tool_call` entry. |
| `method_not_allowed` | 403 | The request is not one a call-bound token may send, or is not sent to the MCP endpoint. |
| `method_mismatch` | 403 | The entry names a list call, and the request is a `tools/call` or another list method. |
| `tool_mismatch` | 403 | `params.name` is not the entry's tool. |
| `tool_not_found` | 403 | The vMCP does not route the tool for this caller. |
| `tool_not_bindable` | 403 | The tool has no single backend, such as a composite tool. |
| `server_mismatch` | 403 | The vMCP routes the call to a backend other than the entry's server. |
| `server_not_found` | 403 | The list call's server is not a backend the caller is admitted to. |
| `invalid_arguments` | 403 | `params.arguments` is not one I-JSON object. |
| `arguments_mismatch` | 403 | The arguments' hash is not the entry's `arguments_sha256`. |
| `invalid_params` | 403 | The params cannot be read unambiguously, or a list call carries a `cursor`. |
| `session_mismatch` | 403 | A GET or DELETE names a session other than the call's. |
| `no_open_call` | 403 | A cancellation, response, GET or DELETE does not belong to an open call of the token. |

A 401 without `reason` comes from the token validator, not from call binding: for
example an expired token outside any admission grace, or a token whose signature
fails.

Two consequences are easy to miss. A token whose `authorization_details` claim is
malformed is refused on every request, whatever its client, even one that never
asked for call binding. And `exp` is strict: once a call-bound token expires, every
request with it gets 401, even one that cancels or answers a call still running.
`vmcp serve` and the operator have no setting to change that. A Go embedder can opt
in per issuer and client with `callbinding.Config.ExpiredTokenAdmission`, a list of
`{Issuer, ClientID, Grace}` entries matched against the token's `iss` and `client_id`
claims (`azp` is not read). For a matching token, a tool call that outlives its token
keeps, on its session, its cancellation, elicitation answers, and GET and DELETE, for
the entry's `Grace` after `exp`, and only until the call ends (its request has
returned and its dispatch has finished) or has run for the maximum call duration (30
minutes by default, which no `Grace` may exceed). Within the grace, a message for a
call that has ended is answered without being dispatched: 202 for its cancellation or
a response, 403 `no_open_call` for a GET or DELETE. Anything else after `exp` gets
401. This needs the token validator to share the vMCP's call binding
(`factory.WithCallBinding`).
See
[Call-bound access tokens](arch/10-virtual-mcp-architecture.md#call-bound-access-tokens).

For Legacy vMCP and stateful proxy requests, a delegated session is bound to the
issuer and user, the delegated route, the OAuth client (`client_id`), and the
immediate actor when present. Interactive and delegated tokens cannot reuse each
other's sessions, even for the same user, when the validator identifies the
delegated route. A token on that route with a missing or invalid `client_id`, a
malformed or incomplete `act`, or an explicit `act: null` cannot open or reuse a session.
On Legacy vMCP, a request that tries to reuse a session without a matching
binding gets the same plain-text 404 `Session terminated` as an unknown session.
See [vMCP session ownership](arch/10-virtual-mcp-architecture.md#session-ownership)
and [proxy session ownership](arch/03-transport-architecture.md#session-ownership)
for the binding rules and upgrade requirements.

See the [Virtual MCP architecture](arch/10-virtual-mcp-architecture.md#authorization-enforcement-core-admission-seam--pre-dispatch-gate)
for details.

### Incoming scope authorization for vMCP

Configure `incomingAuth.scopeAuthorization` to require incoming-token scopes for
individual direct tools. Omitting the field preserves existing authorization
behavior. The feature requires OIDC incoming authentication with the client's
bearer token in the `Authorization` header. Leave `oidc.tokenHeader` unset or set
it to `Authorization` (case insensitive). Custom token headers used by an
authenticating proxy are unsupported because the proxy owns sign-in in that mode.
Configurations without scope authorization can still use custom token headers.
Scope authorization cannot be combined with optimizer, embedding optimization,
enabled code mode, composite tools, or composite tool references.

Add the following to an existing standalone vMCP YAML configuration, then validate
and serve it with `thv vmcp validate --config vmcp.yaml` and
`thv vmcp serve --config vmcp.yaml` (or the corresponding `vmcp` commands):

```yaml
incomingAuth:
  type: oidc
  oidc:
    issuer: https://auth.example.com
    audience: vmcp-api
    resource: https://gateway.example/mcp
    scopes: [issues.read]
  scopeAuthorization:
    claimName: scope
    tools:
      github_create_issue: [issues.write]
    scopeImplications:
      issues.admin: [issues.read, issues.write]
    responseMode: auto
    toolResultClients:
      - name: example-client
        version: "1.2.3"
```

Use exact final advertised tool names, including any aggregation prefix or rename.
Every scope listed for a tool is required. `claimName` defaults to `scope` and
selects a validated incoming-token claim containing an OAuth scope string or an
array of scope tokens. `scopeImplications` explicitly defines the issuer's scope
hierarchy: in this example `issues.admin` satisfies `issues.write`. Implications
are transitive, must be acyclic, and never follow naming prefixes automatically.
Configure only implications guaranteed by your issuer.

After an aggregation refresh, vMCP logs at most one grouped warning per server
instance for configured tool names absent from the current view. Later missing
views are logged at DEBUG, so different callers and cache refreshes cannot amplify
WARN output. Check prefixes, renames, backend availability, and caller access:
the view can be filtered by identity or health, so absence does not prove a typo.
Known pending backends or failed tool listings suppress the diagnostic without
consuming the warning. Cache hits stay quiet. The diagnostic does not change
authorization or fail the deployment.

`oidc.scopes` supplies the scopes advertised in protected-resource metadata and
the initial HTTP 401 authentication challenge. Set it to baseline scopes such as
`issues.read`; including write or admin scopes requests those permissions up front.
The per-tool requirements in `scopeAuthorization.tools` are checked against the
scopes actually granted on the token presented to the gateway.

Configure the external issuer to support `issues.write` and `issues.admin` and
grant them when requested and permitted. In this example, a client first signs in
with `issues.read`. Calling `github_create_issue` then produces an insufficient-scope
challenge requesting `issues.write`; the client can reauthorize and retry with a
new token containing that scope. These incoming-token requirements do not change
outgoing backend credentials or forward backend authentication challenges.

Set `oidc.resource` explicitly to the exact external HTTP(S) gateway resource
identifier used by clients, including the public path when a reverse proxy is
involved. It must not contain credentials, query, fragment, or decoded `.` or `..`
path segments. The configured identifier is not automatically normalized; valid
root URLs, uppercase hosts, and explicit default ports are accepted. Choose a URL
your clients can reach; an internal URL is valid when those clients can access
it. URL validation cannot establish reachability or infer the external identifier.
There is no audience fallback for this feature.
Authentication metadata and both the HTTP 401 and scope-refusal challenges use
this same resource, so clients can discover the gateway's authorization server.

`responseMode` defaults to `http`, returning HTTP 403 for insufficient scope.
`tool-result` always uses an HTTP 200 error tool result with authentication
metadata. In `auto`, only exact, case-sensitive configured client name/version
pairs receive tool-result challenges; missing, malformed, or unknown client
information falls back to HTTP 403. This supports clients with different response
requirements on one gateway URL. There are no built-in client profiles. The
example pair is illustrative; configure releases whose sign-in, scope upgrade,
and retry behavior you have tested. See the [response contracts below](#incoming-scope-challenges-for-vmcp-embedders)
for wire formats, profile limits, and session behavior.

For Kubernetes, place the policy at `spec.incomingAuth.scopeAuthorization` and
explicitly set the gateway resource on `oidcConfigRef.resourceUrl`:

```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: VirtualMCPServer
metadata:
  name: scoped-gateway
spec:
  groupRef:
    name: my-services
  incomingAuth:
    type: oidc
    oidcConfigRef:
      name: corporate-idp
      audience: vmcp-api
      resourceUrl: https://gateway.example/mcp
      scopes: [issues.read]
    scopeAuthorization:
      tools:
        github_create_issue: [issues.write]
      responseMode: http
  outgoingAuth:
    source: discovered
```

This example references an existing `MCPOIDCConfig` and `MCPGroup`. All policy and
response fields are shared with standalone YAML. The operator resolves the OIDC
reference, validates the assembled policy, and writes the runtime configuration
consumed by vMCP. Scope authorization requires an explicit
`oidcConfigRef.resourceUrl`; it does not use the operator's default service URL.
The URL must be reachable by the intended clients. Setting
`spec.config.incomingAuth.scopeAuthorization` is rejected:
the authoritative operator field is `spec.incomingAuth.scopeAuthorization`.

### Incoming scope challenges for vMCP embedders

Go applications embedding vMCP can require incoming-token scopes for individual
direct tools through `server.Config.ScopeAuthorization` and configure refusal
encoding through the separate `ScopeChallenge` field. Standalone and operator
configuration expose the same behavior through
[`incomingAuth.scopeAuthorization`](#incoming-scope-authorization-for-vmcp).

Rules use exact final advertised tool names. All configured scopes are required;
unmapped tools retain their existing behavior. Scopes come from the current
validated identity, using the selected claim (`scope` by default). Cedar runs
first: its denials remain ordinary authorization failures. Otherwise permitted
tools remain discoverable when only upgradeable scopes are missing, and a denied
call never executes the backend tool.

Configure these fields on an existing authenticated `server.Config`:

```go
cfg.ScopeAuthorization = &vmcp.ScopeAuthorizationConfig{
	Tools: map[string]vmcp.OAuthScopeSet{
		"create_issue": {"issues.write"},
	},
}
cfg.ScopeChallenge = &server.ScopeChallengeConfig{
	ResourceURL:  "https://gateway.example/mcp",
	ResponseMode: "auto",
	ToolResultClients: []server.ScopeClientProfile{
		{Name: "example-client", Version: "1.2.3"},
	},
}
```

The example client name and version are illustrative, not a verified product
profile. Add only client versions whose authentication behavior you have tested.
Matching is case sensitive. The table accepts at most 64 distinct name/version
pairs, with each name and version containing 1–128 Unicode characters (code points)
and not being blank. Runtime client information uses the same bounds.
`ResourceURL` has the same exact-identifier and URL-validation requirements as
`oidc.resource` above. Authentication middleware and a protected-resource
metadata handler must also be configured. `server.New` wires
the policy into the core; applications using `core.New` and `server.Serve`
separately must supply the same policy to both. Composite workflows, optimizer,
and code mode cannot be combined with this feature.

| `ResponseMode` | Insufficient-scope response |
| --- | --- |
| Empty or `http` | HTTP 403 with `WWW-Authenticate: Bearer error="insufficient_scope"`, the complete required scope set, and the gateway's `resource_metadata` URL |
| `tool-result` | HTTP 200 error tool result with `isError: true` and `_meta["mcp/www_authenticate"]` |
| `auto` | Tool-result encoding only for an exact configured client name/version match; HTTP 403 otherwise |

In `auto`, Legacy clients use the profile captured during initialization and
retained in session metadata. Existing sessions without that metadata use HTTP
403; reinitialize to capture a profile. Modern clients use the current request's
`_meta["io.modelcontextprotocol/clientInfo"]`. Missing, malformed, or unrecognized
information falls back to HTTP 403. The two forced modes do not use the profile
table for selection.
Selection does not use User-Agent guesses or authorization-server routing, so
clients with different response requirements can share one gateway URL. Profile
matching never grants access or caches token scopes.

Client metadata is self-reported. The [MCP schema](https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/schema/2026-07-28/schema.ts)
discourages changing behavior based on it; `auto` is an explicit compatibility
exception that changes only refusal encoding. It cannot distinguish clients that
provide no usable identifying information. Both refusal encodings audit as
`denied`, with no `denial_reason`, and the gateway never retries a denied tool call automatically.

Mapped discovery tools consistently include OAuth `securitySchemes` metadata in
every mode. The [OpenAI authentication contract](https://developers.openai.com/plugins/build/auth#triggering-authentication-ui)
requires discovery metadata as well as runtime authentication metadata to trigger
tool-level sign-in. [Claude scope step-up](https://claude.com/docs/connectors/building/lazy-authentication#ask-for-more-scope-with-403)
uses HTTP 403 with the scope challenge. These contracts motivate the encodings;
wire tests alone do not establish real-client UI compatibility. Verify the prompt,
scope upgrade, and retry with the specific client products and versions you use.

## Configure authorization

To set up authorization for an MCP server managed by ToolHive, follow these
steps:

1. Create an authorization configuration file specifying the authorizer type.
2. Start the MCP server with the `--authz-config` flag pointing to your
   configuration file.

### Configuration file structure

All authorization configuration files share a common structure:

```yaml
version: "1.0"
type: "<authorizer-type>"
# Authorizer-specific configuration follows...
```

The common fields are:

- `version`: The version of the configuration format (currently `"1.0"`).
- `type`: The type of authorizer to use (e.g., `cedarv1`). This determines which
  registered authorizer factory handles the configuration.

### Start an MCP server with authorization

To start an MCP server with authorization, use the `--authz-config` flag:

```bash
thv run --transport sse --name my-mcp-server --proxy-port 8080 --authz-config /path/to/authz-config.yaml my-mcp-server-image:latest -- my-mcp-server-args
```

---

## Cedar authorizer (`cedarv1`)

Cedar is the default authorization backend provided by ToolHive. It uses the
Cedar policy language developed by Amazon to express fine-grained authorization
rules.

### Cedar configuration

Create a configuration file (JSON or YAML) with the following structure:

#### JSON format

```json
{
  "version": "1.0",
  "type": "cedarv1",
  "cedar": {
    "policies": [
      "permit(principal, action == Action::\"call_tool\", resource == Tool::\"weather\");",
      "permit(principal, action == Action::\"get_prompt\", resource == Prompt::\"greeting\");",
      "permit(principal, action == Action::\"read_resource\", resource == Resource::\"data\");",
      "permit(principal, action == Action::\"get_skill\", resource == Skill::\"mcp://example/skill\");"
    ],
    "entities_json": "[]"
  }
}
```

#### YAML format

```yaml
version: "1.0"
type: cedarv1
cedar:
  policies:
    - 'permit(principal, action == Action::"call_tool", resource == Tool::"weather");'
    - 'permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");'
    - 'permit(principal, action == Action::"read_resource", resource == Resource::"data");'
    - 'permit(principal, action == Action::"get_skill", resource == Skill::"mcp://example/skill");'
  entities_json: "[]"
```

The Cedar-specific configuration fields are:

- `cedar`: The Cedar-specific configuration.
  - `policies`: An array of Cedar policy strings. Each entry must hold a single
    policy statement.
  - `entities_json`: A JSON string representing Cedar entities.

### Writing Cedar policies

Cedar is a powerful policy language that allows you to express complex
authorization rules. Here's a guide to writing Cedar policies for MCP servers.

#### Policy structure

A Cedar policy has the following structure:

```plain
permit|forbid(principal, action, resource) when { conditions };
```

- `permit` or `forbid`: Whether to allow or deny the operation.
- `principal`: The entity making the request.
- `action`: The operation being performed.
- `resource`: The object being accessed.
- `conditions`: Optional conditions that must be satisfied for the policy to
  apply.

Each entry in a `policies` list must hold exactly one `permit` or `forbid`
statement. Entries that contain more than one statement are rejected; place
each statement in its own list entry.

#### Policy limits

Inline policies on an `MCPRemoteProxy` are limited to 8 KiB (8192 bytes) each.
The operator checks this limit together with the policy syntax. A policy over
the limit, or an entry containing more than one statement, is rejected the same
way as one with a syntax error: the
`ConfigurationValid` condition is set to `False` with reason
`AuthzPolicySyntaxInvalid`, the proxy phase is `Failed`, and the operator emits
a Warning event that names the policy index and the limit, for example
`cedar policy at index 2 rejected: policy is too large (9120 bytes, max 8192)`.
The `Ready` and `AuthConfigured` conditions also become `False`, and the
operator retries with backoff until the policy is fixed. The existing
Deployment, Service and authorization ConfigMap keep their last valid
configuration in the meantime.

Inline policies on `MCPServer` and `VirtualMCPServer`, and policies in a
referenced ConfigMap, are not size-checked. A referenced ConfigMap written in
YAML may use anchors and aliases (`&name`, `*name`, `<<:` merge keys), but the
operator rejects it as malformed if expanding every alias would make the
config larger than 1 MiB.

For large allowlists, use group or claim membership, or `entitiesJson`,
instead of listing every value in a policy. Do not split a `forbid ... unless`
allowlist across several list entries: each entry is evaluated on its own, so
splitting changes what the policy means.

#### MCP entities

In the context of MCP servers, the following entities are used:

- **Principal**: The client making the request, identified by the `sub` claim in
  the JWT token.

  - Format: `Client::<client_id>`
  - Example: `Client::user123`

- **Action**: The operation being performed on an MCP feature.

  - Format: `Action::<operation>`
  - Examples:
    - `Action::"call_tool"`: Call a tool
    - `Action::"get_prompt"`: Get a prompt
    - `Action::"read_resource"`: Read a resource
    - `Action::"get_skill"`: Get a skill
    - `Action::"subscribe_event"`: Receive an event type of the MCP Events extension

  Note: List operations (`tools/list`, `prompts/list`, `resources/list`, `skills/list`, `events/list`) are always
  allowed, but the response is filtered by the user's permissions for the corresponding operation. `tools/list` uses the `tool:read` check. A `tool:call` grant also satisfies it unless a read-specific forbid applies (for Cedar, a `read_tool` forbid); see List operations below.
  Define policies for the specific operations (call_tool, get_prompt, read_resource, get_skill, subscribe_event)
  and the list responses will automatically show only the items the user is authorized to access.

- **Resource**: The object being accessed.
  - Format: `<type>::<id>`
  - Examples:
    - `Tool::"weather"`: The weather tool
    - `Prompt::"greeting"`: The greeting prompt
    - `Resource::"data"`: A short resource name
    - `Resource::"file:///etc/passwd"`: An MCP resource URI (exact URI is the Cedar entity ID)
    - `Skill::"mcp://example/skill"`: An MCP skill URI (exact URI is the Cedar entity ID)
    - `Event::"clock-tick"`: The clock-tick event type
    - `FeatureType::"tool"`: The tool feature type (used for list operations)

  For `read_resource`, the Cedar entity ID is the **exact resource URI** (for example
  `Resource::"file:///ok"` or `Resource::"mcp://srv/config:admin"`). Do not rewrite
  characters such as `/`, `:`, or `?` into underscores; policies must name the URI as
  the client and server see it. Skill URI values follow these same Cedar string-literal
  escaping rules. In Cedar source the ID is a double-quoted string literal, so almost
  every URI character is ordinary, but `"` and `\` must be escaped (for example
  `Resource::"file://C:\\share\\data"`).

**Write policies with the canonical URI.** The proxy compares the URI exactly as the
client sent it, and it accepts a resource URI only when it is already in canonical
form. A URI in any other form is rejected with a 403 before any policy is evaluated.
This applies to `resources/read`, `resources/subscribe`, `resources/unsubscribe` and
each URI in a `subscriptions/listen` request.

The reason is that some MCP servers look a resource up by a cleaned-up form of the
URI. We verified this for the TypeScript SDK and for the Python SDK, whose URL type
(pydantic `AnyUrl`) cleans up URIs the same way the TypeScript SDK does. The people who
reported the problem showed that the C# SDK cleans up URIs too. A `forbid` on one
spelling would not cover the other spellings that reach the same resource. Because
only one spelling per resource gets through, one exact comparison is the whole
decision.

A URI is canonical when WHATWG URL serialization (the browser standard) leaves it
unchanged and it also passes a few RFC 3986 normalization rules. In practice:

- **The scheme is lower case.** `HARNESS://host/x` is refused; use `harness://host/x`.
  A scheme is required.
- **The host is lower case for `http`, `https`, `ws`, `wss`, `ftp` and `file`.**
  `http://EXAMPLE.com/x` is refused; use `http://example.com/x`. Other schemes keep the
  case of the host (`repo://Stacklok/toolhive/README.md` is fine). A host holds only
  letters, digits, `-` and `_`, in dot-separated labels with no empty label and no
  trailing dot.
- **Percent-encoding uses upper-case hex.** `%3a` is refused; use `%3A`.
- **Letters, digits and `-._~` are not percent-encoded.** `%41` and `%7e` are refused;
  use `A` and `~`.
- **There are no `.` or `..` segments**, written plainly or as `%2e`. The refused
  `harness://host/a/../b` and `harness://host/%2e%2e/b` are both written
  `harness://host/b`.
- **User information is plain.** A user name, and an optional password after one `:`,
  are allowed when each is not empty and uses only letters, digits, `-._~!$&'()*+,` and
  upper-case `%XX`. `postgres://user@host:5432/db/table/schema` and
  `harness://u:p@host/x` are fine. These are refused: an empty user or password
  (`harness://@host/x`, `harness://:@host/x`, `harness://u:@host/x`), a second `:` or an
  `@` in it, and `;` or `=` (`harness://u;x@host/x`), which parsers encode. User
  information is never allowed in a `file` URI, and it needs a host.
- **A port is plain.** It has a host, no leading zero, is not `0`, is at most 65535
  and is not the default port for the scheme. `http://example.com:80/x` is refused; use
  `http://example.com/x`. So are `harness://host:/x` (empty port) and
  `harness://host:080/x`.
- **`http`, `https`, `ws`, `wss` and `ftp` have a host and a path.**
  `http://example.com` is refused; use `http://example.com/`. A numeric host must be a
  full dotted quad: `http://127.1/` is refused, `http://127.0.0.1/` is fine.
- **`xn--` (punycode) labels are not allowed in the host** of these schemes and
  `file`.
- **A query does not contain `'`** for those schemes and `file`. Write it as `%27`.
- **`file` URIs are written `file:///path`.** The forms `file:/path`,
  `file://localhost/path` and `file://host:8080/path` are refused, and the path must
  not start with `//`. A drive letter is allowed only with an empty host:
  `file:///C:/x` is fine, `file://host/C:/x` is refused.
- **Only these bytes appear:** letters, digits, and `- . _ ~ ! $ & ' ( ) * + , ; = : @ / ? %`.
  A space, a control character (`0x00` to `0x1F`, `0x7F`), a non-ASCII character and
  any of `"`, `<`, `>`, `\`, `^`, a backtick, `{`, `|`, `}`, `[` and `]` are refused.
  Percent-encode them: a space is `%20` and `café` is `caf%C3%A9`.
- **There is no fragment** (`#...`) and **no IPv6 literal host** (`[::1]`). Both are
  refused.

For example, `Resource::"harness://static/a%20b"` and `Resource::"file:///C:/x"` match
the URIs a client sends, and the canonical spelling is the only one that can match.

A server that lists a resource under a URI that is not in canonical form (for example
`file:///My Docs/x`) can still show it in `resources/list`, but a read of it is
refused. The server should list the canonical URI.

The reference in `completion/complete` with a `ref/resource` is a resource template
such as `file:///{name}`. A template is not a URI, and SDKs match it by exact string.
So the proxy refuses it only when it is empty or contains a space or control
character, and otherwise authorizes it exactly as sent.

Requests that identify their target only by `params.name` or `params.uri` (`tools/call`,
`prompts/get`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`,
`skills/get`, `events/poll`, `events/stream`, `events/subscribe`, and
`events/unsubscribe`) are rejected with a 403 when that value is missing, empty, or not a string. The proxy denies these before any policy is evaluated or
the backend is called, so a permit that does not name the target cannot match an empty
identifier.

#### Skills (SEP-2640 direct proxy)

Direct proxies authorize `skills/get` with `Action::"get_skill"` on an exact
`Skill::"<params.uri>"` entity. The URI is passed through verbatim: it is not
canonicalized and no scheme or suffix is validated. Requests with duplicate
immediate `params.uri` members are denied so the proxy and backend cannot
interpret an ambiguous URI differently.

`skills/list` itself has no separate list policy. It is forwarded and each entry is
shown only when its exact string `uri` is permitted by `get_skill`; all other entries,
including their manifests, are removed. Skill permission is independent of
`read_resource` permission.

This support is only for the direct proxy. Skill capability negotiation, including
initialize extension maps, is passed through unchanged; the proxy neither fabricates
nor rewrites capabilities. Directory reads and all other SEP-2640 operations are not
supported by this authorization layer.

#### Events (MCP Events extension)

The MCP Events extension lets a client receive the event types a server
publishes: by polling (`events/poll`), on a push stream (`events/stream`), or
through a webhook (`events/subscribe`, removed with `events/unsubscribe`). Each of
these requests names one event type in `params.name`. All four are authorized with
`Action::"subscribe_event"` on `Event::"<params.name>"`, whichever delivery mode the
client uses, so one policy covers them all. Removing a webhook needs the same
permission as creating it.

The `Event` resource entity has the attributes `name`, `operation` (`subscribe`)
and `feature` (`event`). The request's `params.arguments` are added to the resource
entity and to the context with the `arg_` prefix, preprocessed as tool arguments are
(see [Using tool arguments in policies](#using-tool-arguments-in-policies)).

Allow one event type:

```plain
permit(principal, action == Action::"subscribe_event", resource == Event::"clock-tick");
```

Allow an event type only for one value of an argument:

```plain
permit(principal, action == Action::"subscribe_event", resource == Event::"repo.push") when {
  context has arg_repository && context.arg_repository == "stacklok/toolhive"
};
```

A request that does not send the `repository` argument is denied by this policy.
`events/list` is decided without arguments, so an event type that only an
argument-conditioned policy permits is not listed, the same as for `tools/list`.
On a GET event stream, a result is filtered by the shape of its members, so a
result with an `events` array is filtered as an `events/list` answer. An
`events/poll` result has the same member, and on the legacy SSE transport every
answer arrives on the event stream. A result that also carries `cursor`,
`hasMore` or `nextPollMs`, and no `nextCursor`, is a poll answer and passes
unfiltered, as it does on its own POST: the poll request was authorized with its
arguments, and dropping its occurrences while the cursor advances would lose
them for good. The shape is the only sign, so the backend is trusted not to
give an `events/list` page those poll members.

`events/list` has no list policy of its own. Its response lists only the event
types `subscribe_event` permits, with the same caching rules as the other filtered
lists (see [List operations](#list-operations)). With no permit that matches
`subscribe_event` for an event type, it lists none, and every other Events request
is denied. A broad permit that matches any action, such as
`permit(principal, action, resource);`, matches `subscribe_event` as well, so an
existing wildcard policy now authorizes the Events methods too. The push stream of
`events/stream` is not held or filtered: it is authorized when it opens and then
passes through as the server sends it.

**Webhooks need a server that can see the caller.** The Events extension requires a
server to keep each caller's webhook subscriptions apart, which it can only do when
it learns who the caller is, and to refuse `events/subscribe` and
`events/unsubscribe` from a caller it cannot identify. ToolHive applies that rule
where it knows the server cannot tell callers apart, and answers both methods with
the JSON-RPC error `-32024` (Forbidden) without forwarding them:

- every `stdio` workload, under either `--proxy-mode` (with `sse`, the error arrives
  on the session's event stream, like any other response). Authorization decides
  first;
- a workload that strips client credentials before the backend (an embedded
  authorization server with no upstreams, or `disableUpstreamTokenInjection`). The
  refusal comes when the request is parsed, before authorization, since no caller
  could be allowed; on a `stdio` workload the proxy refuses it instead, after
  authorization, as above;
- a remote workload that replaces an authenticated caller's `Authorization` with one
  credential for every caller: header forwarding of a fixed `Authorization` value,
  or ToolHive's own token for the remote server (`--remote-auth`). Authorization
  decides first. A caller with no client authentication is not refused, since every
  caller is then the same principal anyway. A RunConfig whose pre-built middleware
  chain has `auth` and shares a credential is refused at startup unless `auth` and
  `mcp-parser` both come before the credential; a chain with no `auth` starts, as
  the first limit below describes. `thv proxy` does not parse MCP requests, so it
  does not apply this refusal.

Two limits remain. A workload that accepts unauthenticated callers and forwards a
fixed credential lets every caller share one webhook principal, so enable
authentication on such a workload if callers must stay apart. On a workload
that speaks the legacy SSE transport through the transparent proxy (`--transport sse`,
container or remote), the strip-auth and shared-credential refusals are written as the
body of the POST, which a legacy SSE client does not read, so the client waits until
its own timeout; only a `stdio` workload run with `--proxy-mode sse` sends them on the
session's stream.

The same methods sent as notifications get HTTP 400. Polling and push streams are not
affected. Webhook subscriptions on an isolated workload behind the default Squid
ingress proxy, which drops the `Authorization` header, are still not kept apart per
caller.

**Push needs a proxy that can route the stream.** On a `stdio` workload with
`--proxy-mode sse`, the proxy cannot tell which session a `notifications/events/*`
message belongs to, so it would drop every one of them. It answers `events/stream`
with `-32026` (Unsupported) and `data` `{"feature":"deliveryMode","value":"push"}`
instead of forwarding it, so a client falls back to `events/poll`. Use the default
`streamable-http` proxy mode for push delivery.

#### Example policies

Here are some example policies for common scenarios:

##### Allow a specific tool

```plain
permit(principal, action == Action::"call_tool", resource == Tool::"weather");
```

This policy allows any client to call the weather tool.

##### Allow tools from a specific vMCP backend

For tools advertised by a Virtual MCP Server, Cedar receives the logical
originating backend as a second resource parent:

```text
Tool::"search"
  -> MCP::"main-vmcp"
  -> Backend::"github-mcp"
```

This allows every tool from one backend without relying on the advertised tool
name or its conflict-resolution prefix:

```plain
permit(
  principal,
  action == Action::"call_tool",
  resource in Backend::"github-mcp"
);
```

The Backend entity ID is the tool's logical vMCP `BackendID`, not a network
address. ToolHive obtains it from the aggregated capability and uses the same
value for list filtering and call authorization. A direct Backend policy does
not require an entry in `entities_json`: Cedar evaluates it from the Backend UID
in the Tool entity's parent set. Define the Backend in `entities_json` only when
it needs attributes or parents for a transitive hierarchy.

Composite tools have no single originating backend, so they have no Backend
parent. Consequently, neither a backend-scoped `permit` nor a backend-scoped
`forbid` matches a composite tool. If another policy permits the composite, a
backend-scoped `forbid` does not prevent its workflow steps from reaching that
backend because workflow steps are not authorized as separate top-level tool
calls. Express backend restrictions as conditions on `permit` policies and
authorize composite tools separately by their `Tool` entity.

##### The sign-in tool of a backend the user has not connected

When an embedder enables sign-in tools, vMCP lists a sign-in tool for a backend
whose user has not connected their account (see
[Virtual MCP](arch/10-virtual-mcp-architecture.md#sign-in-tools-for-pending-backends)).
Cedar sees it as any other tool: `Tool::"github_sign_in"` with the parent
`Backend::"github"`. It declares no annotations, so a call to it is evaluated
with the MCP default hints (see
[Tool annotation attributes](#tool-annotation-attributes)). Listing it needs
`read_tool` and calling it needs `call_tool`, as for any tool. The answer vMCP gives to a call
without a call-bound token for the sign-in name of a backend that is no longer
pending ("No sign-in is pending") is authorized the same way, as a tool of the
backend, so the permits below cover it. A caller with nothing admitted on the
backend gets the unknown-tool answer unless a policy refuses the call.

Prefer a permit scoped to the backend. It covers the backend's real tools and its
sign-in tool, and only for the users you name:

```plain
permit(
  principal in THVGroup::"github-users",
  action in [Action::"call_tool", Action::"read_tool"],
  resource in Backend::"github"
);
```

Policies that admit tools by annotation do not list the sign-in tool, because it
declares none. Users then see no sign-in tool for that backend. To show it, add a
permit for its name with the same principal condition as the backend's other
permits:

```plain
permit(
  principal in THVGroup::"github-users",
  action in [Action::"call_tool", Action::"read_tool"],
  resource in Backend::"github"
) when { resource.name == "github_sign_in" };
```

A `forbid` keyed on the default hints, such as the destructive-tool `forbid` in
[Tool annotation attributes](#tool-annotation-attributes), also refuses calls to
the sign-in tool, because the tool declares no hints and is evaluated with the
defaults. A `permit` cannot override a `forbid`, so exempt the sign-in tool in the
`forbid` itself:

```plain
forbid(principal, action == Action::"call_tool", resource)
when { resource has destructiveHint && resource.destructiveHint == true }
unless { resource.name == "github_sign_in" };
```

A policy that lists tool names admits the sign-in tool only when the list names
it:

```plain
permit(
  principal,
  action in [Action::"call_tool", Action::"read_tool"],
  resource
) when { [Tool::"search", Tool::"github_sign_in"].contains(resource) };
```

A name-based permit must carry the same principal condition as the permits for
the backend's other tools. Otherwise users who cannot use the backend still see
its sign-in tool. Avoid an unscoped `resource.name like "*_sign_in"` when
backends differ in who may use them, because it shows every backend's sign-in
tool to every user it matches.

A hint-based `forbid`, such as the guarded `destructiveHint` rule in
[Tool annotation attributes](#tool-annotation-attributes), lists the sign-in
tool but refuses calls to it, because the default hints make it destructive. A
permit cannot override a forbid, so exempt the sign-in tool in the forbid
itself:

```plain
forbid(principal, action == Action::"call_tool", resource) when {
  resource has destructiveHint && resource.destructiveHint == true
} unless { resource.name == "github_sign_in" };
```

##### The optimizer's find_tool and call_tool

When the optimizer is enabled, vMCP lists only its two meta-tools, `find_tool`
and `call_tool`. They are not backend tools, so they are allowed whenever the
optimizer is enabled: no policy needs to permit them, and a hint-based `forbid`
does not refuse them. Cedar still decides which tools each user reaches through
them. `find_tool` searches only the tools the user can list, and a tool called
through `call_tool` is authorized by its own name, as in a direct `tools/call`.

##### Allow a specific prompt

```plain
permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");
```

This policy allows any client to get the greeting prompt.

##### Allow a specific resource

```plain
permit(principal, action == Action::"read_resource", resource == Resource::"data");
```

This policy allows any client to read the resource whose entity ID is `data`.

For URI-shaped MCP resources, name the exact URI:

```plain
permit(
  principal,
  action == Action::"read_resource",
  resource == Resource::"file:///etc/passwd"
);
```

##### Forbid a specific resource

A `forbid` on a resource URI, next to a broader `permit`, holds against servers built
on the TypeScript SDK and the Python SDK. Those SDKs parse the URI and look the
resource up by the cleaned-up form (lower-case scheme, no `.` or `..` segments, and so
on). The proxy refuses every URI that is not in canonical form before the policy runs,
so a client cannot reach the resource through a different spelling:

```plain
permit(principal, action == Action::"read_resource", resource);
forbid(
  principal,
  action == Action::"read_resource",
  resource == Resource::"harness://host/secret"
);
```

With this policy, `HARNESS://host/secret`, `harness://host/./secret` and
`harness://host/%2e%2e/secret` are all refused with a 403, and the exact URI
`harness://host/secret` is denied by the `forbid`.

Some cases the proxy does not close:

- **The C# SDK.** The people who reported the problem showed that it cleans up URIs,
  for example `harness://STATIC/text` reaches `harness://static/text`. The canonical
  check closes what it shares with the browser standard (a lower-case scheme and
  host for `http` and `https`, dot segments, and so on), but not these:
  - the case of the host for other schemes, which the proxy keeps as sent;
  - user information, which the proxy accepts as plain text (we did not verify whether
    C# ignores or changes it);
  - possibly decoded `!'()*` escapes, and the default ports of other schemes.

  If a backend uses the C# SDK, use an allow-list.
- **A resource template handler that changes the URI it receives.** For example, a
  handler that decodes `%2F` to `/` can reach a resource the `forbid` names under a
  different spelling. So can a handler that rebuilds the resource from the host or path
  of the parsed URL, because it ignores the user information and the port:
  `harness://u@static:99/secret` can reach what a `forbid` on
  `harness://static/secret` names. Check what your handlers do with the URI, or use an
  allow-list.
- **A server's own URI handling** beyond these SDKs.

The safest policy is an allow-list. Permit only the URIs that a client may read, and
rely on default deny for everything else:

```plain
permit(
  principal,
  action == Action::"read_resource",
  resource == Resource::"harness://host/public"
);
```

Any other URI matches no `permit` and is denied.

Do not rely on a pattern in a condition to block part of a URI space. A guard such as
`when { resource.uri like "harness://host/public/*" }`, a `contains` check or a test for
`..` matches the text of the URI, not the resource the server picks. For example,
`%2e%2e` is a `..` segment that a text check for `..` does not see, and a server may
treat `\` as `/`. Name each URI exactly.

##### List operations

List operations (`tools/list`, `prompts/list`, `resources/list`, `skills/list`, `events/list`) do not require explicit policies.
They are always allowed but the response is automatically filtered based on the user's permissions
for the corresponding operations:

- `tools/list` shows only tools the user can read. The read check is `tool:read`. A `tool:call` grant also satisfies it unless a read-specific forbid applies (for Cedar, a `read_tool` forbid; see below). For authorizers that do not decide `tool:read` themselves (the HTTP PDP), a `tool:call` grant satisfies it. `tool:read` never grants `tool:call`.
  - **Cedar:** a tool is listed when a `call_tool` policy allows it and no `read_tool` forbid matches, or when a permit whose action names `Action::"read_tool"` allows it and no `call_tool` or `read_tool` forbid matches. A `call_tool` forbid hides its tool from `tools/list`. A permit or forbid counts for visibility only when its action names `read_tool` directly (`action == Action::"read_tool"`, `action in [...]`, or a set). An unscoped `action` permit grants no visibility. A policy set with no `read_tool` policy lists the same tools as before. A Cedar error from a forbid, or one not tied to a policy, fails closed and hides the tool. An error from a `call_tool` permit only means that permit did not match, so a `read_tool` permit can still list the tool. An error from a `read_tool` permit fails the tool read with an error and hides the tool, so a broken `read_tool` policy shows up in the logs rather than as a silently unlisted tool. A forbid that mentions `read_tool` only in its conditions, not in its scope, does not hide tools and logs a warning at load. An argument-conditioned `call_tool` permit does not make its tool visible in `tools/list`: the list check passes no arguments, so the permit does not match and the tool stays hidden. Add a `read_tool` permit to list the tool.
  - **HTTP PDP:** by default the PDP is asked only `mcp:tool:call`, so a call-only forbid keeps hiding its tool and visibility is unchanged. Each tool costs one PDP decision. Set `pdp.forward_tool_read: true` to ask `mcp:tool:read` instead: a tool is then listed when the PDP allows read, with one decision per tool and no call fallback. With that flag, the PDP must answer `mcp:tool:read`; an error from it hides the tool. With `forward_tool_read: true`, a PDP that allows `tool:read` and forbids `tool:call` for one tool lists that tool, and calls to it are still refused. With that flag the PDP must allow `tool:read` wherever it allows `tool:call`.
  - **vMCP:** filtering uses the same `tool:read` check as the single-server path, so the same visibility rules apply.
  - **Errors:** an error from either check skips that tool and logs a WARN, and a `tool:read` error does not fall back to `tool:call`. The whole filter runs under one 30 second deadline, and tools checked after it expires are hidden.
  - A result in which a tool repeats `name`, `annotations`, or the annotation `title` or a hint such as `readOnlyHint`, or spells one with a case-insensitive alias, fails closed with a generic internal JSON-RPC error, so policies evaluate exactly the hints the client receives.
- `prompts/list` shows only prompts the user can get (based on `get_prompt` policies)
- `resources/list` shows only resources the user can read (based on `read_resource` policies)
- `skills/list` shows only skill entries the user can get (based on `get_skill` policies); entries
  without exactly one non-empty string `uri` fail closed with a generic internal JSON-RPC error.
- `events/list` shows only event types the user can receive (based on `subscribe_event`
  policies); an entry with an empty `name` is never shown, and entries without exactly one
  string `name` fail closed with a generic internal JSON-RPC error.

Filtering means reading the response body, so a compressed body would be opaque
to the filter. For the methods listed above (and for `find_tool`), ToolHive drops
the client's `Accept-Encoding` before forwarding the request and lets Go's
transport negotiate `gzip` on its own, which it decodes before the filter runs.
Those responses therefore reach the client uncompressed, while every other
method — `features/list` included — keeps end-to-end compression. If a backend
compresses one of them without being asked, the filter cannot read it and will
not forward it unfiltered: the body is replaced with a generic JSON-RPC internal
error carrying the request id, served as `application/json`, and ToolHive logs a
`WARN` naming the encoding and the backend's status. A 2xx response gets HTTP
500. A non-2xx response keeps the backend's status, so a client that gets a 404
for an expired session can still start a new one.

For example, if you have this policy:
```plain
permit(principal, action == Action::"call_tool", resource == Tool::"weather");
```

Then `tools/list` will only show the "weather" tool for that user.

A filtered list depends on the caller's permissions, so `tools/list`, `prompts/list`, `resources/list`, and `events/list` responses carry the HTTP header `Cache-Control: private, no-store`, and a `cacheScope` or `ttlMs` member the backend sent in the result is replaced with `"private"` or `0`. The proxy does not add either member when the backend omitted it, so a list from a backend on an MCP revision that predates these members reaches the client without them. A result that repeats `cacheScope` or `ttlMs`, or spells one with a case-insensitive alias, fails closed with a generic internal JSON-RPC error. `resources/templates/list` responses carry the same header, and their result always includes `cacheScope: "private"` and `ttlMs: 0`.

On the POST path, a filtered method's response is held until the backend has sent all of it, and its status and headers reach the client only once the whole response has been filtered. A fail-closed error that replaces the whole body therefore arrives with `application/json` and HTTP 500, or the backend's status for an encoded non-2xx body. A filtered method's response never carries the backend's entity headers (`Content-Length`, `ETag`, `Last-Modified`, digests) or HTTP trailers, since they describe bytes the filter may rewrite. Other methods are unaffected: their status and headers are still sent as soon as the proxy flushes.

A filtered method's response that the filter cannot read as labeled is not forwarded unfiltered:

- A body whose `Content-Type` is neither `application/json` nor `text/event-stream` is checked as both. If it carries a JSON-RPC result, it is filtered as if it had been labeled correctly. A JSON answer written in its place, filtered or an error, is served as `application/json`. A body with no result in either shape passes through unchanged.
- A body, labeled `application/json` or not, that carries a result outside a clean JSON-RPC response, or names a `result` the decoder cannot read (such as one nested past `encoding/json`'s depth limit), gets HTTP 500 with a generic JSON-RPC internal error, served as `application/json`. The error carries the request id, or the body's own top-level id when the request has none.
- An SSE event with a lone CR line break, whose data could carry a result when split at that CR, is replaced with one `data:` line carrying a JSON-RPC error with the request id. Clients disagree on whether a lone CR ends a line, so the filter cannot know which data the client will read.

The SSE transport (`--transport sse`, or `stdio` with `--proxy-mode sse`) and the GET stream of streamable HTTP filter list answers on the event stream. The middleware wraps every `GET`, so this applies to each GET it sees. The proxy in front of `sse` and `streamable-http` workloads refuses any method other than `GET`, `POST`, `DELETE`, `OPTIONS` and `HEAD`, matched case-sensitively, and refuses `DELETE` for `sse` workloads. It also answers `502 Bad Gateway` in place of a 2xx `text/event-stream` response to a method that should not receive one: anything but `GET` for `sse` workloads, and `OPTIONS`, `DELETE` or `HEAD` for other transports. For other transports it also refuses one that answers a `POST` whose body carries no request id (a notification or a client response): the MCP specification requires `202 Accepted` with no body there, and such a stream answers no method this filter could act on. A backend that serves its stream whatever the request therefore cannot hand it out under another one. Each event is filtered as it arrives, with the filter chosen from the result's shape:

- A list answer (tools, prompts, resources, resource templates, skills, events) is filtered by policy.
- A `find_tool` answer is filtered.
- A `tools/call` answer from any other tool that names a tool under a `tools` key, at any depth, fails closed with a JSON-RPC error, because the stream cannot see which tool was called. It is stricter than the POST path, which filters only the answer to a call to `find_tool`. A `tools/call` answer that is a valid `find_tool` answer, but carries another `tools` member naming a tool (under `_meta` or beside `tools`), also fails closed.
- A tool name under a member with another key, such as `related`, is not checked.
- A result that is not a clean JSON-RPC response, carries more than one list, or is ambiguous fails closed with a JSON-RPC error that carries the request id.
- Other results pass through unchanged.

On the stream, only a `tools/list` answer updates the tool annotations (such as `readOnlyHint`) that `tools/call` policies read, and only for the stream's own session. A `find_tool` answer is filtered there but does not update them, because any tool's output can take its shape. On the POST path, the answer to a call to `find_tool` does update them.

Permissions are taken from the request that opens the stream, and each event is checked against the authorizer as it arrives. A change to the caller's role or token takes effect when the client reconnects, not mid-stream.

Other limits:

- A 2xx response that is not `text/event-stream` is held until the handler returns, then read as one JSON-RPC message or as SSE events.
- A non-2xx response passes through unchanged.
- A body larger than 16 MiB ends the stream with one error.
- A filtered stream with a `Content-Encoding` other than `identity` gets `502 Bad Gateway`. The filter removes `Accept-Encoding` from every GET so the backend sends an identity body.
- A frame that fails closed but has no readable id is dropped, because an error without an id ends the client's session. Frames that carry no result, such as notifications, pass through.
- Every GET behind authz is wrapped, including non-MCP GETs on the transparent proxy. A filtered 2xx GET response carries `Cache-Control: private, no-store`.
- A request to upgrade the connection (Hijack) is refused on a filtered GET.

##### Methods covered by a prompt or resource policy

Some MCP methods do not name a capability directly but still act on one. They are
authorized as the capability their request body references:

| Method | Authorized as |
| --- | --- |
| `prompts/get` | `get_prompt` on the prompt name |
| `completion/complete` with a `ref/prompt` | `get_prompt` on the referenced prompt name |
| `resources/read` | `read_resource` on the URI |
| `resources/subscribe`, `resources/unsubscribe` | `read_resource` on the URI |
| `completion/complete` with a `ref/resource` | `read_resource` on the referenced URI or URI template |
| `subscriptions/listen` | `read_resource` on **every** URI in `notifications.resourceSubscriptions` |

For prompts the name is the same string in both methods, so one rule covers both.
This policy:

```plain
permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");
```

lets a client both retrieve the `greeting` prompt and request argument
completions for it, and nothing else. A client denied `greeting` cannot use
completion to enumerate its argument values.

###### Resource templates need their own rule

A `ref/resource` completion references a **URI template** such as
`secrets://tenant/{name}`, not a concrete URI. That template string is its own
Cedar entity ID, exactly as it is for `resources/templates/list`. A policy naming
only concrete URIs does not cover it:

```plain
# Allows reading the resource, but NOT completions on the template.
permit(principal, action == Action::"read_resource", resource == Resource::"secrets://tenant/admin");

# Required as well, to allow completing the template's {name} variable.
permit(principal, action == Action::"read_resource", resource == Resource::"secrets://tenant/{name}");
```

Two consequences to weigh when writing these rules:

- If you grant nothing for the template string, template completions are denied
  for everyone. That is fail-closed, but it is a change from earlier releases
  where `completion/complete` was allowed unconditionally.
- A wildcard rule such as `when { resource.uri like "secrets://tenant/*" }`
  matches the template **and** every concrete URI under it. Granting the template
  that way lets a client enumerate candidate values for the whole namespace, even
  where a narrower `forbid` covers an individual resource. Name the template
  explicitly rather than relying on a wildcard.

###### Other behaviors worth knowing

- **Subscriptions are all-or-nothing.** If a `subscriptions/listen` request names
  any URI the policy denies, the whole request is rejected with 403 rather than
  being silently narrowed to the permitted subset. At most 50 URIs may be named in
  one request; beyond that the request is rejected. Repeated URIs are evaluated
  once, but still count individually toward that limit. All of a request's
  decisions share a 30-second budget, so a slow or unresponsive external
  authorizer cannot hold a request open for one timeout per URI; a request that
  exhausts the budget is denied.
- **Unresolvable references are denied.** A `completion/complete` whose `ref` is
  missing, malformed, of an unknown type, or carrying both a `name` and a `uri`
  is rejected, because no single capability can be established for it. It is
  never authorized against an empty resource ID. This includes the legacy
  bare-string form `"ref": "prompt-name"`, which does not say whether it names a
  prompt or a resource; clients must send the `{"type": ..., "name"|"uri": ...}`
  object form.
- **Unknown subscription fields are rejected.** A `subscriptions/listen` whose
  `notifications` object carries a member outside `toolsListChanged`,
  `promptsListChanged`, `resourcesListChanged` and `resourceSubscriptions` is
  refused, so a field this version does not understand cannot carry an
  unauthorized resource reference past the policy.
- **A JSON `null` where the schema expects an object or array is rejected.**
  `"notifications": null` and `"resourceSubscriptions": null` are both refused,
  because this proxy and the backend would each have to guess the same meaning
  for them. An omitted member and an empty array are not rejected — both
  unambiguously name no resource, and both are allowed through with no policy
  check.
- **Policies conditioned on `arg_*` do not match these methods.** Argument
  conditions describe the arguments the authorized operation runs with, and a
  completion or subscription request does not supply them. A rule like
  `when { context.arg_env == "dev" }` therefore denies these methods rather than
  matching them — grant them with a rule that does not test arguments.

##### Allow a specific client to call any tool

```plain
permit(principal == Client::"user123", action == Action::"call_tool", resource);
```

This policy allows the client with ID `user123` to call any tool.

##### Allow clients with a specific role to call any tool

```plain
permit(principal, action == Action::"call_tool", resource) when { principal.claim_roles.contains("admin") };
```

This policy allows any client with the `admin` role to call any tool. The
`claim_roles` attribute is extracted from the JWT claims and added to the principal entity.

##### Allow clients to call tools based on arguments

```plain
permit(principal, action == Action::"call_tool", resource == Tool::"calculator") when {
  resource.arg_operation == "add" || resource.arg_operation == "subtract"
};
```

This policy allows any client to call the calculator tool, but only for the
"add" and "subtract" operations. The `arg_operation` attribute is extracted from
the tool arguments and added to the resource entity.

#### Using JWT claims in policies

The authorization middleware automatically extracts JWT claims from the request
context and adds them with a `claim_` prefix. For example, the `sub` claim becomes
`claim_sub`, and the `name` claim becomes `claim_name`.

These claims are available in two ways in your policies:

1. On the principal entity:
```plain
permit(principal, action == Action::"call_tool", resource == Tool::"weather") when {
  principal.claim_name == "John Doe"
};
```

2. In the context:
```plain
permit(principal, action == Action::"call_tool", resource == Tool::"weather") when {
  context.claim_name == "John Doe"
};
```

Both approaches work and can be used to make authorization decisions based on
the client's identity. This policy allows only clients with the name "John Doe"
to call the weather tool.

#### Multi-valued claims

Identity providers disagree on the shape of list-like claims: some send `scp`
or `scope` as a JSON array, others as a space-delimited string. List such claims
in `multi_valued_claims` to normalize them. Each listed claim is exposed to
Cedar in two forms: `claim_<name>` as a space-delimited string and
`claimset_<name>` as a Cedar Set of the claim's elements.

```json
{
  "version": "1.0",
  "type": "cedarv1",
  "cedar": {
    "multi_valued_claims": ["scope"],
    "policies": [
      "permit(principal, action == Action::\"call_tool\", resource == Tool::\"weather\") when { principal has claimset_scope && principal.claimset_scope.contains(\"weather:read\") };"
    ],
    "entities_json": "[]"
  }
}
```

Only list claims whose elements never contain spaces, such as OAuth scopes.
Do not list group or role claims: a string value is split on spaces, so a
`groups` claim of `"Domain Admins"` becomes the elements `Domain` and `Admins`,
and `principal.claimset_groups.contains("Admins")` would permit a caller who is
not in `Admins`.

Prefer `claimset_<name>` with `.contains`, `.containsAll`, or `.containsAny`
for exact-element membership. A `like` pattern on the joined `claim_<name>`
string can substring-match (`"*Mail.Read*"` also matches `Mail.ReadWrite`).

The operator CRDs expose the same list as `multiValuedClaims` on
`authzConfig` (MCPServer, MCPRemoteProxy, and VirtualMCPServer
`incomingAuth.authzConfig`). When the authz source is a ConfigMap, a non-empty
spec list replaces the ConfigMap's `multi_valued_claims`; an empty or unset
spec list leaves the ConfigMap value in place.

Earlier releases silently ignored `multi_valued_claims` for VirtualMCPServer.
Deployments that already list it (for example through an `MCPAuthzConfig` or
ConfigMap shared with an MCPServer) see these changes on upgrade:

- Policies on `claimset_<name>`, which previously always denied, start
  permitting as written.
- For IdPs that emit a listed claim as a JSON array (for example Okta `scp`),
  `claim_<name>` changes from a Cedar Set to a space-joined string. Claims
  already emitted as space-delimited strings (Entra `scp`, Keycloak `scope`)
  are unchanged. Two kinds of policy on a listed array claim are affected:
  - Set operations such as `principal.claim_scp.contains("x")`,
    `.containsAll`, `.containsAny`, or `.isEmpty()` now hit a Cedar type error
    and deny. Move them to `claimset_<name>` before upgrading.
  - `like`/substring patterns now match against the joined string and can
    grant more than intended. Audit them before upgrading.
- The vmcp config loader rejects unknown keys. If the operator is upgraded
  while a VirtualMCPServer pins an older vmcp image and the list is set, the
  older vmcp fails to start on the new `multiValuedClaims` key. Upgrade the
  vmcp image together with the operator.

#### Knowing where a claim came from

Claims do not always come from the same place. When `primaryUpstreamProvider` is
set, policies are normally evaluated against claims asserted by that upstream
IdP — but several paths fall back to the claims in the request's own token, and
until you check, `claim_email` looks identical either way.

Every request therefore carries a `thv_claim_source` attribute, on both the
principal and the context, naming the trust root behind the claims:

| Value | Meaning |
| --- | --- |
| `request` | No `primaryUpstreamProvider` is configured. Claims come from the request's token, and no provenance was ever demanded. |
| `upstream:<provider>` | Claims come from that upstream's access token, with any claim it omits filled from the same upstream's id_token — or, when the access token is opaque, from that id_token alone (see [Claims from the upstream id_token](#claims-from-the-upstream-id_token)). |
| `request:no-upstream-session` | The validated embedded-auth-server token was proven to have been minted with no upstream login, so no upstream credential can exist for it. |
| `request:upstream-opaque` | An upstream credential exists but is an opaque OAuth 2.0 access token whose claims cannot be read, and that upstream has no stored id_token to read instead (a pure OAuth 2.0 upstream), so evaluation degraded to the request token's claims. |

Where a fallback value comes from is covered under [What the fallback claims
actually are](#what-the-fallback-claims-actually-are) below.

A policy that must only act on what an upstream actually asserted can say so:

```plain
permit(principal, action == Action::"call_tool", resource == Tool::"deploy") when {
  principal.thv_claim_source == "upstream:github" &&
  principal has claim_email &&
  principal.claim_email like "*@example.com"
};
```

The attribute is written after claim prefixing and its name does not start with
`claim_`, so a token carrying a claim named `thv_claim_source` becomes
`claim_thv_claim_source` and cannot spoof its own provenance. Only an
administrator can set it otherwise: a `Client` entity in `entities_json` that
declares `thv_claim_source` pins `principal.thv_claim_source` for that client
(see [Entity attributes](#entity-attributes)). `context.thv_claim_source` always
reflects the request.

##### The calling client and its scopes

Under a pinned `primaryUpstreamProvider`, the `claim_` attributes come from the
upstream's tokens, which do not carry the `client_id` or the granted scopes of
the token the MCP client presented. Worse, an upstream JWT access token can carry
a `client_id` of its own — ToolHive's registration at that upstream, not the MCP
client — so `claim_client_id` is either absent or means something else. Two
attributes therefore always describe the token the client presented, on the
principal and the context, whatever `thv_claim_source` says:

| Attribute | Type | Value |
| --- | --- | --- |
| `thv_client_id` | String | The presented token's `client_id` claim. Absent when the claim is missing, empty, or not a string. |
| `thv_scopes` | Set of String | The presented token's granted scopes, from `scope` (a space-delimited string) or `scp` (a list, which is what ToolHive's authorization server issues). When both are present, `scope` is used and `scp` is ignored. Absent when neither is present as a string or list. |

They work identically on every path, so rules about which client is calling
belong on them rather than on `claim_client_id` or `claim_scp`:

```plain
forbid(principal, action == Action::"call_tool", resource) when {
  principal has thv_client_id && principal.thv_client_id == "untrusted-cli"
};

permit(principal, action == Action::"call_tool", resource == Tool::"deploy") when {
  principal has thv_scopes && principal.thv_scopes.contains("mcp:deploy")
};
```

Like `thv_claim_source`, they are written after claim prefixing, so a claim
named `thv_client_id` in either the presented or an upstream token becomes
`claim_thv_client_id` and cannot set them. As with `thv_claim_source`, a
`Client` entity in `entities_json` that declares either attribute pins the
principal's value, while the `context` values always reflect the request.

The values are whatever the validated presented token asserts. With the
embedded authorization server that is ToolHive's own token, and `client_id` is
the registered MCP client. With no `primaryUpstreamProvider` the presented token
may come from a third-party IdP, so `thv_client_id` is that IdP's `client_id`
claim; an IdP that names the client in another claim (`azp`, `cid`) leaves it
absent.

##### Claims from the upstream id_token

On the `upstream:<provider>` path, any claim the upstream's access token omits is
filled from that same upstream's stored id_token. This includes group and role
claims under any name, `email_verified`, `acr`, `amr` and custom claims. The
ToolHive-issued token is never read on this path. This applies to every workload
that uses the embedded authorization server (`MCPServer`, `MCPRemoteProxy` and
`VirtualMCPServer`), and it cannot be turned off. The primary upstream is the
first configured one; only a `VirtualMCPServer` can name another with
`primaryUpstreamProvider`.

**ToolHive's client registration is authoritative for what the access token
omits.** Identity providers compute group and role claims per client or per
audience: Entra ID builds each token from its app registration's group and
app-role configuration, Okta configures group claims per authorization server
and app, Auth0 Actions set each token's claims separately, and Keycloak resolves
`realm_access`/`resource_access` through the requesting client's role scope
mappings. A group or role claim filled from the id_token is therefore the answer
for ToolHive's own client registration at the IdP, not the resource API's. When
the access token carries no group or role claim, configure group filters, app
roles and client scopes on that registration.

- **Fill-only**: a claim the access token asserts is used as-is, never replaced
  or unioned with the id_token's value.
- **Never filled**: claims that describe the id_token itself (`iss`, `aud`,
  `exp`, `nbf`, `iat`, `jti`, `nonce`, `at_hash`, `c_hash`, `s_hash`, `azp`,
  `sid`, `client_id`, `typ`, `token_use`, `uti`, `rh`, `idtyp`, `ver`, `cnf`,
  `appid`, `appidacr`, `azpacr`, `cid`, `gty`, `allowed-origins`,
  `session_state`, `xms_cc`, `acrs`), the delegated grant (`scope`, `scp`,
  `act`, `may_act`, `authorization_details`), and `sub` (except for an opaque
  access token, below).
- **Group and role claims come from one token**: if the access token carries
  a list under any claim group extraction reads (`group_claim_name`,
  `role_claim_name` — `groupClaimName` and `roleClaimName` on the operator CRDs
  — or one of the defaults `groups`, `roles` and `cognito:groups`), the
  id_token fills none of them; a null or non-list value does not count. One
  decision therefore never combines the resource API's `groups` with the client
  registration's `roles`. A name that is not filled is also absent as a
  `claim_<name>` attribute.
- **Empty audience filters**: a provider that omits the group claim from the
  access token because a per-audience filter matched nothing will have the
  client registration's groups filled in. Apply the same filter to ToolHive's
  client registration, emit an empty claim, or keep groups out of the id_token.
- **Entra ID app roles**: the id_token's `roles` are the user's roles on
  ToolHive's auth-server client, and Entra omits `roles` from the access token
  when the user has none on the resource API. Assign app roles on the client
  registration accordingly, or use one registration for both.
- **Freshness**: the id_token is used even after it expires. An expired one
  triggers an upstream refresh, and Entra ID, Okta, Auth0 and Keycloak return a
  new id_token on refresh when `openid` was requested, so filled groups track
  the provider at about the id_token's lifetime. Google also returns one when
  `openid` was granted, but does not guarantee the same claims on it; see
  "Opaque access tokens" below. A provider that does not rotate
  it, or a refresh that fails, leaves the old one in place for as long as the
  session is kept alive; the refresh-token lifespan is renewed on every refresh,
  so it bounds only idle sessions.
- **Revoking a user's last group**: Keycloak (and apparently Entra ID) omit
  `groups` when the user has none instead of sending an empty list, so after
  the last group is revoked the access token carries no group claim and the
  id_token's list is consulted. Both return a new id_token on the same refresh,
  which omits `groups` too, so no stale list is filled. A stale list survives
  only when such a provider does not rotate the id_token or the refresh fails;
  keeping groups out of the id_token closes that case. Microsoft also advises against relying on an id_token returned by a
  refresh for authorization, so on Entra ID prefer group and role claims in the
  access token.

**Opaque access tokens.** When the upstream's access token is not a JWT
(Google's `ya29.…`, GitHub's `gho_…`), it has no claims to fill, so the same
upstream's id_token is the whole claim source: its `sub` claim becomes the
principal, and its other claims pass the same "never filled" list. That is the raw
`sub` claim, as on the JWT path, even for an `oidc` upstream whose `subjectClaim`
(for example `oid`) keys users by another claim. The request is still
labelled `upstream:<provider>`, and the id_token is still used after it expires.
A stored id_token that cannot be parsed denies the request rather than falling
back, since falling back would silently change the principal. Only an upstream
with no stored id_token at all falls back to `request:upstream-opaque`.

Google returns a new id_token on refresh only when the `openid` scope was
granted, and its OpenID Connect reference does not promise the same claims on a
refreshed token. `sub` is always present and `hd` appears for Google Workspace
users, but `name` and `picture` are "never guaranteed to be present", and
`email` is documented only for requests that include the `email` scope. Because
a rotated id_token replaces the stored one whole, a claim the refreshed token
omits disappears from Cedar mid-session, about an hour in. A `has`-guarded
permit on `claim_name` (or `claim_email`) can therefore start denying after the
first refresh. For Google, key policies on `sub` and `hd`. Check the claim keys
in the DEBUG `Resolved JWT claim keys for Cedar evaluation` line before and
after a refresh before relying on any other claim.

**A pinned upstream other than the first.** The auth server ties only the
first upstream's login to the ToolHive user. A later upstream is a
connect-this-backend leg, and the account behind it is whatever account the
user signs in with there, possibly a personal one. When a `VirtualMCPServer`
pins such an upstream, the principal and every `claim_*` come from that
account. A `forbid` keyed on the first upstream's email or subject does not fire
for it. This is the same on the JWT path; it is the meaning of pinning a
provider, not a property of opaque tokens.

An `oidc` upstream verifies its id_token at login. An `oauth2` upstream stores
any id_token its token response carries without validating it, and does not
compare its `sub` with the identity it resolved from the userinfo endpoint. If
the provider supports OpenID Connect, configure it as an `oidc` upstream rather
than adding `openid` to an `oauth2` upstream's scopes.

> **Upgrading: opaque upstream access tokens**
>
> Earlier releases evaluated the ToolHive-issued token whenever the access token
> was opaque. This affects every workload using the embedded authorization server
> (`MCPServer`, `MCPRemoteProxy` and `VirtualMCPServer`) whose pinned upstream is
> an OIDC provider that issues opaque access tokens, such as Google — not only
> multi-upstream `VirtualMCPServer` deployments, since a single-upstream workload
> pins its one upstream. With an id_token stored:
>
> - The principal is now the id_token's `sub` claim rather than ToolHive's
>   internal user ID.
> - `claim_email` is the pinned upstream's, and group and role claims from the
>   id_token reach Cedar.
> - Claims only the ToolHive-issued token carried are no longer visible:
>   `claim_client_id`, `claim_scp`, that token's own `claim_iss`, `claim_aud`,
>   `claim_exp`, `claim_iat` and `claim_jti`, and — where the subject-identifier
>   audience opt-in applies — `claim_sub_id` and
>   `claim_https://toolhive.dev/upstream_subject`. The client and scopes remain
>   readable as `thv_client_id` and `thv_scopes`.
> - `thv_claim_source` changes from `request:upstream-opaque` to
>   `upstream:<provider>`.
> - An unparsable stored id_token denies.
>
> **Audit `forbid` rules before upgrading.** A `permit` keyed on a claim that is
> no longer visible stops matching and denies, but a `forbid` keyed on one — for
> example `when { principal has claim_client_id && principal.claim_client_id ==
> "x" }` — or on `Client::"<internal-user-id>"` stops firing, so a request that
> was denied can now be permitted. Rewrite rules keyed on `claim_client_id` as
> `principal has thv_client_id && principal.thv_client_id == "x"`, and rules
> keyed on `claim_scp` as `principal has thv_scopes &&
> principal.thv_scopes.contains("x")`; both read the presented token on every
> path (see [The calling client and its
> scopes](#the-calling-client-and-its-scopes)). Rewrite rules keyed on the
> internal user ID against the id_token's `sub` or a claim the upstream asserts.

> **Upgrading: claims from the id_token**
>
> Releases v0.41.0 through v0.69.1 fill only `name` and `email` from the
> id_token. Later releases fill every claim not listed above, so decisions can
> change in both directions. Review `permit` and `forbid` rules before
> upgrading:
>
> - A `permit` or `forbid` keyed on a group or claim the id_token now supplies
>   can start matching.
> - A condition such as `!(principal has claim_X)` or an `unless` clause can
>   stop matching.
> - A claim that arrives with an unexpected type can make a policy error, which
>   denies the request.
> - With `group_claim_name` set and no group or role claim in the access token,
>   the id_token's list becomes the group set.

##### What the fallback claims actually are

Both labels mean evaluation fell back to the claims in the ToolHive-issued token
the client presented, but the two paths put different things in that token.

On `request:upstream-opaque` the token is an ordinary login-issued access token.
Its `sub` is ToolHive's internal user ID, not the upstream subject, so a rule
keyed on `Client::"<upstream-subject>"` cannot match. Its `name` and `email` are
mirrored from the identity resolved at the **first** upstream in the
authorization chain, which need not be the provider you pinned. Exposing the
pinned upstream's own subject on this path is tracked in
[#6053](https://github.com/stacklok/toolhive/issues/6053).

On `request:no-upstream-session` the values depend on the grant. An RFC 8693
delegated token copies `name` and `email` from its subject token — which is the
first upstream's mirror when the subject token was ToolHive-issued, but is the
external IdP's own assertion when it came from a trusted external issuer. An RFC
7523 JWT-bearer token carries neither claim; see [What these tokens can and
cannot express](#what-these-tokens-can-and-cannot-express).

Where the mirror does apply, it matters only when the pinned provider is not the
first upstream. With a single upstream — or when `primaryUpstreamProvider`
resolves to the first one, which is the default — the mirror and the pinned
provider's own assertion are the same value, and only the provenance label
differs. They diverge in a multi-upstream chain pinned to a later upstream: a
policy keyed on `claim_email` alone may then match on an email the pinned
provider never asserted. Gate on `thv_claim_source` wherever that distinction
matters.

Pinning to a later upstream is only reachable through the operator, via
`spec.authServerConfig.primaryUpstreamProvider`. On the CLI path the provider is
always resolved to the first upstream, so the mirror and the pinned provider's
assertion cannot diverge there.

#### Tokens with no upstream login

Two grants mint a token that is not tied to any upstream IdP login, so no
upstream credential can ever exist for it:

- **RFC 8693 delegation** — the token carries an `act` claim naming the actor
  that obtained it on the subject's behalf. The one exception is a SPIFFE
  client that exchanges its own `client_credentials` token: nobody acts for
  anyone else, so the issued token has no `act` claim. It keeps the
  `https://toolhive.dev/no_upstream_session: true` marker from that subject
  token instead. ToolHive's authorization server stamps the marker on every
  `client_credentials` token, a grant only SPIFFE clients can use.
- **RFC 7523 JWT-bearer** — the subject is a machine identity asserted by a
  separate trust root. ToolHive's authorization server stamps
  `https://toolhive.dev/no_upstream_session: true` on these tokens, because the
  grant has no standard marker of its own.

Under a pinned `primaryUpstreamProvider`, both are evaluated against their own
claims and labelled `request:no-upstream-session` only after the incoming token
has been validated for the configured embedded authorization-server issuer.
That validation includes a signature made with the embedded server's in-process
key and a configured audience. A validator that verifies the token with a key
from the HTTP JWKS, or has no audience configured, treats the token as having an
upstream session, so a pinned `primaryUpstreamProvider` finds no upstream token
and the request is denied. The runner (`thv run --from-config` and the proxy
runner) therefore refuses to start an embedded auth server unless
`oidc_config.audience` is set; the operator and vMCP already refuse the same
configuration.

##### What these tokens can and cannot express

A session-less token carries at most `sub`, `act`, `client_id` and `scope`, plus
`name` and `email` when the grant supplies them (RFC 8693 delegation copies them
from the subject token; RFC 7523 JWT-bearer has no end user and carries neither).
A token redeemed from an ID-JAG that carries `authorization_details` also
carries the entries the authorization server granted: whole entries the
ID-JAG's issuer signed, possibly fewer of them. When ToolHive's authorization
server issues the ID-JAG, it signs the entries its client requested (see
[On ID-JAG minting](arch/17-token-exchange-delegation.md#on-id-jag-minting)).
An ID-JAG whose types are not registered is refused rather than redeemed (see
[Authorization details](arch/17-token-exchange-delegation.md#on-id-jag-redemption)).
Nothing else crosses. In particular **no upstream attribute is carried** — no
`groups`, no `roles`, no `department`, nothing the pinned IdP asserted about the
subject.

That bounds which policies work under delegation. Policies keyed on the identity
of the actor, the subject, or the delegated scope work:

```plain
permit(principal, action == Action::"call_tool", resource) when {
  principal.thv_claim_source == "request:no-upstream-session" &&
  principal.claim_act.sub == "my-delegate" &&
  principal.claim_scope like "*mcp:tools*"
};
```

For a SPIFFE client, `act.sub` is the workload's SPIFFE ID, including when the client exchanges a token without an `actor_token`. The exception is a SPIFFE client that exchanges its own `client_credentials` token (the subject token's `sub` is its own SPIFFE ID, it was issued to the same client ID, it has no `act`, and it carries the no-upstream-session marker). That exchange adds no `act` hop: the issued token has no `act`, its `sub` is the workload's SPIFFE ID, and it keeps the no-upstream-session marker. A policy keyed on `principal.claim_act.sub` therefore does not match a self-exchanged token.

To name a workload in a policy that must match both kinds of token, bind the policy to the SPIFFE association first and then match the claim that names the party making the request:

- **Scope to the SPIFFE association with `thv_client_id`.** `thv_claim_source == "request:no-upstream-session"` only means the token has no upstream login — ID-JAG and JWT-bearer redemptions receive the same label, and ID-JAG copies an externally asserted `act` claim. Pinning `thv_client_id` to a SPIFFE association's client ID excludes those grants, because a SPIFFE association can only use `client_credentials` and RFC 8693 token exchange and cannot share its `client_id` with another client. On its own, `thv_client_id` matches every workload of the association (see [The calling client and its scopes](#the-calling-client-and-its-scopes)).
- **When the token has `act`**, match the outermost `act.sub`. Do not use `claim_sub` for this: on a delegated token `sub` names the subject, not the actor, so a rule on `claim_sub == A` also matches a token where another workload D acts for A.
- **When the token has no `act`** (a `client_credentials` or self-exchanged token under that association), match `claim_sub`.
- **Check `thv_scopes`** for the required scope rather than relying on `claim_scope` string matching.

```plain
permit(principal, action == Action::"call_tool", resource) when {
  principal.thv_claim_source == "request:no-upstream-session" &&
  principal has thv_client_id &&
  principal.thv_client_id == "my-spiffe-agents" &&
  principal has thv_scopes &&
  principal.thv_scopes.contains("mcp:tools") &&
  ((principal has claim_act &&
    principal.claim_act.sub == "spiffe://example.org/ns/default/agent") ||
   (!(principal has claim_act) &&
    principal.claim_sub == "spiffe://example.org/ns/default/agent"))
};
```

Apply the same two-branch match to workload-scoped `forbid` rules as well: a `forbid` keyed only on `principal.claim_act.sub` does not match a `client_credentials` or self-exchanged token from that workload.

See [Workloads that share a client ID](arch/18-spiffe-association-declarations.md).

Policies keyed on upstream attributes do not. A rule guarded on
`principal has claim_department` simply stops matching, so the request is denied
— the same outcome as before this fallback existed, reached at policy evaluation
instead of at claim resolution. If your policies depend on upstream attributes,
delegated tokens are not yet usable under a pinned provider. Carrying those
attributes across the exchange (claims transcription,
[draft-ietf-oauth-identity-chaining](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/)
§2.5) is tracked in
[#6511](https://github.com/stacklok/toolhive/issues/6511).

Two consequences worth planning around:

- **`forbid` rules over upstream attributes do not survive delegation.** Their
  `has` guard goes false when the attribute is absent, so the rule never fires
  and the restriction lifts. Express upstream restrictions as conditions on a
  `permit` rather than as a `forbid`, or require
  `principal.thv_claim_source == "upstream:<provider>"` in the `forbid` so it is
  clear the rule only governs directly-authenticated requests.
- **With more than one upstream provider, `claim_email` and `claim_name` on a
  delegated token may come from a provider other than the pinned one.** They are
  copied from the subject token, whose profile claims mirror the first configured
  upstream. This is not specific to delegation — it applies to every fallback
  path; see [What the fallback claims actually
  are](#what-the-fallback-claims-actually-are). Check `thv_claim_source` before
  treating them as an assertion by the pinned provider.

Everything else stays closed. A token that simply arrives without upstream
credentials and says nothing about why — an anonymous or local identity, or a
bearer token from an IdP other than the pinned one — is denied, as is a session
that holds credentials for other providers but none for the pinned one. A session
whose stored upstream credentials have all expired or been deleted never reaches
the authorizer: the authentication middleware answers it with 401 and a
`WWW-Authenticate` challenge so the client signs in again (see
[Middleware Architecture](middleware.md)).

**Upgrading:** JWT-bearer tokens minted by an authorization server running a
version before this marker existed carry no marker, so a pinned deployment
denies them until those tokens turn over. Delegated tokens are unaffected — the
`act` claim they already carry needs no new plumbing — provided the validator
has an audience configured and verifies tokens with the embedded server's
in-process key. Roll the authorization
server before pinning `primaryUpstreamProvider` on a deployment that uses the
JWT-bearer grant.

Deployments that scrape the authorizer's DEBUG logs should note that the
`source` field now uses the same vocabulary as `thv_claim_source`: the former
`token` and `upstream` values are now `request` and `upstream:<provider>`; the
former `token-fallback` is now `request:upstream-opaque` when the upstream has no
stored id_token, or `upstream:<provider>` when it has one; and the session-less
path that previously denied now logs `request:no-upstream-session`.

#### Using tool arguments in policies

The authorization middleware also extracts tool arguments from the request and
adds them with an `arg_` prefix. For example, the `location` argument becomes
`arg_location`.

These arguments are available in two ways in your policies:

1. On the resource entity:
```plain
permit(principal, action == Action::"call_tool", resource == Tool::"weather") when {
  resource.arg_location == "New York" || resource.arg_location == "London"
};
```

2. In the context:
```plain
permit(principal, action == Action::"call_tool", resource == Tool::"weather") when {
  context.arg_location == "New York" || context.arg_location == "London"
};
```

Both approaches work and can be used to make authorization decisions based on
the specific parameters of the request. This policy allows any client to call the
weather tool, but only for the locations "New York" and "London".

JSON numbers become Cedar `decimal` values, so compare them with the decimal
methods (`greaterThan`, `lessThanOrEqual`, and so on) and `decimal("...")`
literals. The `<`, `<=`, `>` and `>=` operators do not accept decimals and raise
an error on one. ToolHive reads every JSON number as a 64-bit floating-point
value first, and the rules below apply to that value. A request to a `thv run`
proxy whose arguments hold a number that this reading would change, such as the
integer 9007199254740993 (above 2^53, read as 9007199254740992) or
0.10000000000000000001 (read as 0.1), is refused before any policy runs; see
[Numbers authorization cannot read exactly](#numbers-authorization-cannot-read-exactly).
Numbers such as `0.1`, `1e2` and `1.0` are not affected.

A tool call made from a vMCP code-mode script (`execute_tool_script`) follows
the same rules. Before the call is authorized, its arguments are encoded as
JSON and decoded the way a `tools/call` request is, and the backend receives
that decoded value. An integer the script passes, such as `amount=100`, is
therefore a decimal, and `context.arg_amount == decimal("100.0")` matches it as
it matches `"amount": 100` sent over HTTP. A call whose arguments hold two
member names in one object that are equal ignoring letter case (`Path` and
`path`, with `İ` and `ı` read as `i`), or a member name that contains
`\u0000`, at any depth, is refused before authorization, as the HTTP path
refuses such a request, and the script gets an error. A string that is not
valid UTF-8 is not refused, unlike over HTTP: JSON encoding replaces each
invalid byte with U+FFFD, so the policy and the backend both see the replaced
value.

Because a script's integers become JSON numbers, an integer above 2^53 reaches
the policy and the backend rounded to the nearest 64-bit float, so both act on
the same rounded value. A `thv run` proxy instead forwards the original bytes
to the backend, so it refuses such a request (see
[Numbers authorization cannot read exactly](#numbers-authorization-cannot-read-exactly)).
Pass large integer IDs from a script as strings. An integer
beyond the 64-bit integer range is passed as a string, so a decimal method or
`<` comparison on it is an evaluation error, and the request is denied.

A call to a vMCP composite tool is authorized on the arguments its workflow
runs with. Before the call is authorized, vMCP prepares the arguments against
the composite tool's `parameters` schema:

1. A string sent for a parameter whose `type` does not include `string` is
   decoded as JSON, and the decoded value is used when it has one of the
   declared types. For example, `"5"` becomes `5` for an `integer` parameter,
   `"false"` becomes `false` for a `boolean` parameter, `"{\"a\":1}"` becomes
   an object for an `object` parameter, and `"null"` becomes `null` for a
   parameter whose `type` includes `null`. Clients built on language models
   often send values this way. A parameter whose `type` includes `string` keeps
   a string as sent, so a policy over it must handle the string form too.
2. Every parameter declared with a `default` that the call omits, or sends as
   `null` (including a `"null"` decoded in step 1), is set to that default. A
   policy therefore sees `arg_<name>` with the default value, and
   `context has arg_<name>` is true, as if the client had sent it.

A policy sees every prepared number as a decimal, as it sees a number a client
sends, including an integer default from a YAML configuration. Compare such
arguments with `decimal(...)`.

The policy decides on the prepared arguments, and the workflow runs with the
same values. Then each argument the call sent must have the JSON type its
parameter declares in `type` (one type name or a list of them). An `integer`
parameter accepts a number with no fractional part, such as `5` or `5.0`. An
argument that still has the wrong type, such as `0` for a `boolean`, `2.5` or
`"2.5"` for an `integer`, or a number for a `string`, fails the call with an
invalid-input error, and vMCP logs a warning that names the tool and the
parameter. The type is checked after the policy allows the call, so a denied
call gets the denial. A `null` the call sends is treated as an omitted
argument and is not checked, whether or not a default replaces it. Only
top-level arguments are prepared and checked, not the members of an object or
the elements of an array, and a parameter with no `type` accepts any value
unchanged. Defaults are not type-checked: they come from the configuration.

A decimal holds at most four fractional digits and values up to about
+/-922337203685477.5. A number within that range and with at most four
fractional digits is converted exactly (the rounded value, see above). Any other
number is passed as a marker record instead of being left out. Prompt arguments
(`prompts/get`) on the proxy path get the same `arg_` treatment as tool
arguments. vMCP does not expose prompt arguments to policies.

A number marker equals nothing, not even another marker for the same number, so
`==` against it is false and `!=` is true. Compare numeric IDs as strings, not
as numbers. A too-deep or unsupported claim marker equals only a marker for an
identical value. `context has arg_n` is true for an out-of-range number, because the
argument is present. Typed operations on a marker are an evaluation error,
including decimal methods, `<`, `<=`, `>`, `>=`, `like`, boolean operators, set
methods called on the marker, `in`, `is`, and reading any attribute other than
the marker's own. `==`, `!=`, `has`, `set.contains(marker)` and reading the
marker's own attributes evaluate without error. ToolHive always denies a
request when a policy evaluation returns an error. A policy that never reads the
argument is unaffected, and a rule that does a typed operation on a marker
denies every request that the policy's scope matches and that sends it, including
requests that another policy would permit.

Cedar cannot test whether a value is a marker without raising an error on other
types: `context.arg_x has thv_unrepresentable` is a type error on a string, bool
or decimal. Treat a marker as a value that equals nothing and errors on every
typed operation, and write rules as positive permits. The shape of a marker (its
attribute names and contents) is not a stable interface.

An argument that is an array, an object or `null` is not available as
`arg_<name>`. Only `arg_<name>_present` is set, to `true`. A scalar argument
does not set `_present` (except one literally named `<name>_present`), so
`context has arg_x_present` normally means the call sent a non-scalar value.
Use it only as a deny signal, never as a permit condition.

A `forbid` guarded by `context has arg_x` is skipped for such a call, because
`context has arg_x` is false. It is also skipped when the call omits the
argument, except for a composite tool parameter with a declared default, which
a policy sees as sent (see above). Do not use a `forbid` on an argument value as
your only control. If a backend might coerce an array into a scalar (for example
`["rm"]` into `"rm"` or `[5000]` into 5000), add a rule that rejects non-scalar
values:

```plain
forbid(principal, action, resource) when { context has arg_x_present };
```

Prefer a `permit` that states the allowed values positively, for example
`permit(principal, action == Action::"call_tool", resource == Tool::"x") when { context has arg_x && context.arg_x == "safe" }`.
A non-scalar call does not match it, so it is denied.

A `forbid` that works only because an evaluation error denies the request looks
like a no-op in other Cedar tools (the CLI, policy analysis), which skip a policy
that errors. Guard with `has` and state the allowed values positively.

Numeric JWT claims follow the same rules for numbers. Maps and arrays in a claim may nest
11 levels deep, counting the claim value itself. A deeper map or array is passed
as a marker, and a top-level `null` claim is treated as absent. Claim arrays and
objects stay real Cedar sets and records. `null` elements in a claim array and
`null` values inside a claim object are dropped. `has` on a marker is false for any attribute other than the
marker's own, so a `has`-guarded rule on a claim path deeper than the nesting limit is still
skipped.

**Upgrading:** numeric values reach policies differently from earlier versions.
Check these:

- Any `permit` whose only condition on a numeric argument or claim is `has` or
  `!=`. An out-of-range number now matches it.
- Policies that compare arguments which legitimately carry more than four
  fractional digits (coordinates, prices). Rules that use decimal methods on
  them now deny those calls, and `==` rules stop matching (a `==` permit no
  longer allows, and a `==` forbid no longer fires). Remove the comparison or
  have the client round.
- Policies that use `arg_` and `claim_` attributes with decimal methods.
- Boundary values such as 0.57. Numbers with up to four fractional digits are now
  exact, where some were previously off by 0.0001 (0.57 arrived as 0.5699), so
  results at an exact boundary may flip in either direction.
- Claim values past the nesting limit, which are now markers instead of being
  dropped.
- Out-of-range or long-fraction numbers inside a claim array. They used to be
  dropped from the set (`[1e20, 5]` became `{5}`, and `[1e20]` became `{}`).
  They are now markers in the set, so `containsAll`, `isEmpty()` and `==` on that
  claim set can change result.

Array, object and `null` arguments, and `null` claim elements, are unchanged.

#### Combining JWT claims and tool arguments

You can combine JWT claims and tool arguments in your policies to create more sophisticated authorization rules:

```plain
permit(principal, action == Action::"call_tool", resource == Tool::"sensitive_data") when {
  principal.claim_roles.contains("data_analyst") &&
  resource.arg_data_level.lessThanOrEqual(principal.claim_clearance_level)
};
```

This policy allows clients with the "data_analyst" role to access the sensitive_data tool, but only if their clearance level (from JWT claims) is sufficient for the requested data level (from tool arguments). Both values must be JSON numbers with at most four fractional digits and within about +/-922337203685477.5, or the request is denied.

#### Tool annotation attributes

For `call_tool`, the Cedar resource has the MCP tool hints as attributes:
`readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`. The HTTP PDP
authorizer receives the same values as `context.mcp.annotations`, whatever the
`include_args` and `include_operation` settings are. A `tools/call` request
does not carry them, so the proxy records them from `tools/list` responses and looks them
up by tool name when a call arrives.

The proxy keeps a separate record for each MCP session, and a call uses only the hints
listed in its own session. A backend may annotate tools differently per session or per
user, for example marking every tool read-only in a session started in read-only mode, so
a hint listed in one session says nothing about another session. Each `tools/list`
response in a session, including each page, is merged into that session's record.

- A session is identified by the caller's identity (issuer and subject, plus the client
  and actor of a delegated identity) together with the `Mcp-Session-Id` header or, on the
  legacy SSE transport, the session query parameter (`session_id`, `sessionId` or
  `sessionid`). On the SSE stream, the session is taken from the request, or else from
  the stream's `endpoint` event. The same session id presented by another caller is a
  different session.
- A request that carries no session id, carries conflicting ones, or has a query
  parameter that another parser may read as a session parameter (another letter case
  such as `SessionId` or `sessıonId`, other separators such as `session-id` or
  `session.id`, bracket or dot forms such as `sessionId[]` or `sessionId.x`, or an empty
  name) neither records nor uses hints: every call it makes gets the MCP defaults described below. The proxy does
  not fall back to scoping by user, because nothing ties a sessionless list to the
  backend state a later sessionless call runs against: the backend may annotate per
  request, and with authentication off every client is the same user.
- A request in the stateless MCP 2026-07-28 revision always gets the defaults, whether
  it signals the revision with the `MCP-Protocol-Version` header or with reserved `_meta`
  keys. That revision has no sessions, and not every proxy validates an `Mcp-Session-Id`
  it carries, so such a request is treated as sessionless: its `tools/list` records
  nothing and its `tools/call` reads nothing.
- The record is in memory, per proxy instance, and keeps at most 4096 sessions. A session
  is added only when a `tools/list` answer in it is recorded, so a request the proxy
  refuses, such as one naming an unknown session, adds nothing. This covers the session
  query parameters too: the streamable HTTP proxy checks them like the header, so a
  request naming an unknown session in the query gets 404 rather than being served as
  sessionless. Beyond the limit the least recently used session's hints are dropped, and
  that session gets the defaults until it lists tools again.
- Hints belong to the client's session, not the backend's. When the transparent proxy
  re-initializes a backend session for the same client session (for example after the
  backend pod restarts), the hints listed before stay in effect until the client lists
  tools again.
- Within one session, the last `tools/list` wins. A backend that annotates the same tool
  differently from one request to the next within one session is not supported: every
  call is authorized with the hints from the session's most recent list of that tool.

Every `tools/call` is authorized with all four attributes. A hint the tool declared in a
`tools/list` response keeps its value. Every other hint takes the MCP default:
`readOnlyHint` false, `destructiveHint` true, `idempotentHint` false and `openWorldHint`
true. That covers hints a listed tool leaves out, a listed tool that declares no hints,
and every hint of a tool the caller's session has not listed on this proxy instance. The MCP specification
defines the same defaults in every version that has tool annotations. Tool names are
matched exactly, so a call that spells the name differently from the list (for example, a
different letter case) is treated as unlisted.

One default depends on another hint: a tool that declares `readOnlyHint` true and does
not declare `destructiveHint` gets `destructiveHint` false. The specification gives
`destructiveHint` meaning only when `readOnlyHint` is false, and a tool that does not
modify its environment cannot destroy anything in it. A declared `destructiveHint` is
always kept. A tool with no `readOnlyHint` gets `readOnlyHint` false and therefore
`destructiveHint` true.

This applies to `thv run` and to the proxies the operator deploys, through the
authorization middleware, and to Virtual MCP, whose admission takes the hints from the
tool it advertises and gives a name it does not advertise all four defaults.

When a tool has not been listed in the caller's session, the proxy writes a debug log
line, "tool not seen in a tools/list in this MCP session; applying MCP default
annotations", with the tool name. Look for it when a call is denied unexpectedly.

Prompts and resources have no annotation attributes. The `tools/list` filter, which
decides which tools a user sees, evaluates each tool with only the hints it declares and
applies no defaults. Under a hint-based `forbid` on `call_tool`, a tool that does not
declare the hint can therefore be listed while its calls are refused.

Write policies that block risky tools as `forbid` rules guarded by `has`:

```plain
forbid(principal, action == Action::"call_tool", resource) when {
  resource has destructiveHint && resource.destructiveHint == true
};
```

Guidance:

- Guard every attribute with `has`, and use `forbid` rules, not `permit` rules, to block
  risky tools. A `tools/call` always has all four attributes, but the `tools/list` filter
  sees only the hints a tool declares. There, an unguarded `resource.destructiveHint` is an
  evaluation error for a tool that does not declare it, and ToolHive denies the request on
  any evaluation error, which hides the tool.
- `destructiveHint` and `idempotentHint` only mean something when `readOnlyHint` is false.
  A tool that declares only `readOnlyHint: true` gets `destructiveHint` false, so the
  `forbid` above allows it.
- A `permit` that matches the default values also matches every tool that does not
  declare the hint, listed or not. For example, `readOnlyHint == false`,
  `destructiveHint == true`, `destructiveHint != false`, `openWorldHint == true` and
  `idempotentHint == false` all match a call to a tool that declares no hints. "Role X may
  use mutating tools" therefore also admits tools that declare nothing.
- A rule such as `forbid ... when { !(resource has destructiveHint) }` ("deny tools that
  declare no hint") never matches a `tools/call`, because every call has all four
  attributes. It only hides such tools from `tools/list`. Use the guarded `forbid` above,
  which refuses calls to tools that do not declare `destructiveHint`.
- An allow-list written as `permit ... when { resource has readOnlyHint && resource.readOnlyHint == true }`
  denies every tool that does not declare `readOnlyHint` true, listed or not.
- Hint policies assume an honest backend. A backend can list a destructive tool as
  `destructiveHint: false`. The MCP specification says clients must treat annotations from
  untrusted servers as untrusted.

Under a hint-based `forbid`, a tool whose declared hints would let it through is still
denied for a client until a `tools/list` response in the client's session reaches that
proxy instance, because until then it has only the default hints. A tool that declares no
hints is denied either way. This affects:

- clients that call tools within the cache lifetime of a list obtained before a proxy
  restart, rollout or scale-up, and clients that keep tool lists across sessions or
  reconnects (for example, with Redis-backed sessions that survive a proxy pod restart);
- requests spread across replicas with no session affinity, when the list went to a
  different replica. `sessionAffinity: ClientIP` does not help behind an ingress or load
  balancer, because the Service then sees the ingress address, not the client's;
- scripted or agent clients that call fixed tool names and never list tools, or that list
  tools in one session and call them from another;
- clients that send no session id, and every request in the stateless MCP 2026-07-28
  revision, whose calls always get the defaults;
- sessions pushed out by more than 4096 more recently active sessions, until they list
  tools again.

Any client that calls a tool in a session where it never listed tools gets the MCP
defaults on that call: a hint-based `permit` does not admit it, and a hint-based `forbid`
treats the tool as destructive and not read-only. Three common cases:

- Virtual MCP in front of an MCPServer. Virtual MCP opens a new backend session for each
  tool call (initialize, call, close) and lists tools in other sessions, so the MCPServer's
  own policy sees every call through Virtual MCP with the defaults.
- `thv mcp call`, which opens a session, calls the tool and closes the session without
  listing tools.
- Servers in stateless streamable HTTP mode, such as one run with `thv run --stateless`.
  Such a server issues no `Mcp-Session-Id`, so its clients send none and no call has a
  session.

For these clients, do not base the policy on hints. Write the rules by tool name,
principal or claims instead, or, behind Virtual MCP, apply the hint-based policy in
[Virtual MCP's own authorization](#virtual-mcp-parity), which has the hints.

Virtual MCP's own admission takes hints from its aggregated tool list on every call, built
for the caller's identity rather than learned from client lists, so none of these apply to
it.

### Advanced Cedar topics

#### Entity attributes

Cedar entities can have attributes that can be used in policy conditions. For
each request, the authorization middleware builds the principal, action and
resource entities itself. JWT claims become `claim_*` attributes of the
principal. Tool arguments become `arg_*` attributes of the resource, and tool
annotations become attributes of the resource too. The middleware also adds
parents: group claims on the principal, and the MCP server and vMCP backend on
the resource.

You can also define entities with attributes and parents in the `entities_json`
field of the configuration file. Each entity needs `uid`, `attrs` and `parents`:

```yaml
version: "1.0"
type: cedarv1
cedar:
  policies:
    - 'permit(principal, action == Action::"call_tool", resource) when { resource has owner && resource.owner == principal.claim_sub };'
  entities_json: |
    [
      {
        "uid": {"type": "Tool", "id": "weather"},
        "attrs": {"owner": "user123"},
        "parents": []
      }
    ]
```

This configuration defines an entity for the weather tool with an `owner`
attribute set to `user123`. The policy allows a client to call a tool only if
the tool has an owner and the client's `sub` claim matches it, so `user123` can
call `weather`, and no one can call a tool without an `owner`.

An entity in `entities_json` can have the same UID as an entity the middleware
builds for the request, as `Tool::"weather"` does above. The two are then
merged:

- Parents are combined. The parents from `entities_json` and the parents the
  middleware adds both apply, so `resource in ToolGroup::"approved"` (from
  `entities_json`) and `resource in MCP::"github"` (from the request) can both
  hold for one tool.
- Attributes from `entities_json` win. The middleware's attributes are added
  only for names that `entities_json` does not define for that entity. A token
  claim, a tool argument or an annotation reported by the MCP server can
  therefore never change an attribute you declared. For example, declaring
  `"readOnlyHint": false` on a tool pins that value whatever the server
  reports. The rule applies to top-level attribute names, so a record-valued
  attribute is taken whole from `entities_json`. Tags follow the same rule.

Because your values win, an attribute you declare replaces the one the
middleware would set on that entity for every request. Do not declare any of
these unless you mean to pin them:

- On the principal (`Client::"<sub>"`): the token claims `claim_*` and
  `claimset_*`, and `thv_claim_source`, `thv_client_id` and `thv_scopes`.
- On the action: `operation`.
- On the resource: `name`, `operation` and `feature`; `uri` on resources and
  skills; `type` on the `FeatureType` resource of list requests; the tool
  annotation hints `readOnlyHint`, `destructiveHint`, `idempotentHint` and
  `openWorldHint`; and the request arguments `arg_*` and `arg_*_present`.

A tool entity that declares `operation`, for example, shows the same value to
`call_tool` and `read_tool` checks, and a client entity that declares
`thv_claim_source` shows that value whatever token the client presents.

`entities_json` never affects `context`. The context is built from the request
alone, so `context.claim_*`, `context.arg_*`, `context.thv_claim_source` and
the other `context` values always describe the current request. A rule that
must see the request's value even when an entity pins the attribute should read
it from `context`.

An entity that appears only in `entities_json`, or only in the request, is used
as it is.

#### Policy evaluation

Cedar policies are evaluated in the following order:

1. If any `forbid` policy matches, the request is denied.
2. If any `permit` policy matches, the request is authorized.
3. If no policy matches, the request is denied (default deny).

This means that `forbid` policies take precedence over `permit` policies.

---

## HTTP PDP authorizer (`httpv1`)

The HTTP PDP authorizer provides authorization using an external HTTP-based Policy
Decision Point (PDP). This is a general-purpose authorizer that can work with
any PDP server that implements the PORC (Principal-Operation-Resource-Context)
decision endpoint.

### HTTP PDP configuration

The authorizer connects to a remote PDP server via HTTP. This allows you to
share a single PDP across multiple services or run the PDP as a sidecar service.

#### YAML format

```yaml
version: "1.0"
type: httpv1
pdp:
  http:
    url: "http://localhost:9000"
    timeout: 30  # Optional, timeout in seconds (default: 30)
    insecure_skip_verify: false  # Optional, skip TLS verification (default: false)
  claim_mapping: "mpe"  # Required: claim mapper type (options: "mpe", "standard")
```

#### JSON format

```json
{
  "version": "1.0",
  "type": "httpv1",
  "pdp": {
    "http": {
      "url": "http://localhost:9000",
      "timeout": 30,
      "insecure_skip_verify": false
    },
    "claim_mapping": "mpe"
  }
}
```

The configuration fields are:

- `pdp.http.url`: The base URL of the PDP server (required)
- `pdp.http.timeout`: HTTP request timeout in seconds (default: 30)
- `pdp.http.insecure_skip_verify`: Skip TLS certificate verification (default: false)
- `pdp.forward_tool_read`: Ask the PDP for `mcp:tool:read` when deciding `tools/list` visibility, instead of `mcp:tool:call` (default: false)
- `pdp.claim_mapping`: Claim mapper type (required)
  - `"mpe"`: Maps to m-prefixed claims (mroles, mgroups, mclearance, mannotations) - compatible with Manetu PolicyEngine and similar systems
  - `"standard"`: Uses standard OIDC claim names (roles, groups) - compatible with PDPs expecting standard OIDC conventions

> **⚠️ SECURITY WARNING: `insecure_skip_verify`**
>
> The `insecure_skip_verify` option disables TLS certificate validation, making the connection vulnerable to man-in-the-middle attacks. An attacker could intercept and modify authorization decisions, potentially granting unauthorized access to your MCP servers.
>
> **NEVER use `insecure_skip_verify: true` in production environments.**
>
> This option is provided ONLY for local development and testing scenarios where you may be using self-signed certificates. In production, always use valid TLS certificates and keep this option set to `false` (the default).

### Context configuration

The context configuration controls what MCP-specific information is included in
the PORC `context` object. By default, no MCP context is included. You can enable
specific context fields based on your policy requirements.

```yaml
version: "1.0"
type: httpv1
pdp:
  http:
    url: "http://localhost:9000"
  context:
    include_args: true       # Include tool/prompt arguments in context.mcp.args
    include_operation: true  # Include feature, operation, and resource_id in context.mcp
```

The context configuration fields are:

- `pdp.context.include_args`: When `true`, includes tool/prompt arguments in
  `context.mcp.args`. Default is `false`.
- `pdp.context.include_operation`: When `true`, includes MCP operation metadata
  (`feature`, `operation`, `resource_id`) in `context.mcp`. Default is `false`.

#### Important notes about context configuration

**Policy requirements**: Enable context options based on what your PDP policies require.
If your policies reference `context.mcp.*` fields (such as `context.mcp.resource_id`
or `context.mcp.operation`), you must enable the corresponding context option.
Otherwise, those fields will not be present in the PORC, which may cause:

- Policy evaluation failures
- Authorization denials
- Unexpected behavior

Each PDP implementation handles missing context fields differently. Consult your
PDP's documentation to understand how it treats missing fields in authorization
decisions.

**Numeric precision**: Numbers in `context.mcp.args` are 64-bit floating-point
values re-encoded by ToolHive, not the client's original text. A request whose
arguments hold a number that this would change, such as an integer above 2^53,
is refused with `-32600` before the PDP is called (see
[Numbers authorization cannot read exactly](#numbers-authorization-cannot-read-exactly)),
so a PDP never decides on a rounded value the backend would read differently.
The refusal applies whether or not `include_args` is set.
Clients that need large integer IDs or high-precision decimals should send them
as JSON strings, and PDP policies should compare them as strings.

**Recommendation**: Start with both options disabled (the default) and only enable
them when your policies explicitly require those fields. This minimizes the data
sent to the PDP and reduces the risk of misconfiguration.

### Claim mapping

The HTTP PDP authorizer supports different claim mapping conventions through the
`claim_mapping` configuration option. This allows you to use the authorizer with
PDPs that expect different claim naming conventions.

#### MPE claim mapping (`claim_mapping: "mpe"`)

The MPE claim mapper uses m-prefixed claims, designed for compatibility with
Manetu PolicyEngine and similar systems. It accepts both standard OIDC claims
and m-prefixed claims as input:

| JWT Claim (input) | Principal Field (output) | Notes |
|-------------------|-------------------------|-------|
| `sub` | `sub` | Subject identifier |
| `roles` or `mroles` | `mroles` | Roles (accepts both, outputs `mroles`) |
| `groups` or `mgroups` | `mgroups` | Groups (accepts both, outputs `mgroups`) |
| `scope` or `scopes` | `scopes` | Access scopes (normalized to `scopes`) |
| `clearance` or `mclearance` | `mclearance` | Clearance level (accepts both, outputs `mclearance`) |
| `annotations` or `mannotations` | `mannotations` | Additional annotations (accepts both, outputs `mannotations`) |

#### Standard OIDC claim mapping (`claim_mapping: "standard"`)

The standard claim mapper uses standard OIDC claim names without modification:

| JWT Claim (input) | Principal Field (output) | Notes |
|-------------------|-------------------------|-------|
| `sub` | `sub` | Subject identifier |
| `roles` | `roles` | Roles (standard name) |
| `groups` | `groups` | Groups (standard name) |
| `scope` or `scopes` | `scopes` | Access scopes (normalized to `scopes`) |

### PORC mapping

The HTTP PDP authorizer uses the PORC (Principal-Operation-Resource-Context)
model for authorization decisions. ToolHive automatically maps MCP requests to
PORC:

| MCP Concept | PORC Field | Format |
|-------------|------------|--------|
| Client identity | `principal.sub` | From JWT `sub` claim |
| Roles | `principal.mroles` (MPE) or `principal.roles` (standard) | From JWT `roles` or `mroles` claim (depends on `claim_mapping`) |
| Groups | `principal.mgroups` (MPE) or `principal.groups` (standard) | From JWT `groups` or `mgroups` claim (depends on `claim_mapping`) |
| Scopes | `principal.scopes` | From JWT `scope` or `scopes` claim |
| MCP operation | `operation` | `mcp:<feature>:<operation>` (e.g., `mcp:tool:call`) |
| MCP resource | `resource` | `mrn:mcp:<server>:<feature>:<id>` (e.g., `mrn:mcp:myserver:tool:weather`) |
| MCP feature | `context.mcp.feature` | The MCP feature type - requires `include_operation: true` |
| MCP operation type | `context.mcp.operation` | The MCP operation - requires `include_operation: true` |
| MCP resource ID | `context.mcp.resource_id` | The resource identifier - requires `include_operation: true` |
| Tool arguments | `context.mcp.args` | Tool/prompt arguments - requires `include_args: true` |
| Tool hints | `context.mcp.annotations` | `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` for `tool` requests. A `tools/call` always carries all four, with the MCP default for each hint the tool does not declare. The checks that filter `tools/list` carry only the hints a tool declares, and no `annotations` key for a tool that declares none. See [Tool annotation attributes](#tool-annotation-attributes) |

The MCP Events requests (`events/poll`, `events/stream`, `events/subscribe`, and
`events/unsubscribe`) map to the operation `mcp:event:subscribe` and the resource
`mrn:mcp:<server>:event:<name>`, where `<name>` is the event type in `params.name`.
The request's `params.arguments` are in `context.mcp.args` when `include_args` is
true. `events/list` asks `mcp:event:subscribe` for each listed event type to filter
the response (see [Events](#events-mcp-events-extension)).

### Example PORC expressions

#### With MPE claim mapping

When a client calls the `weather` tool with `location: "New York"`, using MPE
claim mapping (`claim_mapping: "mpe"`), and both `include_operation`
and `include_args` are enabled, the resulting PORC expression looks like:

```json
{
  "principal": {
    "sub": "user@example.com",
    "mroles": ["developer"],
    "mgroups": ["engineering"],
    "scopes": ["read", "write"],
    "mannotations": {}
  },
  "operation": "mcp:tool:call",
  "resource": "mrn:mcp:myserver:tool:weather",
  "context": {
    "mcp": {
      "feature": "tool",
      "operation": "call",
      "resource_id": "weather",
      "args": { "location": "New York" }
    }
  }
}
```

If no context options are enabled (the default), the `context` object will be empty.

#### With standard OIDC claim mapping

When using standard OIDC claim mapping (`claim_mapping: "standard"`), the same
request would produce:

```json
{
  "principal": {
    "sub": "user@example.com",
    "roles": ["developer"],
    "groups": ["engineering"],
    "scopes": ["read", "write"]
  },
  "operation": "mcp:tool:call",
  "resource": "mrn:mcp:myserver:tool:weather",
  "context": {
    "mcp": {
      "feature": "tool",
      "operation": "call",
      "resource_id": "weather",
      "args": { "location": "New York" }
    }
  }
}
```

Note that the principal uses standard claim names (`roles`, `groups`) instead of
m-prefixed names (`mroles`, `mgroups`), and MPE-specific fields like `mclearance`
and `mannotations` are not included.

### PDP API contract

The HTTP PDP authorizer expects the PDP server to implement the following endpoint:

**POST /decision**

Request body: A JSON PORC object (see example above)

Response body:
```json
{
  "allow": true
}
```

The `allow` field should be `true` to permit the request, or `false` to deny it.
A response larger than 1 MiB is refused, and the request is denied.

### Compatible PDP servers

The HTTP PDP authorizer is designed to work with any PDP server that implements
the PORC-based decision endpoint described above. Examples include:

- [Manetu PolicyEngine (MPE)](https://manetu.github.io/policyengine) - A policy
  engine built on OPA with multi-phase evaluation (use `claim_mapping: "mpe"`)
- Custom PDP implementations that follow the PORC API contract
- Other policy engines adapted to accept PORC-formatted requests

When integrating with a specific PDP, configure the `claim_mapping` option to match
your PDP's expected claim naming conventions.

---

## Implementing a custom authorizer

The authorization framework is designed to be extensible. You can implement your
own authorizer by following these steps:

### 1. Implement the Authorizer interface

Create a type that implements the `Authorizer` interface defined in
`pkg/authz/authorizers/core.go`:

```go
type Authorizer interface {
    AuthorizeWithJWTClaims(
        ctx context.Context,
        feature MCPFeature,
        operation MCPOperation,
        resourceID string,
        arguments map[string]interface{},
    ) (bool, error)
}
```

### 2. Implement the AuthorizerFactory interface

Create a factory that implements the `AuthorizerFactory` interface defined in
`pkg/authz/authorizers/registry.go`:

```go
type AuthorizerFactory interface {
    // ValidateConfig validates the authorizer-specific configuration.
    ValidateConfig(rawConfig json.RawMessage) error

    // CreateAuthorizer creates an Authorizer instance from the configuration.
    CreateAuthorizer(rawConfig json.RawMessage) (Authorizer, error)
}
```

### 3. Register the factory

Register your factory in an `init()` function so it's available when the package
is imported:

```go
package myauthorizer

import "github.com/stacklok/toolhive/pkg/authz/authorizers"

const ConfigType = "myauthv1"

func init() {
    authorizers.Register(ConfigType, &Factory{})
}

type Factory struct{}

func (*Factory) ValidateConfig(rawConfig json.RawMessage) error {
    // Validate your configuration
    return nil
}

func (*Factory) CreateAuthorizer(rawConfig json.RawMessage) (authorizers.Authorizer, error) {
    // Parse config and create your authorizer
    return &MyAuthorizer{}, nil
}
```

### 4. Import the package

Ensure your authorizer package is imported (typically via a blank import) so that
the `init()` function runs and registers the factory:

```go
import _ "github.com/stacklok/toolhive/pkg/authz/authorizers/myauthorizer"
```

---

## Troubleshooting

If you're having issues with authorization, here are some common problems and
solutions:

### Request is denied unexpectedly

- Check that your policies are correctly formatted.
- Check that the principal, action, and resource in your policies match the
  actual values in the request.
- Check that any conditions in your policies are satisfied by the request.
- Remember that most authorizers use a default deny policy, so if no policy
  explicitly permits the request, it will be denied.

### JWT claims are not available in policies

- Make sure that the JWT middleware is configured correctly and is running
  before the authorization middleware.
- Check that the JWT token contains the expected claims.
- Remember that JWT claims are added with a `claim_` prefix (e.g., `claim_sub`,
  `claim_roles`).
- With `primaryUpstreamProvider` set, `claim_` attributes come from the
  upstream's tokens, not the token the client presented. Use `thv_client_id`
  and `thv_scopes` for that token's client and scopes.

### Tool arguments are not available in policies

- Check that the tool arguments are correctly specified in the request.
- Remember that tool arguments are added with an `arg_` prefix (e.g.,
  `arg_location`).

### Unknown authorizer type

- Ensure the authorizer package is imported (see "Implementing a custom
  authorizer" above).
- Check that the `type` field in your configuration matches a registered
  authorizer type exactly.
- Use `authorizers.RegisteredTypes()` to see which authorizer types are
  available.

## Offline Cedar policy calibration (Piton)

If you want to verify that candidate Cedar policies won't falsely block legitimate agent tool calls before rolling out enforcement in ToolHive—or pin MCP `tools/list` schemas with split SHA-256 hashes in CI—you can use [Piton](https://github.com/gaussian-labs/piton) (MIT, offline, 2 runtime dependencies) to replay recorded OTel JSONL spans and compile calibrated `.cedar` policies:

```bash
uvx piton-cli replay --config piton.yaml --traces traces.jsonl --strict --export cedar > toolhive-policies.cedar
```

See the [ToolHive + Piton integration guide](https://github.com/gaussian-labs/piton/blob/main/docs/integrations/stacklok-toolhive.md) for Cedar `Long` vs. `decimal("...")` typing notes and CI SARIF setup.
