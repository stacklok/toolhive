# Virtual MCP Server Architecture

The Virtual MCP Server (vMCP) aggregates multiple MCP servers from a ToolHive group into a single unified interface. This document explains the architecture and design of vMCP.

## Overview

vMCP solves the problem of **MCP server sprawl**. As organizations deploy more specialized MCP servers, clients need to connect to multiple endpoints. vMCP provides:

- **Unified endpoint** - One URL for clients to access many backends
- **Tool aggregation** - Combine tools from multiple servers
- **Conflict resolution** - Handle duplicate tool names automatically
- **Composite workflows** - Create new tools that orchestrate multiple backends
- **Centralized security** - Single authentication and authorization point
- **Token management** - Exchange and cache tokens for backend access
- **Shared telemetry** - Reference an MCPTelemetryConfig via `telemetryConfigRef` for fleet-wide OpenTelemetry settings

## Architecture

The vmcp package follows Domain-Driven Design principles with clear separation into bounded contexts:

```mermaid
graph TB
    subgraph "Virtual MCP Server"
        Server[Server<br/>HTTP + MCP Protocol]
        Discovery[Discovery Manager]
        Router[Router]
        BackendClient[Backend Client]
        Health[Health Monitor]
    end

    subgraph "Aggregation"
        Aggregator[Aggregator]
        Conflict[Conflict Resolver]
    end

    subgraph "Authentication"
        InAuth[Incoming Auth<br/>OIDC / Anonymous]
        OutAuth[Outgoing Auth<br/>Token Exchange / Headers]
    end

    subgraph "MCPGroup"
        B1[MCPServer]
        B2[MCPServer]
        B3[MCPRemoteProxy]
        B4[MCPServerEntry]
    end

    Client[MCP Client] --> Server
    Server --> InAuth
    InAuth --> Discovery
    Discovery --> Aggregator
    Aggregator --> Conflict
    Discovery --> Router
    Router --> OutAuth
    OutAuth --> BackendClient
    BackendClient --> B1
    BackendClient --> B2
    BackendClient --> B3
    BackendClient --> B4
    Health --> B1
    Health --> B2
    Health --> B3
    Health --> B4

    style Server fill:#90caf9
    style Aggregator fill:#81c784
    style Router fill:#fff59d
```

### Core Concepts

| Concept | Purpose |
|---------|---------|
| **Routing** | Forward MCP requests (tools, resources, prompts) to appropriate backends |
| **Aggregation** | Discover capabilities, resolve conflicts, merge into unified view |
| **Authentication** | Two-boundary model: incoming (client → vMCP) and outgoing (vMCP → backend) |
| **Composition** | Execute multi-step workflows across multiple backends |
| **Caching** | Reduce auth overhead by caching exchanged tokens |

**Implementation**: `pkg/vmcp/` (discovery: `pkg/vmcp/aggregator/`, routing: `pkg/vmcp/router/`)

## Backend Discovery

vMCP discovers backends from an **MCPGroup**. The group acts as a container for related MCP servers that should be exposed together.

```mermaid
graph LR
    vMCP[VirtualMCPServer] -->|references| Group[MCPGroup]
    Group -->|contains| S1[MCPServer]
    Group -->|contains| S2[MCPServer]
    Group -->|contains| R1[MCPRemoteProxy]
    Group -->|contains| E1[MCPServerEntry]

    style vMCP fill:#90caf9
    style Group fill:#ba68c8
```

**Discovery process:**
1. VirtualMCPServer references an MCPGroup by name
2. All MCPServers, MCPRemoteProxies, and MCPServerEntries in that group are discovered
3. For each backend, URL, transport type, and auth config are extracted
4. vMCP queries each backend for available tools, resources, and prompts

MCPServerEntry backends connect directly to remote MCP servers without deploying a proxy pod. They are zero-infrastructure catalog entries that declare a remote endpoint URL, optional external auth, and an optional CA bundle for TLS verification. CA bundle data is fetched from Kubernetes ConfigMaps at discovery time. In dynamic mode, the BackendReconciler watches ConfigMap changes and uses a field index on `spec.caBundleRef.configMapRef.name` to efficiently re-reconcile only the MCPServerEntry backends affected by a given ConfigMap update.

**Implementation**: `pkg/vmcp/aggregator/`

## Aggregation Pipeline

Aggregation happens in three stages:

```mermaid
graph LR
    A[1. Discovery<br/>Find backends] --> B[2. Query<br/>Get capabilities]
    B --> C[3. Resolve<br/>Handle conflicts]
    C --> D[4. Merge<br/>Create routing table]

    style A fill:#e3f2fd
    style B fill:#e8f5e9
    style C fill:#fff3e0
    style D fill:#fce4ec
```

1. **Discovery** - Find all backends in the MCPGroup
2. **Query** - Ask each backend for its tools, resources, and prompts (parallel)
3. **Resolve** - Handle naming conflicts using configured strategy
4. **Merge** - Create unified routing table mapping names to backends

An embedder can stop the query stage from listing some kinds for one backend by
setting `vmcp.Backend.ListExclusions`. The backend client checks it before
sending each list request (`pkg/vmcp/client`), and so do persistent session
initialization (`pkg/vmcp/session/internal/backend`) and the health probe. An
excluded kind is never requested and adds no routes. See
[Per-backend list exclusions](vmcp-library.md#per-backend-list-exclusions).

### Backends the user has not connected

On a delegated request, the query stage reads the user's credential for the
backend's provider. If that read says the user must authorize the provider, the
backend is **pending**:

- It stays in the view with no tools, resources, or prompts, and it is recorded
  in `AggregatedCapabilities.Pending`.
- It counts as having answered, so the session survives even when it is the only
  backend. `initialize` on 2025-11-25 and `server/discover` on 2026-07-28
  succeed, and, without sign-in tools, the tool list is empty.
- It is not reported as a failed or unavailable list, because a retry would
  not change the answer until the user connects the provider.
- Without sign-in tools (below), the view is cached for 30 seconds like any
  other. On 2026-07-28, the next request after that window shows the newly
  connected backend. On 2025-11-25, a session whose tool store is empty (for
  example, every backend was pending) picks up the tools on its next
  `tools/list` or `tools/call` after the window, with no `list_changed`
  notification. A session that already has tools keeps them until a new session
  starts. Resources, resource templates, and prompts are not refreshed in
  either case.
- Without sign-in tools, when every backend in the group is pending, a
  call-bound per-server list call (see
  [Call-bound access tokens](#call-bound-access-tokens)) gets 403
  `server_not_found`, because a pending backend offers the caller nothing. It
  used to get the 503 that an aggregation with no answering backend produces.
  With sign-in tools, the per-server list returns the sign-in tool.
- With the optimizer, which runs on 2025-11-25 sessions, any session whose core
  tool set is empty (for example, when every backend is pending or
  authorization admits no tools) lists no tools, instead of `find_tool` and
  `call_tool` over an empty index, and builds its tools again on the next
  request.
- A 2026-07-28 backend that has no tools capability, and whose optional lists
  (resources, prompts) fail the delegated credential read, is reported with
  unavailable lists, not as pending.

A revoked or expired grant with no usable refresh token also counts as needing
authorization. Other credential failures, such as an unavailable credential, a
mismatched owner, or a refresh that failed for a temporary reason, still drop
the backend from the view. Health monitoring does not hide a pending backend: a
probe carries no user credential, and a 401 or 403 from a backend with outgoing
auth configured counts as healthy.

The query stage records the number of pending backends as the span attribute
`pending.backends` and in the `pending` field of its "successfully queried
backends" log line. The `successful.backends` attribute and the `successful`
field count only the backends that are not pending.

`AggregatedCapabilities.Pending` is for consumers that need to know which
backends are waiting for the user to connect a provider. It is filled before
admission, so a consumer must filter it by admission before exposing it to a
caller.

### Sign-in tools for pending backends

This section is opt-in and for embedders. Without it a pending backend lists
nothing, so a client cannot tell that the user has something to connect. An
embedder passes `aggregator.WithSignInTools(name)` to `NewDefaultAggregator`;
vMCP's own server does not enable it. The option lists one sign-in tool for each
pending backend. Passing a nil `name` uses the default naming. See
[the embedder guide](vmcp-library.md#sign-in-tools-for-pending-backends).

**What is listed**

- One tool per pending backend. The default name is the backend's prefix format
  applied to `sign_in` (for example `github_sign_in`) under the `prefix`
  strategy, and `<backend ID>_sign_in` under `priority` and `manual`.
- The title is `Connect <backend ID>`. The description is built only from the
  operator-set backend ID, never from anything the backend reports.
- The input schema is `{"type":"object","additionalProperties":false}`. The tool
  declares no annotations, so policies that admit tools by annotation do not list
  it, and a call to it is admitted with the MCP default hints (destructive,
  open-world), which a hint-based `forbid` refuses.
- The tool is added after conflict resolution and is not removed by tool
  filters, `excludeAll`, or the default tool visibility. Authorization still
  applies to it like to any tool.
- It is not in the routing table, so a composite workflow step cannot reach it.
- The sign-in name of every backend in the current view, pending or not and
  including one whose discovery failed, is reserved while the option is on. A
  real tool or a composite tool with a reserved name is neither listed nor run.
  When several backends map to the same name, none of them gets a sign-in tool
  for it, but the name stays reserved. The clash is logged at `DEBUG`.
- A sign-in name must be 1 to 128 characters of letters, digits, underscore,
  dot and hyphen. A backend whose name is not valid gets no sign-in tool, and
  nothing is reserved for it. This is logged at `DEBUG`.
- An embedder that runs `QueryAllCapabilities`, `ResolveConflicts` and
  `MergeCapabilities` itself, instead of `AggregateCapabilities`, reserves only
  the names of backends that answered.

**The marker.** The sign-in tool's list item carries
`_meta["com.stacklok.toolhive/sign_in"] = {"server": "<backend ID>", "provider": "<provider>"}`
so a client can recognise it. vMCP sets the marker only on list items. It strips
every `com.stacklok.toolhive/*` key from `_meta` in both directions: from the
`_meta` of backend call results, so a backend cannot plant one, and from the
client's request `_meta` before it reaches a backend.

**Call answers.** Admission runs first, and a sign-in call is authorized as a
tool of its backend, so a permit scoped to the backend covers it. A name the
caller may not call keeps returning an authorization failure. After admission,
a sign-in call that carries arguments is refused as invalid input, because the
tool takes none. A caller with
nothing admitted on the backend gets the unknown-tool answer unless a policy
refuses the call.

1. The sign-in tool of a backend that is still pending returns the backend's
   delegated authorization error without contacting the backend. When a
   connect answerer returns an answer, it renders as the URL elicitation
   carrying the connect link (see
   [Answering an authorization-required call with a connect link](#answering-an-authorization-required-call-with-a-connect-link)
   and
   [Connecting one provider](11-auth-server-storage.md#connecting-one-provider-oauthconnect)).
   Otherwise a client renders it as the sign-in prompt, or as an error result
   that names the provider.
2. The sign-in name of a backend that is no longer pending returns a text
   result: "No sign-in is pending for <backend ID>. ...". Only a caller without
   a call-bound token gets this, and for any backend it is admitted to. (A
   call-bound token is an access token that carries an `authorization_details`
   entry naming the one call it may start; see
   [Call-bound access tokens](#call-bound-access-tokens).) Names are never
   matched by prefix.

A call-bound token for any name that is not in the caller's listing, such as a
real tool of a server whose credential lapsed after the client listed it, or the
sign-in name of a server that is no longer pending, gets 403 `tool_not_found`
(`error.data.reason`) from the call-binding middleware before the call is
dispatched. The refusal does not use up the token. The client should list tools
again.

**Caching.** With the option on, a view with a pending backend is not cached, so
the next request sees a connect straight away. A view with every backend
connected is cached for 30 seconds as usual.

The cost: while any of a user's backends is pending and sign-in tools are on,
each of that user's requests queries every backend again, and a gated call or a
call-bound call queries them several times, because such a view is not cached.

**After a connect**

- On 2026-07-28, `tools/list` is answered from the core and carries `ttlMs: 0`
  and `cacheScope: "private"`, so the next list shows the real tools. vMCP sends
  no `list_changed` on a `subscriptions/listen` stream.
- On 2025-11-25, the SDK answers `tools/list` and `tools/call` from the
  session's own stores. When a call without a call-bound token to a sign-in name
  gets answer 2 ("no sign-in is pending"), vMCP rebuilds that session's tools
  before it replies, using the identity of the current call. An optimizer
  session rebuilds its index over the new tools. The next
  `tools/list` is correct, and the SDK sends `notifications/tools/list_changed`
  on the session's GET stream if the client opened one. The same rebuild runs
  when a call to a sign-in tool gets the unknown-tool answer because the backend
  is connected but offers this caller nothing, so the stale sign-in tool goes.
  No other call resyncs the session.

**After a lapse**

- On 2026-07-28, the cached view of a connected user lasts 30 seconds, so the
  sign-in tool can take up to that long to appear in a list. Until then the
  cached view still lists the real tools, and a call goes to the credential read
  and gets the delegated authorization error. After the window, a call to a real
  tool that is no longer listed is an unknown tool (403 `tool_not_found` for a
  call-bound token), and the next list shows the sign-in tool.
- A plain 2025-11-25 session does not notice a lapse. Its store still lists the
  real tools, and a call to one gets a "not found" error result until the client
  reconnects.

**Known limits**

- A backend the health monitor marks unhealthy is not in the view, so its
  sign-in name is not reserved while it is unhealthy. This matters only when
  another backend's tool or a composite tool has exactly that name, which the
  `prefix` strategy prevents.
- A client with a call-bound token that reuses a 2025-11-25 session gets no
  resync, because its sign-in call is refused before the core runs. Mecatl
  opens a new session for each listing and call, so it is not affected.
- With the optimizer or code mode, the sign-in tool is reachable, but its list
  item (and the `find_tool` result for it) has no marker.
- Only tools are resynced after a connect. The resources and prompts of a newly
  connected backend appear on a 2025-11-25 session only after the client
  reconnects, or after a backend `list_changed` or health resync.
- A background `list_changed` resync that races the sign-in resync can briefly
  restore the sign-in tool in a session's tool store. The next sign-in call
  heals it.
- If a provider grant is revoked while its access token is still valid, the
  reader keeps returning that token. The backend answers 401 until the token
  expires, with no sign-in prompt.

### Conflict Resolution

When backends expose tools with the same name, vMCP resolves the conflict using one of three strategies:

| Strategy | Behavior |
|----------|----------|
| **prefix** | Prepend backend name to all tools (e.g., `github_create_issue`) |
| **priority** | Highest-priority backend wins only if every conflicting backend is listed; otherwise all candidates are dropped |
| **manual** | Explicit mapping for each conflict |

Tool priority resolution leaves unique tools unchanged, including those from
backends absent from `priorityOrder`; the list is not an allowlist. When every
backend in a tool-name collision is listed, the first in priority order wins and
losers are dropped. If any conflicting backend is unlisted, **all** candidates
in that collision are dropped from both advertising and routing, with no prefix
fallback, and the collision is logged at `ERROR`.

A configured composite tool owns its name, whatever the strategy: a backend tool
with the same advertised name (compared after conflict resolution and tool
overrides) is never served under it. The rule is fixed by configuration. It does
not depend on the caller, on admission, or on backend health. The core leaves the
backend tool out of `tools/list`, the per-backend list answer and the backend
visibility check. A call to the name runs the composite when it is served. While
it is withheld (a step is unreachable, or its annotations contradict the
guardrail), the call is refused as unavailable (`vmcp.ErrBackendUnavailable`; on
the session path the SDK answers the unlisted name as not found) and never runs
the backend tool. The backend tool stays in the routing table, so a composite step
can still call it. Each hidden tool is logged at `WARN` once per process per tool
name and backend.

The trade-off is accepted: a caller whose policy allows the backend tool but
refuses the composite (composites carry no backend, so backend-scoped permits
refuse them) gets neither tool under that name. The operator chose the name by
configuring the composite, and the `WARN` names the backend tool it hides. To keep
both tools, rename one: give the backend tool a tool override in the aggregation
config, or rename the composite. Before this change, any such collision made the
core omit every composite tool. A sign-in tool keeps its reserved name; a
composite with that name is withheld instead.

The three strategies above cover **tools**. Resources, resource templates, and
prompts are resolved separately (`aggregator/capability_conflicts.go`), with
policies that deliberately differ by what the identity *is*:

- **Prompt names are names**, like tool names: `prompts/get` is translated back
  to the backend's own name via `BackendTarget.GetBackendCapabilityName`, so a
  rename does not break invocation. By **default** every prompt is renamed to
  its backend-prefixed form — `conflictResolutionConfig.prefixFormat` applied
  to the backend ID (default `{workload}_`), the same formatting path the tool
  prefix strategy uses. The **priority** strategy is the escape hatch for
  clients that pin prompt names, exactly as it is for tools: backends listed
  in `priorityOrder` keep their bare prompt names, a bare-name collision among
  listed backends resolves to the highest-priority one, and unlisted backends
  stay always-prefixed — deliberately stricter than tool priority resolution,
  which lets a conflict-free unlisted tool keep its bare name. A `manual`
  configuration changes tool resolution only.

  The invariant both modes preserve, scoped precisely: the advertised name of a
  given (backendID, name) **pair** is a pure function of the aggregation config
  and that pair, so it never shifts because an unrelated backend joined or left
  the group. That stability matters beyond naming: authorization matches on the
  advertised name (Cedar builds `Prompt::"<advertised name>"` entities), so a
  membership-dependent rename would detach `permit` and `forbid` policies from
  the prompt they were written for — names move only on an explicit config
  edit.

  The invariant does **not** promise that an advertised *string* keeps naming
  the same prompt. Under `priority`, two listed backends can claim the same
  bare name and the higher-ranked one takes it, so a
  `permit(... resource == Prompt::"review")` written while `b1` owned `review`
  silently begins authorizing `b2`'s **different** prompt once a higher-ranked
  `b2` advertising that name deploys — no config edit involved. Cedar's
  resource identity is the advertised name and nothing else (it carries no
  backend attribute), so whoever wins a shared name inherits every policy
  written for it. `forbid` still fails closed, because the priority loser is
  **dropped rather than aliased**; it is `permit` that gets redirected. Keep
  `priorityOrder` and name-scoped `permit` policies under review together.

  The loser being dropped instead of re-prefixed is deliberate: prefixing it so
  "nothing is lost" would re-advertise that prompt under a name no policy
  mentions, putting it beyond any `forbid` written on the bare name — the
  fail-open this design exists to avoid.

  When two advertised names compose to the same string and no backend owns it —
  backend `b1` prompt `x_y` vs backend `b1_x` prompt `y`, or a prefixed name
  hitting a listed backend's literal name — the name is **ambiguous**, and
  **every** colliding prompt is dropped with the collision logged at `ERROR`.
  Aggregation does not fail:
  erroring would take the group's entire aggregated view down (tools,
  resources, templates, prompts, backend visibility) over one prompt name that
  needs no conflict-resolution config to reach — just an unlucky combination of
  operator-chosen workload names and backend-chosen prompt names. Keeping one
  claimant is not an option either, since the survivor would inherit whatever
  policy was written for the prompt it collided with. With the name advertised
  by nobody, every `permit` and `forbid` on it is vacuous and the rest of the
  group keeps serving.
- **Resource URIs and template strings are locators, not names.** The client
  passes them back verbatim (`resources/read`, `resources/subscribe`,
  completion refs), backends emit them in notifications and embedded resource
  contents, and template-matched reads forward the client's concrete URI
  untranslated — so vMCP never rewrites them. A URI (or template string)
  advertised by several backends is instead advertised **once**: the backend
  earliest in sorted-backend-ID order wins, later duplicates are dropped with a
  warning. Reads are unchanged — the routing table keys by URI, so only one
  backend was ever served per URI; the fix makes that pick deterministic and
  the advertised list agree with it. Only the winning backend's `name`,
  `description` and `mimeType` are advertised for that URI, so a duplicate that
  differed in those fields loses them along with its entry.

After aggregation, every capability identity (`Tool.Name`, `Resource.URI`,
`ResourceTemplate.URITemplate`, `Prompt.Name`) is unique in the aggregated view.
Resources, resource templates and prompts are processed in sorted-backend-ID
order, so their outcomes are stable across runs; tool resolution
(`prefix_resolver.go`, `manual_resolver.go`) still iterates backends in map
order, so a tool collision *after* prefixing or a manual override picks a
nondeterministic winner.

The Modern list paginator still does **not** rely on that uniqueness: its cursor
names a position within a run of equal keys rather than assuming keys are
distinct, because the paginator is generic and a plain "resume after this key"
scan silently dropped an item whenever a duplicate landed on a page boundary
(see [Client-facing list pagination](#client-facing-list-pagination)).

### Tool Filtering

Beyond conflict resolution, vMCP can filter which tools are exposed through allow/deny lists, renaming, and description overrides.

By default a backend with no per-workload entry has all of its tools advertised, so
adding a workload to the group exposes it. `aggregation.defaultToolVisibility: deny`
inverts that, advertising only backends named in `aggregation.tools` — useful when the
exposed tool set should be enumerated deliberately rather than inherited from group
membership. A listed backend is opted in by its entry; its own `excludeAll`/`filter`
then decide which of its tools are advertised.

All of these settings — `excludeAllTools`, `defaultToolVisibility`, per-workload
`excludeAll`, and `filter` — control **advertising only**. Every backend tool stays in
the routing table so composite tools can call hidden ones, and none of them affect
resources or prompts. Per-identity authorization is Cedar's job (see [Authorization
Enforcement](#authorization-enforcement-core-admission-seam--pre-dispatch-gate)).

**Implementation**: `pkg/vmcp/aggregator/`

## Composite Tools

Composite tools are new tools defined in vMCP that orchestrate calls to multiple backend tools. They enable complex workflows without client awareness of the underlying backends.

```mermaid
graph LR
    subgraph "Composite Tool"
        Step1[Step 1]
        Step2[Step 2]
        Step3[Step 3]
    end

    Step1 --> Step2
    Step1 --> Step3

    style Step1 fill:#90caf9
    style Step2 fill:#81c784
    style Step3 fill:#81c784
```

Step dependencies form a DAG (Directed Acyclic Graph). Steps without dependencies execute in parallel, while dependent steps wait for prerequisites.

Steps can be of three types:
- **tool**: Execute a backend tool
- **elicitation**: Request user input via MCP elicitation protocol. `onDecline` and `onCancel` (a timeout uses `onCancel`) choose what happens when the user does not accept: `abort` fails the workflow; `skip_remaining` stops it, marking every step that has not run as `skipped`, and completes it successfully; `continue` proceeds to the next steps, which should then guard themselves with a `condition` on the elicitation output. Details for `skip_remaining`:
  - Steps that depend on the elicitation step (directly or through `dependsOn` chains) never run. A step that does not depend on it may already have run, or may be running at the same time. If it is still running when the workflow stops, it is cancelled and reported as `failed`, so a completed workflow can contain a failed step.
  - Skipped steps take their `defaultResults`. If the composite tool's `output` uses a field of a skipped step that has no `defaultResults` entry, output construction can fail or render a placeholder. Give such steps `defaultResults`.
  - With no `output` configured, the tool result is the output of the last step that completed. Normally that is the elicitation step's output, `{"action": "decline"|"cancel"|"timeout", "skipped": true}`, but a parallel step that finishes after the gate would be returned instead.
  - If the workflow timeout expires or the request is cancelled while the step waits, the workflow is still reported as a timeout or failure.
- **forEach**: Iterate over a collection from a previous step, executing an inner tool step per item with bounded parallelism

**Step tool references** (`router.ResolveToolRef`, shared by step routing, composite accessibility filtering and annotation derivation). A step's `tool` is checked for the `{workloadID}.{toolName}` form first: each part before a dot is looked up among the known workloads, and the longest match is the named workload. Every dot is tried, because CLI workload names may contain dots. The known workloads are `RoutingTable.WorkloadIDs` plus the workload of every routing target; the core fills `WorkloadIDs` with every registry backend, healthy or not, and every configured group member the registry holds as reserved (`ReservingRegistry.Reserve`, read through the optional `ReservedIDLister`, so a registry without it has no reserved members: a Kubernetes member whose pod has no URL yet or whose conversion failed, or a CLI group member that discovery left out at startup). A reserved member has no routing entries, so it is never routed to. The step resolves only to the named workload's tools: an exact routing key owned by it (for example `github.create_issue` under `prefixFormat: "{workload}."`), or else the one tool of that workload whose backend name is `toolName`. With workloads `my` and `my.server`, `my.server.charge` always means `my.server`'s `charge`, whatever `my.server`'s health, and is refused while `my.server` has no routing entries. A routing key owned by any other backend is never used, even when the named workload is unhealthy or reserved, and a reference that matches two tools is refused. So under `priority` or `manual`, where a backend tool keeps its own name, a tool literally named `stripe.charge` on backend `notes` never receives a step written for backend `stripe`. The core logs such a passed-over key at `WARN` once per composite, step and key owner, since the composite may drop out of `tools/list` over it. A reference with no known workload must be an exact routing key, such as the prefixed `github_create_issue` or a literally dotted `files.read` on backend `fs` when there is no workload `files`.

A direct `tools/call` does not use this resolution: it routes the advertised name by its exact routing key, so a call to `stripe.charge` reaches the backend whose tool was advertised (and authorized) under that name. Such tools stay advertised and directly callable.

**Tool annotations**: Composite tools advertise MCP tool annotations computed at advertise time via a derive-then-merge ordering. First, a safety floor is derived from the annotations of the step tools (including `forEach` inner steps): `readOnlyHint` is the AND across steps, `destructiveHint` and `openWorldHint` are the OR across steps (unknown steps taint conservatively), and `idempotentHint` is never derived. Then any explicit `annotations` declared on the composite tool definition are merged over the floor, with explicitly set fields winning. An explicit hint may be more conservative than the floor, but if it would make the tool look safer than its steps allow (e.g. `readOnlyHint: true` when a step is not read-only), the composite tool is dropped from `tools/list` with a warning rather than advertised misleadingly.

**Implementation**: `pkg/vmcp/composer/` (execution), `pkg/vmcp/internal/compositetools/` (advertised tool conversion and annotation derivation)

## Code Mode

Code mode (`codeMode.enabled`) adds the `execute_tool_script` virtual tool: the client
sends a Starlark script that calls backend tools as functions, fans out with `parallel()`,
and returns one aggregated result. The codemode decorator wraps the core; every tool call
a script makes goes back through the inner core's `CallTool`, so it is authorized by its
real name (see the code mode carve-out under
[Authorization Enforcement](#authorization-enforcement-core-admission-seam--pre-dispatch-gate)).

**Tool functions.** Each tool is a script global named after its sanitized name: every
character outside `[a-zA-Z0-9_]` becomes `_` and a leading digit gets a `_` prefix
(`create-issue` is called as `create_issue(...)`). Tool names come from backends, so a
global is bound only when it belongs to one tool and replaces nothing
(`builtins.Build` in `pkg/script/internal/builtins`):

- A name that would shadow a Starlark builtin or constant (`len`, `print`, `str`,
  `True`, `None`, everything in `starlark.Universe`) or the engine's own `call_tool` and
  `parallel` is not bound; the builtin keeps working. `set` is the exception: scripts
  are compiled with Starlark's `set` builtin disabled, so a script cannot use it and a
  tool named `set` is bound as usual.
- An identifier that two tools sanitize to (`create-issue` and `create_issue`) is bound
  to neither tool. Calling it fails with `ambiguous: create_issue matches 2 tools; use
  call_tool("create-issue") or call_tool("create_issue")` rather than reaching
  whichever tool sorts first. Neither sort order, nor "the name equal to the
  identifier", nor priority picks a winner, and no tool is dropped from `tools/list` or
  routing over it: the ambiguity exists only inside a script, and direct calls and
  `call_tool` use exact names.

Every tool stays callable by its exact name through `call_tool("create-issue", ...)`.
The `execute_tool_script` description marks each tool without a function of its own as
`[call_tool only: call_tool("<name>", ...)]`, and only then says in its header that marked
tools are the exception, so the model is not told to call `type(...)` and silently get
the builtin. A script that called a tool named like a builtin as a bare
function (a tool named `list`, `type`, `str` or `fail`) now gets the builtin, and calls
the tool with `call_tool("list", ...)`. The code mode decorator logs each such identifier
in vMCP's own log (not the sandbox child's, whose output is dropped on success): at
`WARN` the first time it is seen, with the reason (`builtin` or `collision`), the tool
count and the first three names, and at `DEBUG` on every later script run. A tool named
after a Starlark keyword (`for`, `lambda`) is bound but cannot be named by a script,
which parses the keyword first; it too is called through `call_tool`.

**Resource limits.** A script is bounded by a step budget (`stepLimit`, shared by the
callables it runs under `parallel()`), a one-minute deadline, a per-call timeout
(`toolCallTimeout`) and `parallelMaxConcurrency`. Starlark checks the step budget and
cancellation only between steps, and one expression such as `"a" * 1_000_000_000`
allocates its whole result in one step, so none of these bounds memory. Memory is
bounded by running every script in a **sandbox process**:

- vMCP starts a child process from its own executable (`/proc/self/exe` on Linux) with an
  empty environment. The child limits its own memory with `RLIMIT_DATA` to 128 MiB above
  what the Go runtime has mapped at startup, before it reads the script. `RLIMIT_AS`
  cannot be used: the Go runtime reserves far more address space than it uses.
- The child runs the script and sends each tool call to the parent over its stdin and
  stdout (newline-delimited JSON, at most 8 MiB per message: the script and its data, a
  tool result, or the script's result). The parent makes the call through the decorator's
  normal path (admission, per-call timeout, telemetry, counters), so the caller's identity
  and credentials never enter the child. Integer and float arguments keep their Go types
  across the boundary, so a call reaches the decorator with the same arguments with or
  without the sandbox.
- The parent treats the child as untrusted: it answers only calls to the tools the script
  was given, at most `parallelMaxConcurrency` at a time and holding at most 8 MiB of their
  encoded arguments, recovers a tool call that panics, caps every message, and kills the
  child at the deadline or on any protocol violation.
- When the OS refuses the child memory, the child dies and only that script fails, with
  status `memory_limit` (or a crash: the Go runtime can fault rather than report running
  out of memory). Both are logged at WARN with the script hash.
- By default at most two scripts run at once per vMCP server (`maxConcurrentScripts`);
  another script waits for a slot until its deadline. A script holds its slot until it
  ends, including while it waits on backends, and the slots are shared by all callers,
  so one caller running two long scripts delays everyone else's. Scripts can add
  `maxConcurrentScripts` × 128 MiB plus the children's startup footprint to the pod's
  memory, and vMCP holds the arguments of their tool calls in flight (at most 8 MiB
  encoded per script). `maxConcurrentScripts: 0` removes the cap, and with it the bound
  on the scripts' total memory; vMCP logs that at WARN on startup. The 128 MiB limit is
  fixed.
- `sandbox: false` runs scripts inside the vMCP process, as before the sandbox existed:
  no process start per script and no concurrency cap, but nothing bounds a script's
  memory, so one script can take the server down for every caller. It is meant for
  deployments where every client is fully trusted, and vMCP logs it at WARN on startup.
- The child is started at package initialization of `pkg/script`, before `main`, so any
  executable that links the engine can be its sandbox without a hook in `main`.

**Cancellation.** When a script's context is cancelled (the client cancels the request,
or the one-minute deadline expires), `parallel()` stops dispatching: callables that have
not started never run, callables already running stop at their next Starlark step, and
the `parallel()` call fails with the context error instead of returning a result list.
`execute_tool_script` therefore surfaces an error for a cancelled script and returns no
partial results. The parallel-task count (`script.parallel_tasks`,
`toolhive_vmcp_script_parallel_tasks`) counts only callables that actually started, so a
cancelled run does not overstate how much work began. That count is recorded in-process,
so it applies with `sandbox: false`; in the default sandboxed mode the parent terminates
the child on cancellation and returns before copying the child's stats, so a cancelled
script reports zero for every stat.

Starting the child costs tens of milliseconds per script (about 40 ms for the `vmcp`
binary in a container). The memory limit is enforced on Linux only, and not in race-detector
builds there (the race runtime's shadow memory counts against `RLIMIT_DATA`; CI runs the
sandbox packages a second time without `-race` to cover it). It also assumes a binary built
without cgo, as releases and images are: with cgo, each OS thread's C stack counts against
the limit, so scripts fail sooner. On macOS and Windows
(for example `thv vmcp serve` on a laptop) a script still runs in its own process, so a
crash cannot take vMCP down, but its memory is not limited.

**Values leaving a script.** The script's result and the arguments of each tool call it
makes are converted from Starlark values to JSON-shaped Go values. Within the default step
limit a script can build a list or dict that contains itself, nest values thousands of
levels deep, or reuse one list so often (`a = [a, a]`, 40 times) that it expands to 2^40
values. So the conversion refuses:
- a value that contains itself;
- a value nested more than 9984 levels deep. That is 16 below encoding/json's decode
  limit, which leaves room for the sandbox message and the JSON-RPC request the value is
  sent in;
- a value made of more than 262,144 values, counting nested ones and dict keys.
  Converting costs up to about 150 bytes per value, so a value at the limit stays far
  below the sandbox's 128 MiB memory limit;
- a value whose JSON would be larger than 8 MiB, estimated as two bytes per value plus
  the length of each string. The estimate never exceeds the real size, so it refuses only
  values that could not fit in one sandbox message.

The value is checked before any of it is converted, and for a tool call the limits cover
all its arguments together.

The script then fails with an error such as `script result: value contains itself` or
`argument items: value contains itself`, and the tool is not called. The limits are the
same in the sandbox and with `sandbox: false`.

**Tool-call arguments.** Before the decorator passes a call to the inner core's
`CallTool`, which authorizes it and forwards the arguments to the backend, it encodes
the arguments as JSON and decodes them the way the MCP parser decodes `tools/call`
params (`normalizeArguments` in `pkg/vmcp/codemode/arguments.go`). Authorization and
the backend get that decoded value, so a script's call is decided and executed as the
same call sent over HTTP would be: every number is a float64, which Cedar reads as a
decimal (a script integer would otherwise be a Long, which never equals the
`decimal("...")` a policy compares a JSON number with). Like the HTTP parser, and with
the same checker (`pkg/mcp.HasAmbiguousJSONMembers`), the decorator refuses two member
names in one object, at any depth, that a lenient decoder may read as one name (equal
ignoring letter case, with `İ` and `ı` read as `i`), and any member name that contains
`\u0000`, which Cedar and a lenient backend could each read differently. Names in one
object that differ only by `_` or `-` reach the backend as written. It refuses a value with no JSON
form (NaN, infinities) too. This covers direct tool functions, `call_tool`, and values
from the `data` argument alike, since all of them reach the decorator through the same
binding. A refused call fails in the script with an error, and the tool is not called.
Because every number becomes a float64, an integer above 2^53 reaches the policy and the
backend rounded to the same float64, as it does for a `tools/call` sent to vMCP, which
re-encodes arguments for the backend. (A `thv run` proxy forwards the original bytes
instead, so with authorization enabled it refuses such a number in tool or prompt
arguments; see
[Numbers authorization cannot read exactly](../authz.md#numbers-authorization-cannot-read-exactly).)
Scripts should pass large integer IDs as strings. An integer beyond the int64 range is still passed as a string.

**Implementation**: `pkg/vmcp/codemode/` (decorator, argument normalization, outcomes, telemetry), `pkg/script/`
(engine and `Sandbox`), `pkg/script/internal/sandbox/` (child process, protocol, limits)

## Backend MCP Revision Classification

vMCP speaks both MCP revisions at once. The **client edge** is classified per
request (see [Transport Architecture](03-transport-architecture.md)); each
**backend edge** is classified independently, so a client on either revision can
reach backends on either revision. This section covers the backend edge, in
`pkg/vmcp/client`.

Two names are used throughout the code: **Legacy** is 2025-11-25 (session-based,
`initialize` handshake, `Mcp-Session-Id`) and **Modern** is 2026-07-28
(stateless, no handshake, per-request `_meta`).

### The probe: Modern-first `server/discover`

`probeRevision` decides a backend's revision once, then caches it. It is
Modern-first — it asks, rather than assuming Legacy:

1. **SSE backends short-circuit to Legacy.** A `TransportType` of `sse` is the
   2024-11-05 two-endpoint transport (`GET /sse` + `POST /messages`), which has
   no Modern endpoint at `BaseURL` to discover. This gate is *ToolHive routing*,
   not a protocol rule — HTTP+SSE is Deprecated in the spec, not removed.
2. Otherwise vMCP POSTs `server/discover` (`discoverModernCapabilities`) and
   reads `supportedVersions`.

**`supportedVersions` is the authoritative signal — a clean `server/discover`
response is not, by itself, proof of Modern.** The go-sdk compatibility
shim answers `server/discover` even when it is negotiating *down* to Legacy, so
vMCP requires `supportedVersions` to actually contain `2026-07-28`; if it does
not, the probe fails with `errModernNegotiatedDown` and the backend is
classified Legacy. The containment check is an **exact match**, deliberately
stricter than go-sdk's reference client (which accepts negotiated
`>= 2026-07-28`), because vMCP's shim speaks exactly one Modern wire shape. That
exactness is a tripwire: adding a newer Modern revision must widen this to a
set/range check, or a newer-only backend is misclassified Legacy.

Probe outcomes:

| Discover result | Classification | Why |
|---|---|---|
| Success, `supportedVersions` contains `2026-07-28` | **Modern** | Backend affirmatively serves the revision |
| A Modern-specific `-3202x` protocol error | **Modern** | The peer validated our Modern `_meta`, so it speaks the revision |
| A valid Modern envelope with `resultType != "complete"` | **Modern** | Only a Modern peer produces that envelope (`errModernInputRequired`) |
| Auth rejection (401/403/407) or transient (408/429/5xx, timeout) | **Inconclusive** | Says nothing about the revision; left unprobed so the next call re-probes |
| Anything else, including negotiated-down | **Legacy** | `errModernNegotiatedDown`, `errWrongEra`, and every other genuine not-Modern signal |

A probe that fails inconclusively falls back to Legacy for that one call
**without caching it**, so a transient outage can never pin a backend to the
wrong revision.

The exception is a probe that fails because the outgoing authentication
strategy could not read the user's delegated credential (the user must
authorize the provider, or the credential is unavailable). That failure ends
the call instead: vMCP does not try Legacy, which would read the same
credential again, and returns the credential failure to the client as
[error handling](../error-handling.md#vmcp-delegated-credential-failures)
describes. The same applies to the re-probe after a revision mismatch on a
cached backend: the call returns the credential failure, is not retried, and
the cached revision stays as it was.

### The cache, and its asymmetric self-healing

`dispatch` wraps every backend verb: it resolves the revision (probing on a
miss), runs the call, and on a revision-shaped failure (`isRevisionMismatch`)
re-probes and retries. The two directions self-heal by different mechanisms,
which is worth knowing when reading the code:

- **Modern cached, backend is really Legacy** — `server/discover` no longer
  advertises `2026-07-28`, producing `errModernNegotiatedDown`, which
  `isRevisionMismatch` recognises on the Modern arm; the cache is reclassified.
- **Legacy cached, backend is really Modern** — corrected **in band** rather
  than by a mismatch: `legacyInit` reads the genuinely-negotiated protocol
  version off every `InitializeResult` and flips the cache when it comes back
  `2026-07-28`. The SDK's Modern-first client negotiates Modern unaided even on
  vMCP's Legacy code path, so the call still succeeds while the label corrects
  itself.

Reclassification never re-runs a request that may already have executed. An
`errLegacyResponseBody` (a lenient Legacy backend that answered a Modern-shaped
request) corrects the cache for *future* calls but returns the error, because the
backend may have performed the side effect.

### vMCP owns the reserved `_meta` namespace on both hops

vMCP is the client's MCP peer and the backends' MCP peer on two different hops,
so the reserved `io.modelcontextprotocol/*` `_meta` keys are vMCP's to own in
both directions. A single helper, `mcp.StripReservedMeta`, removes every key
under that prefix (except the end-to-end passthrough keys — `related-task`,
`model-immediate-response`) wherever a `_meta` map crosses vMCP. It also removes
every key under `com.stacklok.toolhive/*`, the namespace vMCP writes itself (for
example the [sign-in marker](#sign-in-tools-for-pending-backends)), so a backend
cannot plant one in a result and a client cannot forward one to a backend:

- **Request egress** — before any Legacy backend call (`pkg/vmcp/client`,
  `pkg/vmcp/session/internal/backend`) and on the Modern request path, which
  overlays vMCP's own authoritative values afterwards. go-sdk validates
  `_meta.protocolVersion`; a mismatch is rejected as JSON-RPC `-32020` at
  HTTP 400.
- **Response/request egress to the client** — Legacy strips inside
  `conversion.ToMCPMeta` (the funnel every Legacy egress crosses); Modern strips
  in `newModernResultMeta` and re-stamps its own `serverInfo` last; the
  elicitation adapter (a server→client request) crosses the same chokepoint.
  This stops a backend fabricating the client's own identity (`serverInfo`,
  `protocolVersion`, `clientInfo`).

Other caller/backend keys (progress tokens, W3C trace context) are
preserved throughout.

### Observability

Each backend's resolved revision is exposed as `mcpRevision` on the backend
status read-model (`vmcp.BackendStatus.MCPRevision`, fed from the health
monitor's `RecordRevision`), and surfaces on
`VirtualMCPServer.status.discoveredBackends[]`. It is empty until the backend has
been probed.

### Limitation: elicitation and sampling are unavailable on Modern backends

vMCP declares **empty** `clientCapabilities` on every Modern backend call
(`mcp.ModernRequestMeta`). That is honest — the Modern shim performs single-shot
dispatch and cannot drive multi-round retrieval — but it has a consequence worth
naming explicitly rather than leaving to be inferred:

**Mid-call elicitation and sampling forwarding, which vMCP *does* implement for
Legacy backends (`forwardingClientOptions`), is structurally unavailable for
Modern backends.** A spec-compliant Modern backend that needs caller input
returns `-32021` with `data.requiredCapabilities` at HTTP 400. go-sdk
decodes non-2xx JSON-RPC error bodies by default and wraps the error with
`ErrRejected`, so this response does not permanently break the backend client
connection. vMCP still cannot fulfill the missing input because it declared no
client capabilities. The 2026-07-28 revision replaces server-initiated requests
with client-polled multi-round tool retrieval (MRTR), so the fix is shaped
MRTR-first rather than by extending the SSE standalone-stream model — see the
epic (#5743) and the mid-call forwarding section below for the Legacy behaviour
this contrasts with.

### Limitation: elicitation and sampling are unavailable to Modern clients

The client edge mirrors the backend edge. The Modern dispatcher
(`pkg/vmcp/server`'s `dispatchModern`) is single-shot and keeps no state
between rounds. It emits `resultType: "input_required"` for exactly one
producer, the in-process URL elicitation answer (see
[Answering a call with a URL elicitation](#answering-a-call-with-a-url-elicitation)).
It does not relay a backend's mid-call requests as `input_required`: that
relay is MRTR (SEP-2322) slices 2 and 3 in
[16-vmcp-mrtr.md](16-vmcp-mrtr.md). When a backend tool issues a
mid-call server-initiated request during a **Modern** client's `tools/call`,
there is no client session to forward it to, so the call fails with an explicit
error naming the refused request (pinned by
`TestIntegration_Modern_RealBackend_ElicitingToolFailsCleanly`). This is a
deliberate honest-unsupported error, not a gap left by accident:

**The undeclared-capability refusal now uses the spec's HTTP status.** For a
client that did NOT declare the needed capability in its per-request
`clientCapabilities`, SEP-2575 requires `-32021`
`MissingRequiredClientCapabilityError` at **HTTP 400**, with
`data.requiredCapabilities`. ToolHive now sends that response from
`writeModernMissingCapability`. go-sdk's Streamable HTTP client decodes
non-2xx JSON-RPC error bodies by default and wraps the error with `ErrRejected`,
so this individual 400 does not permanently break the client connection. The
`MCPGODEBUG=noprotocolerrorbody=1` setting restores the older behavior. The
previous HTTP 200 workaround and its status deviation are removed.

For a client that DID declare the capability, the 2026-07-28 vocabulary has no
conformant code for vMCP's unsupported MRTR implementation: there is no
"operation not supported" code, MRTR is not a server-advertised capability,
and SEP-2322 has no decline mechanism. ToolHive therefore continues to return
an explicit vMCP-owned `-32603` at **HTTP 200** naming SEP-2322 for this case.
The MRTR design ([16-vmcp-mrtr.md](16-vmcp-mrtr.md)) supersedes this
contract slice by slice where the backend is Modern; it remains for the
Modern-client ↔ Legacy-backend cell. Authorization denial remains HTTP 403.

**A clean error does not mean nothing happened.** The refusal reaches the
backend mid-call, so a real backend tool may have executed — including side
effects — up to the point it demanded input. A Modern client receiving this
error must not assume the call was side-effect-free. (The integration
fixture's tools elicit as their first action, so the tests cannot exhibit
this; production tools can.)

- The 2026-07-28 revision **removed** server-initiated requests; go-sdk's
  `ServerSession.assertServerInitiatedRequestAllowed` refuses
  elicitation/sampling/roots based on protocol version, so no capability
  negotiation can restore the Legacy forwarding model for Modern clients.
- A server that never returns `input_required` is fully SEP-2575-conformant:
  the per-request `clientCapabilities` a client declares are an offer the
  server may use, not an obligation.
- SEP-2577 deprecates sampling (and logging and roots) outright as of
  2026-07-28, with direct LLM-provider integration as the sanctioned
  replacement — so elicitation is the only durable consumer a future MRTR
  implementation would serve.

Legacy clients keep the full mid-call forwarding behaviour unchanged; the
forwarding integration tests pin their downstream clients to Legacy explicitly
(`legacyPinningRoundTripper` in `pkg/vmcp/server`'s external test package)
because that surface exists only on a Legacy session.

**Bridging was considered, costed, and rejected.** Serving MRTR to Modern
clients on top of a *Legacy*
backend would require parking the live, mid-flight backend call server-side
(the blocked goroutine and its open session cannot be serialized into the
opaque `requestState` the SEP designed for handler re-invocation) and keying
the resume on an unguessable token — per-round server state with TTL/eviction,
identity binding on a token that becomes a capability to resume someone else's
in-flight call, and replica affinity with no `Mcp-Session-Id` to route on. That
would reintroduce, in different clothes, the per-request server state the
2026-07-28 revision removed. The spec's own sanctioned path for genuinely stateful
`input_required` work is the **Tasks** extension (SEP-2663: `tools/call`
returns `resultType: "task"` with a `taskId`; the client polls `tasks/get` and
answers outstanding `inputRequests` via `inputResponses` on `tasks/update`;
note SEP-2663 supersedes SEP-1686 and removed the blocking `tasks/result`
method for the same reasons argued here) — if Modern-client elicitation over
Legacy backends is ever truly demanded, that is the machinery to reach for,
not parked `tools/call`.

The coherent future MRTR shape for a re-aggregating gateway is
**Modern-client ↔ Modern-backend pass-through** — relay a Modern backend's
`inputRequests`/`requestState` to the client and the client's
`inputResponses` back, genuinely stateless at vMCP. The full design is
[16-vmcp-mrtr.md](16-vmcp-mrtr.md); its slice 1 (the egress half) has landed —
a Modern backend's `input_required` still classifies as
`errModernInputRequired`, but the typed `vmcp.InputRequiredError` now carries
the decoded round for the relay slices to consume. By the time Modern
backends exist to relay from, SEP-2577's deprecations make elicitation its
only durable consumer; see #5743 and #6059.

Progress and log notifications toward Modern clients are a separate concern
from MRTR: they remain spec-legal as request-scoped notifications on the
POST-initiated SSE response stream (SEP-2260 requires messages on that stream
to relate to the originating request; `progressToken` is unchanged), which the
single-shot dispatcher does not produce today — a vMCP streaming-dispatch gap,
not a spec absence.

### Answering a call with a URL elicitation

An embedder can answer a `tools/call` with an MCP URL-mode elicitation: "send
the user to this URL, then retry". The use case is per-backend credentials.
When one backend's credential is dead, the embedder points the user at a
connect page for that one backend instead of answering HTTP 401, which would
send the client through sign-in for every provider.

The **URL elicitation answer** is `vmcp.URLElicitationRequiredError`, built
with `vmcp.NewURLElicitation` and `vmcp.NewURLElicitationRequiredError`, which
validate every field (an `https` URL, or `http` on a loopback host; no
userinfo; a non-empty message and elicitation ID; unique IDs). A `VMCP` or
`BackendClient` decorator returns it from `CallTool`; the `VMCP` contract lets
a decorator refuse a call, and this is a refusal. vMCP decides the rendering
at the render seam from the negotiated protocol and the request's declared
capabilities. Callers get no capability query (vmcp-anti-patterns #1 and #8).

| Client | Declared | Rendered |
|---|---|---|
| Modern (2026-07-28) | `elicitation.url` | `resultType: "input_required"` at HTTP 200, `inputRequests` keyed by elicitation ID, each `{method: "elicitation/create", params: {mode: "url", message, url}}`. No `requestState`, no `elicitationId` in params |
| Modern | Anything, on a retry whose `inputResponses` decline or cancel any elicitation | Complete `isError` tool result at HTTP 200 whose text is the elicitation message. No URL, and never the fallback text. Checked before the rows above and below |
| Modern | `elicitation: {}`, only `form`, no elicitation, or no client capabilities in the request | `-32021` at HTTP 400, `data.requiredCapabilities: {elicitation: {url: {}}}`, a message carrying the elicitation message and telling the client to declare `elicitation.url` and retry. No URL. When the answer was built with `WithFallback` (the default answerer does), an `isError` tool result at HTTP 200 carrying that text instead. `WithLegacyFallback` alone does not change this row |
| Legacy (2025-11-25) | `elicitation.url`, on a session whose `initialize` this replica saw | JSON-RPC error `-32042` (`URLElicitationRequiredError`), message `URL elicitation required`, `data.elicitations` listing every elicitation in order as `{mode: "url", elicitationId, url, message}`. Same through a direct `tools/call` and through the optimizer's `call_tool` |
| Legacy | `elicitation: {}`, only `form`, or no elicitation; or a revision older than 2025-11-25; or capabilities unknown (a rehydrated session) | `isError` tool result whose text is `LegacyFallback()`: the elicitation message, or the answer's text when it set one with `WithLegacyFallback` or `WithFallback` (the default answerer does). Same through a direct `tools/call` and through the optimizer's `call_tool`. No elicitation URL |

The renderers are `writeModernToolCallFailure` for Modern (`pkg/vmcp/server`;
it hands the answer to `writeModernURLElicitationAnswer`, which writes the
decline result and the `WithFallback` result as plain `isError` results, the
`-32021` through `writeModernURLElicitationUnsupported`, and `input_required`
through `writeModernInputRequired`) and
`legacyToolCallError` for Legacy, which renders the `-32042`, renders an
unavailable delegated credential as a bare `-32603`, and passes everything
else to `conversion.ErrorToToolResult`. Each uses the same precedence when one
error carries several causes:

1. An authorization denial: the 403 on Modern, the denial `isError` result on
   Legacy.
2. The URL elicitation answer, rendered as in the table above.
3. A delegated authorization requirement: an `isError` result naming the
   provider.
4. An unavailable delegated credential: `-32603` with a fixed message.

The answer outranks a delegated authorization requirement so that an answer
carrying a connect link is never hidden behind the plain `isError` text. See
[error handling](../error-handling.md#vmcp-delegated-credential-failures) for
the delegated credential failures.

A Legacy session gets `-32042` only when the mcpcompat session accessors
(`SessionWithProtocolVersion`, `SessionWithClientCapabilities`) report the
negotiated version as `2025-11-25` and `elicitation.url` as declared, both as
*known*. They are known only on the replica that served the session's
`initialize`. A session rehydrated on another replica, or on the same replica
after it reaped the original, reports neither and gets the fallback until
capabilities are persisted across replicas (unscheduled toolhive-core
follow-up). The handler returns the `-32042` as a bare `*jsonrpc.Error`, and
the optimizer's `call_tool` passes it through unwrapped, because go-sdk drops
the data of a wrapped one. Both build and find it through
`pkg/vmcp/server/internal/wireerr`, the one vMCP package that imports go-sdk's
`jsonrpc` package, so that SDK rule lives in one place.

Properties worth knowing:

- **No vMCP state.** The retry is an ordinary `tools/call` carrying the
  client's `inputResponses`, served by any replica. The decorator or the
  connect answerer decides again whether to answer; vMCP does not pass
  `inputResponses` to either (#6059 slice 2).
- **Decline and cancel end the loop.** When the decorator answers the retry
  again and the retry's `inputResponses` decline or cancel any elicitation,
  vMCP returns the `isError` result above instead of asking again, as the
  spec requires servers to handle decline and cancel. vMCP does not compare
  the declined key with the elicitation IDs of the answer it got this time,
  because it keeps no state between rounds and a decorator may mint a fresh
  ID per call; the URL elicitation answer is vMCP's only source of Modern
  input requests, so every response on a `tools/call` retry answers it. This
  holds whatever capabilities the retry declares, so a retry that stops
  declaring `elicitation.url` gets the elicitation message, not a fallback
  text that may carry the link the user refused.
  An accept that the decorator answers again asks again, bounded by the
  client's retry budget (go-sdk stops at 10 rounds).
- **The URL reaches only a client that declared URL mode, unless the
  embedder writes one into a fallback.** By default every fallback
  carries the elicitation messages and never the URL, so a model cannot
  follow a link and skip the user consent step URL mode exists for, and all
  use the same text, `URLElicitationRequiredError.Message()` (the messages
  joined by `"; "`). The embedder can replace the fallback text (next
  bullet). `Error()` never includes the URL either, so
  composite workflows and code-mode scripts, which flatten step errors into
  `isError` results, and log lines that stringify the error do not leak it.
- **The embedder may replace the fallback text.** A client without URL
  mode has no way to reach the page, so an embedder can set its own text,
  for example a reconnect link written into the text.
  `WithFallback(text)` sets it for both versions in one call: the Legacy
  `isError` fallback, and the `isError` result (HTTP 200) that a Modern
  client without `elicitation.url` gets in place of `-32021`.
  `WithLegacyFallback(text)` sets only the Legacy text. vMCP renders the
  text as given; an embedder that writes a link into it chose to show that
  link to the model, whichever version the client uses. A
  rehydrated session also gets the Legacy fallback, because vMCP does not
  know its capabilities, so in a multi-replica deployment a link written
  into it can reach the model of a client that did declare `elicitation.url`
  and skip the consent step that client has. The fallback changes nothing
  else: `-32042` and the Modern `input_required` carry the elicitation
  messages and URL, the Modern decline result does not hand back the link
  the user declined, and `Error()` and fmt output of the answer never
  include the fallback. (An answer held by value in an unexported field of
  another type is printed by reflection, which shows the URLs and the
  fallback text; the type comment states this limit.)
- **`WithFallback` replaces a protocol error on Modern.** The spec requires
  `-32021` when processing a request requires a capability the client did not
  declare. An answer with a fallback finishes the call with a tool error
  instead of asking for URL mode, so the call no longer requires it. The
  embedder gives up three things in exchange: the client no longer sees
  `data.requiredCapabilities`, so it cannot learn that declaring
  `elicitation.url` and retrying would work; the audit log records the call
  as `success` rather than `failure`; and a link in the text goes to the model
  as tool output, without the URL-mode steps where the client shows the full
  URL and asks the user before opening it.
- **Only in-process code produces the answer.** Backend errors never decode
  into it. A Legacy backend's `-32042` stays a generic backend tool error,
  and a Modern backend's `input_required` round stays a
  `vmcp.InputRequiredError` that renders as `-32603`. Whether the future
  backend relay passes URL mode through is #6059's call.
- **Scope.** `tools/call` only; on `resources/read` and `prompts/get` the
  answer renders as the generic `-32603`. See
  [Answering an authorization-required call with a connect link](#answering-an-authorization-required-call-with-a-connect-link)
  for what vMCP itself converts.
  `notifications/elicitation/complete` is not sent, so a Legacy client learns
  the user finished only by retrying.
- **Audit outcome.** An `input_required` answer is an HTTP 200 JSON-RPC
  result, so the audit log records it with outcome `success`. So do the
  Legacy fallback, the Modern `WithFallback` result and the Modern decline
  result, which are `isError` tool results inside a successful response. The
  undeclared `-32021` is HTTP 400 and records as `failure`. The default
  answerer never produces it, because it sets a fallback. The Legacy `-32042`
  is a JSON-RPC error inside an HTTP 200 response: it records as
  `application_error` when the response is a single JSON body whose `error`
  key and the opening `{` of its object fall within the first 512 bytes,
  which application-error detection parses (detection is on by default). The
  rest of the body may be cut off, so a large answer (several elicitations,
  or URLs with long query strings) is still detected.
  An answer on an SSE stream records as `success`, since detection does not
  inspect it. To count "needs the user to visit a URL" separately, count
  answers in the decorator that returns them.
- **Optimizer telemetry.** Through the optimizer's `call_tool`, a Legacy
  `-32042` counts in `toolhive_vmcp_optimizer_call_tool_requests` only: not in
  `..._call_tool_errors`, and not in `..._call_tool_not_found`, where the
  `isError` fallback lands. The `optimizer.CallTool` span keeps an unset status
  and carries `outcome=url_elicitation_required`.
- **Audit response data.** With `includeResponseData` on, the audit log
  stores the response body when it fits in `maxDataSize` (default 1024
  bytes; a larger body is dropped, not truncated), so an `input_required` answer's URL
  (`inputRequests.*.params.url`) and a Legacy `-32042`'s URL
  (`error.data.elicitations[*].url`) land in vMCP's own audit log. So does
  a link the embedder wrote into fallback text, which the log stores as the
  text of the `isError` result. Neither the URL nor such a link may be
  sensitive, for that reason too.

Embedder obligations for the connect page are in
[vmcp-library.md](vmcp-library.md#answering-a-call-with-a-url-elicitation).

### Answering an authorization-required call with a connect link

A `tools/call` can fail because the user has not connected the upstream
provider (`DelegatedAuthRequiredError`, see
[error handling](../error-handling.md#vmcp-delegated-credential-failures)).
Without anything else vMCP answers with an `isError` result that names the
provider. The user has nothing to follow. When a **connect answerer** is
configured, the core asks it for a URL elicitation answer and returns that
instead, so the renderers above send the link to the user.

**Who produces the answer.**

- `ConnectAnswerer` is a function in `core.Config` and `server.Config`. It is an
  embedder option with no YAML or CRD field. It receives a `ConnectRequest`:
  the caller's identity, the provider, the backend ID and the tool name. It
  returns the answer, or nil to keep the plain `isError`.
- When `server.Config.AuthServer` is set and no `ConnectAnswerer` is, `server.New`
  installs a default. It answers only for a caller whose token the embedded
  auth server issued (the `iss` claim equals the auth server's issuer). It
  builds one URL elicitation with the auth server's fixed link for the
  provider, `/oauth/connect?provider=<name>` under the authorization base URL
  or the issuer, an ID of the form `connect-<provider>-<random>`, and the
  message "Connect your <provider> account to use the <backend> server.". It
  also sets a fallback text, with no link, that names the provider and the
  backend; clients that did not declare URL mode get it on both versions.
- The default returns nil, so the call keeps the plain `isError`, when the auth
  server cannot connect the provider: no user-keyed storage, the connect entry
  point not enabled (`runner.WithConnectEntryPoint`), an unknown provider, or
  the identity provider itself. A token from another issuer also
  keeps the `isError`.
- An explicit `ConnectAnswerer` replaces the default. To keep the plain
  `isError` when `AuthServer` is set, set one that returns `nil, nil`. A core built with
  `core.New` and no answerer gets none. The answer replaces the error
  unwrapped, and `URLElicitationRequiredError` has no `Unwrap`, so when an
  answerer is set, a `VMCP` decorator that inspects the core's error for
  `DelegatedAuthRequiredError` no longer finds it. Only a decorator that
  answers before, or instead of, calling the core still wins.

The link is the same for every user and carries only the provider name. The
auth server side, including who gets connected, is described in
[Connecting one provider](11-auth-server-storage.md#connecting-one-provider-oauthconnect).

**What is converted.**

- A call to a listed sign-in tool (see
  [Sign-in tools for pending backends](#sign-in-tools-for-pending-backends)).
- A call to a real tool whose credential read says the user must authorize the
  provider. This includes the Legacy optimizer's `call_tool`.

A tool call made from a code-mode script (`execute_tool_script`) goes through
the core too, so the answerer runs. A script cannot carry an elicitation. When
the answerer returns an answer, the script receives only its `Error()` text,
`URL elicitation required: <messages>` (with the default answerer, "URL
elicitation required: Connect your X account to use the Y server."), never the
URL and never a fallback. Otherwise it receives `provider "X" requires
upstream authorization`, as before.

**What is not converted.**

- Composite tools. A retry after the connect would re-run the whole workflow
  and repeat steps that already had side effects. A step's error keeps the
  `isError` result.
- An error that already carries a denial (`vmcp.ErrAuthorizationFailed`) or a
  URL elicitation answer. The core leaves it as it is and does not call the
  answerer.
- `resources/read` and `prompts/get`: no URL elicitation exists there.
- An unavailable credential stays `-32603` with its fixed message.

A nil answer, an answer the renderers would ignore, or an answerer error
keeps the original error. The reason is logged at `DEBUG`, without the
identity.

**What the client sees**, once an answerer returns an answer:

| Client | Before | After | Audit outcome |
|---|---|---|---|
| Modern, declared `elicitation.url` | `isError`, HTTP 200 | `input_required`, HTTP 200 | `success` to `success` |
| Modern, no `elicitation.url`, the default answerer (sets a fallback) | `isError`, HTTP 200 | `isError` with the fallback text | `success` to `success` |
| Modern, no `elicitation.url`, an embedder answer with no fallback | `isError`, HTTP 200 | `-32021`, HTTP 400 | `success` to `failure` |
| Legacy, declared URL mode (on the replica that saw `initialize`; a rehydrated session gets the fallback, see [Answering a call with a URL elicitation](#answering-a-call-with-a-url-elicitation)) | `isError` | `-32042` | `success` to `application_error` |
| Legacy, no URL mode | `isError` naming the provider | `isError` with the elicitation message (the fallback text, if the answer sets one) | `success` to `success` |

The default answerer sets a plain-text fallback that names the provider and
the backend and tells the user to connect from a client that can open the
connect page or to ask an administrator. It has no link, so a client that did
not declare URL mode gets a readable result on both versions and not a
protocol error. An embedder answer that sets no fallback gets `-32021` on a
Modern client without URL mode, which tells it to declare `elicitation.url`.
An embedder can set its own fallback text; the caution in the "embedder
may replace the fallback text" bullet applies: a link in that text reaches the
model. Through the optimizer's `call_tool`, a `-32042` is left
out of the `call_tool` errors counter and the span's `outcome` attribute is
`url_elicitation_required`; see the Optimizer telemetry bullet in
[Answering a call with a URL elicitation](#answering-a-call-with-a-url-elicitation).

After the user connects, the client retries. A retried real-tool call
succeeds with the new credential. A retried sign-in call from a caller
without a call-bound token returns the "No sign-in is pending" text. A
call-bound token gets 403 `tool_not_found` and should list tools again (see
[Sign-in tools for pending backends](#sign-in-tools-for-pending-backends)). The
answer carries no `requestState`, and no `notifications/elicitation/complete`
is sent.

The answer carries only the provider name and the operator-set backend ID. It
holds no token, upstream error text, user ID or email.

## Served MCP Capabilities

Beyond tools, vMCP aggregates and serves the full complement of MCP capabilities. Every served capability flows through the domain **core** (`pkg/vmcp/core`), so the admission decision that filters `tools/list` (read visibility) and gates `tools/call` (call check) also gates reads, gets, and completions.

| Capability | Served? | Notes |
|------------|---------|-------|
| Tools (`tools/list`, `tools/call`) | Yes | Aggregated, conflict-resolved, admission-filtered; a backend's asynchronous `notifications/tools/list_changed` is propagated to already-registered sessions — see below |
| Resources (`resources/list`, `resources/read`) | Yes | Admission-filtered per identity; a backend's asynchronous `notifications/resources/list_changed` propagates ADDITIONS (not removals) to already-registered sessions — see below |
| Resource templates (`resources/templates/list`) | Yes | Templated reads route through the same `ReadResource` path; vMCP keeps at most 1,000 templates from each backend and ignores the rest with a `WARN` naming the backend; an expanded URI longer than 2048 bytes is not template-matched and returns not found, while exact concrete-resource and exact template-string matches work at any length; covered by the same `notifications/resources/list_changed` propagation as resources (MCP 2025-11-25 has no separate wire method for template changes) |
| Prompts (`prompts/list`, `prompts/get`) | Yes | Served per-session; a backend's asynchronous `notifications/prompts/list_changed` propagates ADDITIONS (not removals) to already-registered sessions — see below |
| Completions (`completion/complete`) | Yes | A `ref/prompt` routes via the prompts table; a `ref/resource` carries the URI-template string per the spec and routes via the resource-templates table (exact template-string key, with exact-resource and template-expansion fallbacks). A URI over 2048 bytes that does not exactly match a concrete resource or template string returns an empty result, indistinguishable from no candidates; exact matches still route at any length. Admission denial returns an error, including for a `ref/resource` that is empty or contains a space or control character |
| Resource subscriptions (`resources/subscribe`, `resources/unsubscribe`) | Ack-level only | Legacy edge. vMCP accepts and records the subscription (after session-binding and resource-admission checks) but does **not** yet forward backend `notifications/resources/updated`. A URI over 2048 bytes that does not exactly match a concrete resource or template string is rejected with not found; exact matches still pass — see the limitation below |
| Subscriptions (`subscriptions/listen`) | Ack-level only | Modern (2026-07-28) edge, the revision's only server→client push channel. Answered with an SSE stream carrying the mandatory `notifications/subscriptions/acknowledged` and then a terminating result, both tagged `io.modelcontextprotocol/subscriptionId` and keyed by the listen request's JSON-RPC id (Modern has no sessions). The honored set is intersected against the advertised capabilities, all of whose push flags are false, so it is always **empty** and the stream closes immediately rather than idling — see below |

The four Modern list verbs (`tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`) **paginate**, emitting `nextCursor` while items remain and capping a page at 1000 items to match the page size the SDK applies on the Legacy path. See [Client-facing list pagination](#client-facing-list-pagination). A list answered for a list-call token is the exception: it comes whole, without `nextCursor` (see [Call-bound access tokens](#call-bound-access-tokens)).

The completion handler is a single global handler installed via `WithCompletionHandler`, so it recovers the session from the SDK request context rather than a per-session closure. Setting it makes the shim auto-advertise the `completions` capability at initialize.

### Instructions of the backends

An MCP server can send `instructions` in its `initialize` or `server/discover` result, and clients commonly add them to the model's context. vMCP drops those of its backends unless `instructions.forward` is set:

```yaml
instructions:            # spec.instructions or spec.config.instructions on a VirtualMCPServer
  value: Ask before you change a production system.   # optional with forward
  forward:
    maxLength: 16384     # the default, in characters
```

`forward: {}` is enough to turn it on with the default. An empty `forward:` is null in YAML, which is the same as leaving it out.

A client then receives vMCP's own instructions if there are any, the instructions of the backends, and the value, with a blank line between them. `mode: prepend` puts the value first. `mode: replace` is rejected together with `forward`, since it would drop the forwarded text. Each backend has one block, in the order of the backend names:

```text
[github]
Search for an issue before you open one.

[jira]
Use the project key, not the project name.

Ask before you change a production system.
```

- **Only what the caller may use.** A backend has a block only if the caller is admitted to at least one of its tools, resources, resource templates or prompts. This is the view the list methods and `server/discover` answer from, so an unhealthy backend has no block either. A token bound to one MCP call (see "Call-bound access tokens" below) gets at most the block of the backend its entry names.
- **Whole blocks.** A block that does not fit in `maxLength` is left out, not cut, and vMCP logs a `WARN` naming the backend, once per process. A later block that fits is kept.
- **Tool names as the backend knows them.** vMCP does not change the text. If it names a tool, the client may know that tool under another name: with a prefix from conflict resolution, with an override, or only behind `find_tool` and `call_tool` of the optimizer. Explain such a difference in `value`.
- **Fixed when the client connects.** MCP has no message for new instructions. If the caller's access or a backend's instructions change, the client keeps the old text until it connects again. A new connect can still get a text that is up to 30 seconds old, from the capability view that vMCP caches for each identity. A backend that starts later, or that waits for the user to sign in, can still add its tools to an open session, but not its instructions.
- **No extra backend round.** `server/discover` takes the text from the capability view it answers from. A Legacy `initialize` reads that view once more after the session is registered, from the cache: this repeats the admission checks but not the backend queries. If the registration fails, for example because no backend answers, there is no such read. A view that vMCP cannot cache, for example for a token without an issuer, is built once more.
- **With the optimizer, only `initialize` carries the text.** The SDK answers `server/discover` then, and asks no backend for it. That answer offers no Modern version, so a client goes on with `initialize`.
- **Not a security boundary.** The text reaches the model as the backend wrote it, as its tool descriptions do, and the label in brackets is only a line of text. Set `forward` only when you trust every backend in the group.

Forwarding alone never fails a connect: if that last read of the view fails, the client only misses the forwarded text. If the view stays unreadable, connecting fails as it does without `forward`.

### Tool call results: `structuredContent` passthrough

A backend tool call result reaches the client with the backend's `content`
array and, only when the backend sent one, its `structuredContent` object, on
both the Legacy and the Modern edge. vMCP does not synthesize
`structuredContent` from `content`: a result without it is returned without
it, and the member is omitted rather than sent as `null`. A `structuredContent`
that is not a JSON object (the spec requires one) is dropped. The Modern edge
also omits an empty object (`{}`); the Legacy edge forwards it. Clients therefore
never see a shape the backend did not produce, such as `{"text": "<string>"}`
for a text result or a second copy of a file's base64 payload. In code mode, an
inner tool call that returns JSON text without `structuredContent` gives the
script the parsed JSON, and one that returns no text content item (for example
only an image or a blob resource) gives the script `None`; binary payloads are
not passed into scripts.

Composite tool workflows are unchanged. When a step's backend result has no
`structuredContent`, the workflow engine builds the step output from `content`
itself (`conversion.ContentArrayToMap`), so `{{.steps.<id>.output.text}}` and
`{{.steps.<id>.content.text}}` keep working; that map stays internal to the
workflow.

**Implementation**: `pkg/vmcp/client/client.go` (`toolResultFromMCP`),
`pkg/vmcp/session/internal/backend/mcp_session.go` (`CallTool`),
`pkg/vmcp/conversion/content.go` (`ToMCPStructuredContent`),
`pkg/vmcp/composer/workflow_engine.go` (step output fallback)

### Served MCP revisions: the Modern capability gate

vMCP serves two client-facing MCP revisions: **Legacy** (2025-11-25, the SDK
session path) always, and **Modern** (2026-07-28, `classifyingHandler →
dispatchModern`, stateless) **conditionally** — only when every enabled feature
of the instance is servable by the stateless dispatch path. The condition is
`modernDispatchBlockers` (`pkg/vmcp/server/modern_gate.go`), an explicit
enumeration that replaced the temporary `TOOLHIVE_VMCP_MODERN_STATELESS`
env-var kill-switch (#5959): instead of a global "don't serve Modern", the
instance serves Modern exactly when it can serve it correctly.

Features that currently gate Modern off, and why:

| Feature | Why the stateless path cannot serve it |
|---------|----------------------------------------|
| Optimizer (`find_tool`/`call_tool`) | The meta-tools are Serve-layer and **session-scoped** (`serve_optimizer.go`): each session builds an FTS5 index over its advertised set and swaps the two meta-tools in. The index is deliberately not in the stateless core, and `dispatchModern` serves `tools/*` straight from `core.ListTools`/`core.CallTool` — a Modern client would silently receive the raw aggregated tool set and `tools/call find_tool` would fail. Parity needs an identity- or instance-scoped index |

"Cannot serve" means a Modern client would silently get different behavior than
the feature promises — not merely that the feature is session-flavored.
Redis-backed session sharing, for example, does **not** gate Modern: Legacy
clients keep their shared, reconstructible sessions while Modern clients are
sessionless by design and store nothing, a coexistence asserted end-to-end by
`test/e2e/thv-operator/virtualmcp/virtualmcp_dual_era_redis_test.go`. Rate
limiting does not gate Modern either: the limiter is a core decorator
(`pkg/vmcp/ratelimit`), so both eras meter the same `CallTool` seam, and the
Modern dispatcher preserves the limiter's coded error on the wire — a real
JSON-RPC error object, `429` with `data.retryAfterSeconds`
(`writeModernCodedError`, at HTTP 200 deliberately: go-sdk treats an HTTP
429 as transient and returns before decoding the body, so the retry details would
be lost if the transport status were 429) — where the Legacy SDK seam can only
smuggle the same code and data into an `IsError` tool result's
`structuredContent` (`conversion.ErrorToToolResult`). The code `429` mirrors
HTTP Too Many Requests (the same pattern as the `403` denial code) and sits
outside the JSON-RPC reserved range (`-32768`..`-32000`), making it
conformant under both MCP 2026-07-28 — which reserves `-32020`..`-32099`
exclusively for spec-defined codes — and 2025-11-25 and earlier, which
inherit plain JSON-RPC 2.0. It replaced `-32029`, which sat inside the
reserved band (#6101).

"Does not gate Modern" is not "costs the same", though. The limiter wraps only
the `CallTool` seam, so the list verbs and `server/discover` are unmetered on
both eras. Legacy aggregates once per session registration. Modern re-derives
the view on every request, but `server.New` wraps the aggregator in
`NewCachingAggregator` with a 30 second TTL, so discovery is cached per
identity for 30 seconds and concurrent misses for the same key share one
backend fan-out. Requests with no identity share one anonymous view. A request
whose identity is present but cannot be bound to a session (for example, one
with no issuer claim) is not rejected: it is swept fresh on every call and
never cached or shared. The cache key is made from the session binding, the
platform user ID, the forwarded headers and the backend IDs. A Modern client
can still loop unmetered fan-outs once the TTL expires or when its identity
cannot be bound, and the list and discover verbs remain outside the rate
limiter (#5761).

Wire behavior when the gate is closed:

- **`server/discover` falls through to the SDK** instead of dispatching. go-sdk's
  `filterSupportedVersions` keeps every version the transport's
  `SupportsProtocolVersion` accepts, and the stateful transport excludes only
  >= 2026-07-28 (those require `Stateless`), so the probe answer is the
  transport-filtered list — everything except Modern: `[2025-11-25,
  2025-06-18, 2025-03-26, 2024-11-05]`. This matters because go-sdk clients are
  Modern-first: `Connect` probes `server/discover` **before** `initialize` and
  upgrades to whatever the server advertises. The fall-through answer is what
  lands them on the Legacy handshake — where sessions, and every gated feature,
  work. That answer over-advertises, though: the `-32022` refusal below lists
  only 2025-11-25, and the refusal is the accurate one — `mcpcompat`'s
  `handleInitialize` always responds with `LATEST_PROTOCOL_VERSION` regardless
  of what the client requests, so the three older revisions in the discover
  answer are not actually servable. The mismatch is the SDK's discover answer
  to narrow, not the `-32022` list to widen.
- **Every other well-formed Modern request** is refused with a conformant
  400 + `-32022 UnsupportedProtocolVersionError` whose data lists the Legacy
  version, the shape a client negotiates down from. ToolHive returns its own
  refusal rather than relying on the stateful SDK response, whose
  `data.supported` lists every transport-supported Legacy version even though
  `mcpcompat`'s initialize handshake only negotiates 2025-11-25.
- **Legacy traffic is untouched** either way; the gate only ever affects
  requests that classified Modern.

The gate is derived from construction-time configuration, logged once at
startup ("MCP 2026-07-28 (Modern) dispatch disabled…"), and pinned by
`TestModernDispatchBlockers`, `TestClassifyingHandler_ModernCapabilityGate`,
and the full-handler pair in `modern_gate_integration_test.go`. Achieving
Modern parity for a feature means deleting its entry and updating those tests —
nothing else needs to change.

### Subscription limitation (ack-level)

vMCP advertises `resources.subscribe: true` and answers `resources/subscribe` / `resources/unsubscribe` at **ack level**: the request is accepted (enforcing session binding and validating the URI is an advertised, admitted resource), and go-sdk records the subscription. vMCP does **not** currently propagate backend `notifications/resources/updated` to the subscribed client — doing so requires persistent per-session backend connections, which is out of scope. Clients that subscribe will receive a success ack but no update stream yet.

### Client-facing list pagination

On the Legacy edge the SDK's session-scoped feature store splits list results into
pages. `dispatchModern` bypasses the SDK, so the Modern edge paginates itself
(`pkg/vmcp/server/modern_pagination.go`).

Modern has no sessions, so a cursor may not denote server-held iteration state.
The final 2026-07-28 pagination page makes cursors **opaque to clients** ("MUST treat cursors
as opaque tokens"), which is precisely what allows the server to encode position
*into* the token instead of remembering it. So the cursor is self-describing:
base64url over a small JSON payload naming the list kind, the last key delivered,
and how many items sharing that key have already been sent.

Three properties worth knowing:

- **Ordering.** Keyset paging needs a deterministic total order, and the
  aggregator's fan-out order is not stable between calls, so Modern list results
  are sorted by the item's key (`Tool.Name`, `Resource.URI`,
  `ResourceTemplate.URITemplate`, `Prompt.Name`). Legacy ordering is unchanged.
- **Duplicate keys are tolerated, not assumed away.** The aggregator makes all
  four keys unique (see [Conflict Resolution](#conflict-resolution)), but the
  paginator is generic and does not depend on that caller invariant. The cursor
  resumes *within* a run of equal keys, because a plain "resume after this key"
  scan skipped every copy and permanently dropped items whose key collided at a
  page boundary.
- **End of results omits `nextCursor` entirely.** The final 2026-07-28 pagination
  page states that "an empty string is a valid cursor and thus MUST NOT be
  treated as the end of results", so emitting `""` would make a conformant client
  re-request and loop on page one.

The cursor encodes a position in the **aggregated** ordering and never names a
backend, so adding or removing a backend cannot invalidate one. This is unrelated
to the aggregator's *upstream* cursor-following (#5851), which is vMCP acting as a
client walking a backend's pages.

An invalid cursor — malformed, over-length, or minted for a different list verb —
is rejected with `-32602`, per the final 2026-07-28 pagination page's error-handling rule.

### Tools/resources/prompts list_changed propagation (#5748, #5969)

Unlike the per-call backend client (`pkg/vmcp/client`), the **persistent**
per-session backend connection (`pkg/vmcp/session/internal/backend`) stays
open for the session's lifetime, so it can observe a backend's asynchronous
(out-of-band) notifications rather than only mid-call traffic. When a
non-nil `ListChangedSink` is supplied at connection time, the connector:

- Enables `WithContinuousListening()` on streamable-HTTP backends (opens a
  standalone GET stream) — gated **strictly** on a non-nil sink, because some
  backends hang when this stream is opened against them. SSE backends need no
  extra option: their whole session is already one continuous stream.
- Registers an `OnNotification` handler that dispatches
  `notifications/tools/list_changed` (`kind=KindTools`),
  `notifications/resources/list_changed` (`kind=KindResources` — also covers
  resource templates, since MCP 2025-11-25 has no separate wire method for
  template changes), and `notifications/prompts/list_changed`
  (`kind=KindPrompts`) to the sink — `ChangeKind` is a typed constant rather
  than a bare string so a typo is a compile error — and logs
  `notifications/message` received out-of-call (log-only; no relay).

This propagation mechanism only applies to a Legacy (2025-11-25) backend: the
per-session factory (`pkg/vmcp/session/factory.go`) skips the persistent
connection — and therefore the handshake, the sink registration, and the
standalone GET stream above — for any backend whose cached revision is known
Modern (2026-07-28); see [Backend MCP Revision Classification](#backend-mcp-revision-classification)
above for how that revision is resolved and cached. This is correct, not a gap in the skip: Modern removed
`initialize` and `Mcp-Session-Id`, so there is no Legacy-shaped persistent
connection to hold and no standalone GET stream a Modern backend could push
on. Modern's own server-push mechanism is `subscriptions/listen` (see
[Transport Architecture](03-transport-architecture.md)). vMCP **serves** that
method on its client edge (`pkg/vmcp/server/modern_subscriptions.go`), but only
at acknowledgement level: it computes the honored subscription set by
intersecting the client's request against the capabilities `server/discover`
advertises, and since every push-related flag there is deliberately false
(`newModernCapabilities`), the honored set is always empty and no notification is
ever pushed. So `list_changed` **delivery** remains Legacy-only, on both edges —
what the Modern client edge gained is a conformant, explicitly-empty answer
instead of a `-32601` that tore the client's connection down. Real Modern
delivery is tracked in #5743 and requires vMCP to start advertising a push
capability first.

The sink is built once per session, at registration (`pkg/vmcp/server`'s
`buildListChangedSink`), closing over the SDK `ClientSession`, the session ID,
and the caller's identity **and per-request forwarded headers** captured **at
registration time** (a deliberate snapshot, not re-resolved per firing — see
the token-staleness note below). It is threaded through
`MultiSessionFactory.MakeSessionWithID` / `SessionManager.CreateSession` (a
single nilable `ListChangedSink` parameter) down to every backend connector
opened for that session.

`buildListChangedSink` builds **one coalescing worker per `ChangeKind`**
(`KindTools`, `KindResources`, `KindPrompts`) rather than a single shared
worker: a tools notification resyncs only the session's tool store, without
forcing a redundant re-apply (and possible spurious downstream
`list_changed`) of its resources or prompts overlay, and vice versa.

**The sink is non-blocking (runs on the backend receive-loop goroutine).** It
must not do real work inline: the mcpcompat client dispatches notifications
synchronously on its receive loop, so a blocking sink would stall that
backend's notification delivery and let a misbehaving backend amplify one
notification into unbounded work. The sink therefore only hands off to the
matching **per-(session, kind) coalescing worker** (`listChangedResyncWorker`):
`trigger()` sets a dirty flag and, at most, starts **one** worker goroutine —
never one goroutine per notification. At most one resync runs at a time per
(session, kind); notifications that arrive while a resync is in flight
collapse into a single follow-up run, so a notification storm is bounded to
O(1) concurrent work per (session, kind) — up to 3 concurrent resyncs per
session in the worst case, one per kind. Each worker goroutine exits when
idle, so an idle session holds no goroutine.

Each worker's resync body (`runListChangedResync`), off the receive loop:

1. **Liveness guard** — reads the session's metadata via `LookupOwner` and
   returns immediately if it was terminated/expired, so a storm of
   notifications for a dead session drives no work. The read neither refreshes
   the session TTL nor restores the session on this pod (`GetMultiSession`
   would do both), so backend health flaps and `list_changed` notifications
   cannot keep a client-abandoned session alive. A storage error skips the run
   without pruning the session's health-resync registration.
2. **Reconstructs the request context** — starts from a server-lifetime base
   context (`Server.resyncBaseCtx`, cancelled on `Stop` so in-flight backend
   sweeps never outlive the server) and layers on the captured identity
   (`auth.WithIdentity`) and forwarded headers
   (`headerforward.WithForwardedHeaders`). This is **security-critical**: the
   capability cache key and the outbound backend authentication are derived
   from the **context** (not from an explicit identity argument), so without
   this the resync would enumerate backends *unauthenticated* — advertising
   metadata the principal's own credentials would not surface, or wrongly
   dropping credential-gated tools/resources/prompts, while replacing the
   correctly-scoped registration-time set.
3. Calls `core.InvalidateCapabilityCache()`, which purges the **entire**
   per-identity capability cache (`aggregator.CacheInvalidator`), covering all
   capability kinds together (tools, resources, resource templates, prompts
   share one cached `AggregatedCapabilities` per identity). This is coarse (not
   scoped to the one backend that changed): the LRU key combines the caller's
   identity, forwarded headers and backend IDs (see the rate limiter
   discussion above), so per-backend invalidation would need a reverse index
   that is disproportionate here. The coalescing above already
   bounds the purge to at most once per resync burst per kind, and a purge
   only forces the next call per identity to re-sweep — an accepted de-opt /
   follow-up. An identity that cannot be bound has no cache entry: it
   bypasses the cache and is swept fresh on every call, so the purge does not
   affect it. An aggregator that does not implement `CacheInvalidator`
   WARN-logs instead of silently no-opping.
4. Re-derives and **replaces** — not merges — the session's advertised set for
   the notification's kind, from the (now cold) cache: `KindTools` re-derives
   via `serveSessionTools` and replaces the tool store
   (`SessionWithTools.SetSessionTools`); `KindResources` re-derives via
   `coreSessionResources`/`coreSessionResourceTemplates` and replaces BOTH the
   resource store (`SessionWithResources.SetSessionResources`) and the
   resource-template store
   (`SessionWithResourceTemplates.SetSessionResourceTemplates`) — one
   notification method covers both, per MCP 2025-11-25; `KindPrompts`
   re-derives via `coreSessionPrompts` and replaces the prompt store
   (`SessionWithPrompts.SetSessionPrompts`). Replacing (rather than merging)
   means a tool the backend removed disappears rather than lingering from the
   registration-time merge — but see the add-only caveat below for resources
   and prompts.

The go-sdk server auto-emits the corresponding `list_changed` notification
(`notifications/tools/list_changed`, `notifications/resources/list_changed`,
or `notifications/prompts/list_changed`) to the downstream client whenever the
matching `SetSession*` call changes something, now that
`WithToolCapabilities(true)`, `WithResourceCapabilities(true, true)`, and
`WithPromptCapabilities(true)` are all set (`pkg/vmcp/server/serve.go`).

**Identity staleness (B1)**: each worker reuses the identity captured at
registration for its re-aggregation and admission view. If that identity's
upstream tokens are refreshed later (see #5323), the resync's
`core.ListTools`/`ListResources`/`ListPrompts` call authorizes/aggregates
against the (potentially stale) captured tokens, not the live per-request
ones. This only affects the *accuracy of the asynchronous resync's own view*
— every live call still authenticates via the fresh per-request identity
through `enforceSessionBinding`, so staleness here cannot grant a call that
would otherwise be denied.

**Registration-time emission (R1)**: go-sdk's own `AddTool`/`RemoveTools` (and
the resource/prompt equivalents) debounce (10ms) and then broadcast the
corresponding `list_changed` notification to **every** session currently
connected to the shared `*gosdk.Server` — not only the session whose overlay
changed — and a session is eligible for that broadcast from the moment its
transport connects (`Server.bind`), before its own
`initialize`/`notifications/initialized` round-trip completes. go-sdk's own
source documents this as a known upstream gap ("potential spec violation...
when the feature list changes before the session ... is initialized"). This
means every session's registration-time per-session `AddTool`/resource/prompt
calls (`setSessionToolsDirect`/`setSessionResourcesDirect`/
`setSessionResourceTemplatesDirect`/`setSessionPromptsDirect`) now cause a
broadcast to every other already-connected session too. There is no supported
hook to scope or suppress this without patching the vendored SDK, so it is
accepted as a benign nuisance for all three capability kinds: MCP
notifications are inherently a "you may want to refetch" hint, so an extra one
only costs an idempotent list round-trip — it never changes what any given
session's own list actually returns.

**Scope**: additions AND removals propagate for tools. For resources
(including resource templates) and prompts, only **additions** propagate
today: toolhive-core mcpcompat per-session sync for resources/resource
templates/prompts (`syncSessionResources`/`syncSessionResourceTemplates`/
`syncSessionPrompts` in `mcpcompat/server/session.go`) is add-only — unlike
`syncSessionTools`, which also calls `RemoveTools` — so a backend-removed
resource/template/prompt stays registered on the session's go-sdk server
(listed until re-initialize) even though the overlay this PR replaces no
longer contains it. `resyncSessionResources`/`resyncSessionPrompts` still
REPLACE (not merge) their overlay, so once toolhive-core gains removal
reconciliation ([stacklok/toolhive-core#184](https://github.com/stacklok/toolhive-core/issues/184)),
removals start propagating with no change needed on the vMCP side. Advertising
`listChanged: true` stays honest in the meantime — notifications ARE emitted on
change (except that a pure removal which EMPTIES the overlay issues no `Add*`
and therefore triggers no downstream `list_changed`, since go-sdk notifies only
via `Add*`/`RemoveTools`); `listChanged` promises notification, not list
minimization — but until that follow-up lands, a refetch after a pure removal
returns a stale superset for resources/templates/prompts. Cross-pod session
restore (`RestoreSession`) does not thread a sink at all for any kind (no live
`ClientSession` to resync there).

**Implementation**: `pkg/vmcp/session/internal/backend/mcp_session.go`
(`ChangeKind`/`KindTools`/`KindResources`/`KindPrompts`, `ListChangedSink`,
connector wiring), `pkg/vmcp/aggregator/aggregator.go` and
`caching_aggregator.go` (`CacheInvalidator`), `pkg/vmcp/core/core_vmcp.go`
(`InvalidateCapabilityCache`), `pkg/vmcp/server/serve_list_changed.go`
(`listChangedResyncWorker` coalescing, `buildListChangedSink`,
`runListChangedResync`, `resyncSessionTools`, `resyncSessionResources`,
`resyncSessionPrompts`) with `Server.resyncBaseCtx` cancelled on `Stop`.

### Health-driven tools resync (#5786, PR1: passthrough mode)

The propagation above only fires when a connected backend itself emits a
`list_changed` notification. A backend that flips
unhealthy ⇄ healthy, or is added to / removed from the group, emits nothing —
yet the advertised catalog changes, because capability aggregation
health-filters the backend set (`filterHealthyBackends`). Before #5786,
already-connected sessions kept serving the capability set snapshotted at
registration until they reconnected; health transitions were a status-only
signal (logged, reported to the CRD) with no data-path consumer.

The health monitor (`pkg/vmcp/health`) now exposes a change callback:
`Monitor.OnChange(fn ChangeListener)` (also on the `health.Reporter`
interface). It fires when a backend's **advertisability** flips — a transition
across the healthy/degraded ⇄ unhealthy/unknown/unauthenticated partition,
detected at the `statusTracker.RecordSuccess`/`RecordFailure` transition
points, mirroring `filterHealthyBackends`' inclusion rule — and when
`UpdateBackends` adds or removes backends. A previously-untracked backend's
**first result is quiet**: the registry-fallback status the aggregation had
been serving is advertisable in practice, so a first success flips nothing
("this backend exists" is the membership notification's job), and a first —
or any below-threshold — failure is the normal path for a workload still
starting when the registry lists it, so withdrawing it before
`UnhealthyThreshold` genuinely trips would flap every connected session. The
withdrawal is reported at the genuine threshold crossing; the recovery of a
never-successful backend is reported on its first success. Delivery is
**debounced to the monitor's check interval** (leading edge immediate,
further changes in the window coalesced into one trailing delivery carrying a
monotonically increasing generation), so a flapping backend or a
multi-backend partition cannot storm listeners. Listeners run on a dedicated
goroutine, never on a health-check path, and `Monitor.Stop` waits for
in-flight deliveries.

`Serve` subscribes the transport layer
(`pkg/vmcp/server/serve_health_resync.go`): the server keeps a registry of
each live session's **KindTools resync worker** (the same
`listChangedResyncWorker` the backend-notification path builds — identity and
forwarded-header capture, the liveness guard, replace semantics, and the
SDK's automatic downstream `notifications/tools/list_changed` emission are
all shared) and, on each delivery, purges the shared capability cache **once**
and triggers a tools resync for every registered session. The per-run cache
purge is skipped on this path — the cache key already hashes the
health-filtered backend-ID set, so a health flip changes the key by itself,
and per-session purges would defeat cross-session sharing of the freshly
repopulated entry; the backend-notification path keeps its per-run purge,
since there a backend's content changes under an unchanged key. Sessions
register on successful registration (only when health monitoring is enabled —
with no monitor there is no subscriber and nothing would ever trigger or
prune the registry) and deregister on the termination paths the server
observes — including SDK-initiated HTTP DELETE, via a thin
`SessionIdManager` wrapper. Sessions that end without any Terminate call (TTL
expiry, or termination on another replica) are pruned when the session
manager's background cache sweep reclaims them, independent of backend
activity. A session the sweep never sees (evicted from the node-local cache
by LRU pressure first, or the sweep disabled) is pruned lazily when a
triggered resync's liveness guard finds it gone.

**Scope**: passthrough mode, tools only. When the optimizer is enabled the
fan-out is a no-op — the advertised `find_tool`/`call_tool` meta-tools do not
change on a health flip, and rebuilding the optimizer's per-session backing
index for live sessions is the deferred optimizer-mode follow-up (PR2 of
#5786). Resources/resource-templates/prompts re-derivation on health change is
likewise not wired (a recovered backend's resources appear to new sessions,
and to existing sessions on the backend's own `list_changed`). `UpdateBackends`
notifies on membership changes only: a property change to an existing backend
(URL/transport) restarts its health-check goroutine but does not notify —
if the relocated backend serves a different tool set, existing sessions pick
it up via the backend's own `list_changed` or on reconnect, matching the
agreed membership-only scope.

**Embedder-triggered resync**: an embedder that wraps the core with a
per-identity view (for example, one that hides a backend whose credential a
user has lost) has a change that neither a backend `list_changed` nor a health
flip reports. `Server.ResyncTools(match)` lets it trigger the same registered
workers for the sessions whose registration-time identity satisfies `match`
(nil selects all); `Server.ResyncToolsForIdentity(issuer, subject)` selects the
sessions whose identity carries those `iss` and `sub` claims, whatever the
admission route (so every delegated session of that principal matches, for any
client or actor; an empty key or an anonymous session selects nothing).

- **Cache**: it purges the capability cache once per call, like the health
  fan-out, and the purge is global (every identity). It purges nothing when no
  session matches. A session whose worker is already mid-run has its queued
  follow-up purge again, so it cannot serve an entry the in-flight run cached
  from before the change.
- **Reach**: only registered sessions on this replica, so the same
  health-monitoring requirement applies. With monitoring disabled, or in
  optimizer mode, the call returns 0 and logs the reason at debug level. The
  optimizer's per-session index is not rebuilt, a known limitation shared with
  the health fan-out. An embedder running several replicas must call it on each;
  vMCP does not fan it out.
- **Notifications**: a resync replaces the session's tool store without
  comparing sets, so the SDK can send `notifications/tools/list_changed` even
  when the set did not change. There is no rate limit; callers bound their own
  rate.
- **Return value**: an upper bound on sessions resynced, not clients notified.
  The re-derivation uses the registration-time identity, so claims that change
  later (groups, roles) are not seen by it.

**Implementation**: `pkg/vmcp/health/change_notifier.go` (`ChangeListener`,
debounce), `pkg/vmcp/health/monitor.go` (`OnChange`, fire points),
`pkg/vmcp/health/status.go` (advertisability-transition detection),
`pkg/vmcp/server/serve_health_resync.go` (`healthResyncRegistry`,
`resyncSessionsOnBackendHealthChange`), subscription in
`pkg/vmcp/server/serve.go`.

### Mid-call forwarding (elicitation / sampling / progress / logging)

While a backend `tools/call` (or other request) is in flight, the backend may issue **server-initiated** requests and notifications back toward the client: elicitation, sampling, progress, and logging. vMCP forwards these mid-call in both directions through a per-call forwarder that bridges the backend connection to the originating client session, so a backend that needs user input (elicitation) or model completions (sampling), or that emits progress/log notifications, reaches the real client transparently. This is distinct from composite-tool elicitation (which the composer drives during a workflow); the mid-call forwarder handles the general request-scoped case for a single backend call.

**Implementation**: `pkg/vmcp/forwarding.go`, `pkg/vmcp/client/forwarding.go`, `pkg/vmcp/server/serve_handlers.go`

**Elicitation schema subset**: every elicitation vMCP sends to a client, whether forwarded from a backend or issued by a composite tool's elicitation step, must pass `vmcp.ValidateElicitationSchema` first. The `requestedSchema` must be the flat object the MCP specification allows. The root may only carry `type: object`, `properties`, `required`, `title`, `description`, `$schema`, `$comment` and a boolean `additionalProperties`. Each property must be a primitive schema:

- a `string`, with optional `format`, `pattern`, `minLength` and `maxLength`
- a `number` or `integer`, with optional `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum` and `multipleOf`
- a `boolean`
- a single-select enum: a `string` with `enum` (and optional `enumNames`), or with `oneOf` options of `{const, title}`
- a multi-select enum: an `array` with `minItems`/`maxItems` whose `items` is a string `enum` or `anyOf` options of `{const, title}`

Properties may also carry `title`, `description`, `default`, `examples`, `deprecated` and `$comment`. None of these keywords holds a schema or a reference. Any other keyword is refused, including `$ref`, `$defs`, `allOf`/`anyOf`/`oneOf` outside the enum forms above, nested objects, and non-string arrays. The schema may be at most 100 KiB, and its `pattern` values at most 1 KiB combined, because the go-sdk compiles each pattern when it checks an answer and a counted repetition such as `{999}` compiles to a large program. The go-sdk validates an accepted answer against the schema with google/jsonschema-go, which recurses without bound on a schema that refers to itself and overflows the stack, a fatal error that would kill vMCP. A backend whose request breaks these rules gets a JSON-RPC InvalidParams (-32602) error for its `elicitation/create`, as the go-sdk returns for a schema it rejects, and vMCP logs a WARN naming the backend and the cause. A composite elicitation step that breaks them fails the step, and the composite tool configuration is rejected when it is loaded: the subset check runs before the general JSON Schema check, so such a schema never reaches the JSON Schema library. Only elicitation steps are held to the subset; other step types ignore a `schema` field.

**Known limitation (Modern clients)**: everything in this section describes a
**Legacy (2025-11-25) client session**. For Modern (2026-07-28) clients there
is no session and no server-initiated request channel, so none of this
forwarding applies — see
[Limitation: elicitation and sampling are unavailable to Modern clients](#limitation-elicitation-and-sampling-are-unavailable-to-modern-clients)
for what a Modern caller gets instead.

**Known limitation (logging level)**: forwarded backend logging is not yet filtered to the downstream client's requested level. On Legacy, vMCP requests debug-level logging from the backend (`logging/setLevel`) so it emits `notifications/message`, and every such notification is forwarded — the downstream client's own `logging/setLevel` preference is not applied to the relayed stream. The same is true on Modern (2026-07-28), where the RPC is removed and the level rides per-request in `_meta["io.modelcontextprotocol/logLevel"]`: vMCP strips that reserved per-hop key from the downstream request and overlays its own (`debug`, when forwarding is bound) on the backend hop, so a Modern client's per-request level preference is likewise not honored — the relay runs at debug either way.

**Known limitation (advertised-but-no-stream elicitation fails fast)**: a client
that advertised the `elicitation` capability but holds **no open standalone SSE
stream** passes go-sdk's capability gate, yet the elicitation cannot be
delivered — under the shim's `JSONResponse` transport the go-sdk routes
server→client requests to the standalone stream, and a missing stream rejects
the write ("rejected by transport: stream not connected or already closed").
The mid-call `tools/call` therefore fails fast with a tool error instead of
hanging to the deadline (pinned by
`TestForwarding_Elicitation_AdvertisedButNoStream_FastFails` in
`pkg/vmcp/server`). A cleaner pre-dispatch refusal awaits an upstream mcpcompat
accessor for stream presence (#5975).

**Known limitation (cross-pod origination needs session affinity)**: a
server→client request can only be delivered by the replica currently holding
the client's standalone SSE stream. If the `tools/call` executes on replica A
but the client's GET stream is pinned to replica B, an elicitation or sampling
request originated from A cannot reach the client — the shim loads the go-sdk
session bound to *its* pod and has no cross-replica delivery channel for
request/response (only notifications rehydrate cross-replica). Multi-replica
deployments that rely on mid-call elicitation/sampling therefore need **session
affinity** at the load balancer pinning the standalone stream and the tool
calls to the same replica. The durable fix is the 2026-07-28 revision itself:
it replaces server-initiated requests with client-polled MRTR, which has no
stream-locality requirement — so this constraint is documented rather than
engineered around (#5975, #5743).

**Known limitation (resource-template authorization)**: a resource template is advertised on the template-string entity (e.g. `file:///logs/{date}.txt`), but a concrete read is admission-checked on the **expanded** URI (e.g. `file:///logs/2025-01-01.txt`). Operators should therefore author resource authorization policies against concrete URI patterns, not the template string.

## Two-Boundary Authentication

vMCP uses separate authentication for incoming clients and outgoing backend calls:

```mermaid
graph LR
    subgraph "Boundary 1: Incoming"
        Client[Client] -->|JWT| vMCP[vMCP]
    end

    subgraph "Boundary 2: Outgoing"
        vMCP -->|Exchanged Token| Backend[Backend]
    end

    style Client fill:#e3f2fd
    style vMCP fill:#90caf9
    style Backend fill:#ffb74d
```

### Incoming Authentication

Validates clients connecting to vMCP using OIDC token validation or anonymous access.

Behind an identity-aware proxy (Cloudflare Access, Google IAP, Pomerium), `incomingAuth.oidc.tokenHeader` (on a VirtualMCPServer, `oidcConfigRef.tokenHeader`) names the header the proxy forwards its signed JWT in, and vMCP validates that JWT instead of asking the client for a second OAuth sign-in. With it set, `Authorization` is ignored, a missing header gets 401 `invalid_request`, `/.well-known/oauth-protected-resource` is not served (404), and the 401 challenge carries neither `realm` nor `resource_metadata`. vMCP refuses at startup to list that header in `passthroughHeaders`, since it carries the caller's credential, to combine it with token introspection, and to combine it with the embedded auth server, whose clients send tokens in `Authorization`; the operator applies the same checks when it reconciles a VirtualMCPServer and reports a failure as `AuthConfigured=False`. A request that sends the header more than once gets 401 `invalid_request`. MCPServer and MCPRemoteProxy reject `oidcConfigRef.tokenHeader` for now. Cloudflare Access service-token JWTs, which have an empty `sub`, get 401. See [Reading tokens from a proxy header](../middleware.md#1-authentication-middleware).

### Outgoing Authentication

Authenticates vMCP to backend MCP servers using:
- **Token exchange** - RFC 8693 exchange of client token for backend-specific token
- **Entra on-behalf-of (OBO)** - Microsoft Entra exchange of the signed-in user's token for a backend-scoped token issued for that user (`pkg/vmcp/auth/strategies/obo.go`)
- **Header injection** - Static API key or header injection
- **Unauthenticated** - For internal/trusted backends

The OBO strategy uses the same Entra exchanger and token cache as the proxy
middleware (`pkg/auth/obo/entra`, `pkg/auth/obo/cache`), built by the shared
`obo.NewCachedExchanger`. vMCP keeps one cached exchanger per (token URL,
client ID, cache skew); when that client's secret is rotated, the exchanger
built with the new secret replaces the old one, and the old one's cached
tokens are dropped with it. An `audience` is a resource identifier and is
sent to Entra as `<audience>/.default`; explicit scopes win over it. Behind
an embedded auth server, an omitted `subjectTokenProviderName` defaults to
the auth server's upstream (`authtypes.DefaultSubjectProviderName`), and is
rejected with `ErrAmbiguousSubjectProvider` when there is more than one
upstream. Health-check probes carry no user and skip the exchange. A conditional-access
or claims challenge fails the backend request and, when audit is enabled,
writes an `obo_token_exchange` audit event (see `docs/middleware.md`). The
error returned to the MCP client names
at most the failure class (denied, invalid grant, or transient); a rejected
client credential reads as a plain "token exchange failed", since it is the
operator's problem. Entra's error code and description go to the vMCP log
instead. OBO works for inline `outgoingAuth`
backends, where the operator mounts each config's client secret under
`TOOLHIVE_OBO_CLIENT_SECRET_<CONFIG_NAME>_<HASH8>` (a short hash of the
config name keeps names such as `my-cfg` and `my.cfg` distinct), and for discovered backends
(MCPServer, MCPRemoteProxy, and MCPServerEntry in the group), where the
converter reads the client secret from the referenced Secret.

Exchanged tokens are cached to avoid repeated exchange calls.

**SSE backends are pinned to their own origin.** A legacy `sse` backend names,
in its first `endpoint` event, the URL that vMCP POSTs client messages to.
vMCP sends those POSTs only when that URL has the same scheme, host and port as
the backend's configured URL (case-insensitive, default ports filled in). Any
other request is refused before outgoing auth, identity or forwarded headers
are added (`pkg/vmcp/internal/originpin`). Hosts are compared as written, not
resolved, so a backend configured as `http://127.0.0.1:8080/sse` that
advertises `http://localhost:8080/messages` is refused. Such a backend fails
initialization and is left out of sessions, and vMCP logs a `WARN` naming the
backend and the refused host. To fix it, set the backend URL to the host the
server advertises. ToolHive's own proxies advertise the host vMCP connected
to, so backends behind them are unaffected. Streamable-HTTP backends are
unchanged: every request goes to the configured URL, and redirects follow
`networking.SameHostRedirectPolicy()`.

`config.OutgoingAuthConfig.ApplyToBackend` picks each backend's strategy, and
startup discovery and the Kubernetes backend watcher both call it. With
`source: inline` it uses `backends.<name>`, then `default`. With
`source: discovered` an explicit `backends.<name>` strategy wins over the auth
the backend's workload references, so an administrator can narrow the
credential a backend receives. The workload's auth applies otherwise, then
`default`. The operator writes a CRD entry of `type: discovered` as the marker
strategy `discovered` (`authtypes.StrategyTypeDiscovered`), which keeps the
workload's auth and resolves to `unauthenticated` when the workload references
none. The marker is accepted only per backend in discovered mode and is never
dispatched as a strategy.

**Implementation**: `pkg/vmcp/auth/`, `pkg/auth/obo/`

#### Delegated upstream authentication

On `AdmissionRouteDelegated`, `upstream_inject` reads the configured provider's
access token for the resolved user through a `UserCredentialReader` supplied by
the embedder. `token_exchange`, `aws_sts`, and `obo` do the same when a subject
provider is named; `xaa` reads the configured provider's ID token instead. If
the reader is absent or the lookup fails, the backend request fails closed
without falling back to session-loaded credentials. Interactive and unspecified
routes are unchanged. See [delegated strategy behavior](17-token-exchange-delegation.md#delegated-upstream-credentials-in-vmcp)
and [embedder wiring](vmcp-library.md#delegated-upstream-credentials).
Embedders that verify third-party access tokens themselves can use
[direct admission](17-token-exchange-delegation.md#direct-admission-for-embedders)
instead.

### Upstream Callback Routes

With multiple upstream providers, each provider returns the browser to the
callback route its redirect URI points at on the embedded authorization server:
`/oauth/callback` by default (`{resourceUrl}/oauth/callback`), or
`/oauth/callback/{name}` when `redirectUri` names that route. The callback
completes a leg only when the response arrives on the route of the provider the
leg was sent to, and refuses a response whose RFC 9207 `iss` names another
provider, unless both providers redeem codes at the same token endpoint. It
requires `iss` from a provider that advertises it or has
`oauth2Config.issuer` set. Providers that share a route and do not promise
`iss` cannot be told apart, so the auth server logs a WARN at startup naming
each such provider and the redirect URI to register instead. Give those
providers (an OAuth 2.0 provider without `issuer`, such as GitHub) a route of
their own. A later release will refuse such layouts and default every provider
after the first to its own route. A per-provider route followed by a slash (with
two or more providers), or an OAuth 2.0 `issuer` that is not a valid URL or has a query or fragment, is a terminal
`AuthServerConfigInvalid` condition naming the provider, with Ready=False; the
existing Deployment keeps running on the previous config. See
[Callback routes](11-auth-server-storage.md#callback-routes).

### Per-User Upstream Filtering

When vMCP runs its embedded authorization server with multiple upstream providers
(e.g. a corporate IdP followed by Jira, Slack, and Salesforce OAuth), every user
would otherwise be forced through every upstream — a user without a Salesforce
account cannot complete that leg, and the whole authorization fails even though
the preceding identity chain was valid.

`AuthServerUpstreamFilter` on `VirtualMCPServerSpec` narrows the chain per
request based on a group claim resolved from the first upstream. The filter
runs exactly once per authorization, on the first upstream's callback, and may
only narrow the chain — it cannot reorder it, add unknown providers, or remove
the mandatory first provider.

```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: VirtualMCPServer
metadata:
  name: mcphub
spec:
  authServerConfig:
    issuer: https://mcphub.example.com
    upstreamProviders:
      - name: okta        # mandatory first upstream — always walked
        type: oidc
        # ...
      - name: jira
        type: oauth2
      - name: slack
        type: oauth2
      - name: salesforce
        type: oauth2

  authServerUpstreamFilter:
    claim: groups          # top-level claim on the first upstream's token
    rules:
      - groups: [engineering]
        upstreamProviders: [jira, slack]
      - groups: [sales]
        upstreamProviders: [salesforce, slack]
    defaultUpstreams: []   # principals matching no rule walk okta only
```

Semantics:

- The claim is read from the identity the first upstream resolves: an OIDC
  upstream fills it from the validated ID token, a pure OAuth2 upstream from
  the userinfo response. Groups carried only in an access token never reach
  it. Before enabling the filter, configure the first upstream to include the
  claim in its ID token or userinfo response, and request any required scopes.
- A principal matches a rule when any of its group values appears in the
  rule's `groups` list (OR within a rule).
- Multiple matching rules combine by union: a principal in both `engineering`
  and `sales` walks `jira`, `slack`, and `salesforce` (dedup, configured
  order preserved).
- A valid empty claim or an unmatched claim falls back to `defaultUpstreams`
  (just the first upstream when empty).
- A missing, nil, non-array, or mixed-type claim fails the authorization —
  the filter is security-relevant and fail-closed.
- Nested claim paths (e.g. Keycloak's `realm_access.roles`) are not
  supported; the identity provider must flatten them into a top-level string
  array.

This controls which OAuth credentials vMCP acquires during login. It does not
authorise backends or tools — Cedar remains the authorization boundary.

**Implementation**: `pkg/authserver/upstreamfilter/`,
`pkg/authserver/server/handlers.UpstreamFilter`.

### Optional Upstreams at Startup

By default every upstream must be constructed while the vMCP starts, and an
OIDC upstream performs discovery during construction. One unreachable issuer
therefore fails startup for the whole vMCP, even when the upstream filter
sends only a few users through it.

An upstream can opt out with `required: false` in the auth server run config
(`authserver-config.yaml`). Only an `oidc` upstream with a pre-provisioned
`client_id` may do this; the first upstream, which leads every authorization
chain, an `oauth2` upstream (which contacts nothing at construction), and an
upstream using `dcr_config` stay required. For an optional upstream:

- Startup makes one construction attempt per optional upstream, bounded to
  10 seconds each. If it fails, the vMCP logs a warning naming the upstream
  and starts without it.
- The upstream keeps its place in the chain behind a placeholder that refuses
  every call, so no authorization can complete through it. Discovery is
  retried in the background, first after 5 seconds and then with exponential
  backoff up to 5 minutes (with jitter), until it succeeds or the vMCP shuts
  down; the provider is then swapped in without a restart. A failure that
  persists is logged as a warning at most every 5 minutes, and recovery is
  logged once at info level.
- A user whose chain reaches the upstream while it is unavailable is
  redirected back to the client with `error=temporarily_unavailable` and an
  `error_description` naming the upstream. The same applies when the
  upstream's callback reaches a replica that has not resolved the upstream
  yet, although another replica already sent the user there. Tokens already collected for the
  earlier upstreams of that session are kept, as on any other failure to
  start a later leg. Users whose filter excludes the upstream are unaffected.
- `/readyz` does not consult the auth server, so the pod stays ready.
- The vMCP reports a runtime condition `UpstreamDiscoveryFailed`: `True` with
  the names of the unavailable upstreams while any is being retried, `False`
  once all optional upstreams are available. Without optional upstreams the
  condition is not reported, and the operator removes it from the
  VirtualMCPServer status. Each replica retries its upstreams on its own, so
  the condition shows the state of whichever replica reported last; while
  the replicas disagree it can change between reports.

What a partly completed chain means for the session is out of scope here; see
the multi-upstream degradation work in #5162.

**Implementation**: `pkg/authserver/optional_upstream.go`,
`pkg/vmcp/server/status_reporting.go`.

## Request Flow

```mermaid
sequenceDiagram
    participant Client
    participant Server as vMCP Server
    participant Router
    participant Backend

    Client->>Server: tools/call (tool_name)
    Server->>Server: Validate client auth
    Server->>Router: Route tool_name
    Router->>Server: BackendTarget
    Server->>Server: Apply outgoing auth
    Server->>Backend: tools/call (original_name)
    Backend->>Server: Tool result
    Server->>Client: Tool result
```

**Key insight**: If a tool was renamed during conflict resolution (e.g., `github_create_issue`), vMCP translates it back to the original name (`create_issue`) when calling the backend.

## Request Processing Pipeline

vMCP uses a middleware chain to process incoming requests. The chain is configured in `pkg/vmcp/server/server.go`.

### Middleware Execution Order

Middleware is applied by wrapping handlers, so execution order is outer-to-inner:

| Order | Middleware | Required | Purpose |
|-------|------------|----------|---------|
| 1 | Recovery | Always | Catches panics, returns HTTP 500 |
| 2 | WriteTimeout | Always | Clears the server `WriteTimeout` for qualifying SSE connections |
| 3 | Header Validation | Always | Rejects GETs without `Accept: text/event-stream` before they reach the MCP handler |
| 4 | Audit | Optional | Logs every request outcome, including 401s from the auth middleware it wraps; identity and parsed MCP data flow back via the `auth.IdentityHolder` / `mcp.ParsedRequestHolder` carriers |
| 5 | Authentication (+ MCP parsing) | Optional | Validates incoming credentials (OIDC/local/anonymous); MCP parsing is composed inside so downstream layers see `ParsedMCPRequest` |
| 6 | Discovery | Always | Aggregates backend capabilities per session |
| 7 | Annotation Enrichment | Optional | Injects tool annotations into context for annotation-aware authz (only when Authorization is configured) |
| 8 | Authorization | Optional | Evaluates Cedar policies after discovery and annotation enrichment |
| 9 | Backend Enrichment | Optional | Adds backend name to audit context (only when Audit is configured) |
| 10 | MCP Parsing | Always | Validates every MCP POST regardless of `Content-Type`, including when auth is nil; publishes calls and notifications for downstream controls. A second application skips already-parsed requests. |
| 11 | Telemetry | Optional | OpenTelemetry instrumentation |
| 12 | Loopback Host guard | Always | DNS-rebinding protection: on a connection that arrived over loopback, rejects a non-loopback `Host` header with 403 before classification, so Legacy and Modern requests are held to the same rule. Mirrors go-sdk's localhost protection, which covers only Legacy requests that reach `StreamableHTTPHandler`; Modern requests (`dispatchModern`) and cross-replica Legacy sessions rehydrated by toolhive-core's `mcpcompat` did not pass through it, and the guard covers all of them. mcpcompat also runs session cleanup for a Legacy DELETE around go-sdk's Host check, so without the guard a DELETE with a forged `Host` and a known session ID could end that session even though go-sdk answered 403; the guard runs first and stops this. Only the MCP route is guarded: `/health`, `/ping`, `/readyz`, `/status`, `/api/backends/health`, `/metrics`, `/.well-known/` and the embedded auth server routes are deliberately left unguarded because they are unauthenticated by design and expose only operational metadata. Connections on a non-loopback local address (e.g. a pod IP) are unaffected; a loopback hop that preserves a non-loopback `Host` must rewrite it. See `pkg/vmcp/server/loopback_host_guard.go`. |
| 13 | Call binding | Always | Before Modern/Legacy classification, so it covers both. Refuses a request whose access token carries an `authorization_details` entry of type `https://toolhive.dev/mcp_tool_call` unless the request is the one `tools/call` the entry names, once, the one list call a list-call entry names (answered with only that backend's items), or a message the token may send without starting a call. Runs whether or not Authorization is configured and can only refuse or narrow. See "Call-bound access tokens" below. |
| 14 | Instructions | Optional | Sets the `instructions` of successful `initialize` and `server/discover` results to the configured value, combined with any instructions vMCP produces, and with those of the backends when `forward` is set, by the configured mode (`config.instructions`, or `spec.instructions` on a VirtualMCPServer). See [Instructions of the backends](#instructions-of-the-backends). Wraps classification, so it covers the SDK's results and the Modern dispatcher's `server/discover` alike. See [Instructions Middleware](../middleware.md#13-instructions-middleware). |
| 15 | Session ownership | Always | After Modern/Legacy classification (Legacy only), rejects any request carrying the `Mcp-Session-Id` of a session the authenticated caller does not own with a non-disclosing plain-text 404, before the Streamable HTTP transport routes it. See "Session Ownership" below. |
| 16 | Pre-dispatch authorization gate | Optional | Innermost: runs inside the Streamable HTTP transport after the session-ownership check (row 15) and before the transport's session-existence validation and SDK dispatch, so a foreign or unknown session gets 404 before any Cedar 403 (only the loopback Host guard, row 12, and a call-binding refusal, row 13, come first). Rejects a Cedar-denied `tools/call` / `resources/read` / `prompts/get` with HTTP 403 + JSON-RPC code 403, reusing the core admission decision. Installed only when Authorization is configured. See "Authorization Enforcement" below. |

> On the New/Serve path, authorization is enforced by the **core admission seam**, not by rows 6–8 as standalone HTTP middleware; row 16 is the transport-level projection of that decision. See [Authorization Enforcement](#authorization-enforcement-core-admission-seam--pre-dispatch-gate).

Every MCP POST passes shared envelope validation before Modern dispatch or the
Legacy SDK, with or without authentication. Malformed, ambiguous, mixed
request/response, and batch bodies are rejected rather than forwarded without a
policy input. A leading UTF-8 BOM is removed from the forwarded body so webhook
consumers see the same JSON as the parser; `Content-Type` is not relabeled. The
Legacy SDK may still reject otherwise valid non-JSON media types with HTTP 415.

### Session Ownership

vMCP stores the session owner's binding at creation under
`vmcp.identity.binding`, using the format shared with `pkg/auth/sessionbinding`.
Interactive and unspecified routes, including sessionless grants without the
delegated-access marker (RFC 8693 token exchange and unmarked JWT-bearer), keep the
two-field `iss + "\x00" + sub` binding. Delegated sessions
(`AdmissionRouteDelegated`) bind to the issuer (`iss`), user (`sub`), `delegated`
route tag, `client_id`, and the current actor (`act.iss`, `act.sub`) when present.
The binding excludes `jti`, `exp`, and `authorization_details`, so a renewed token
can reuse the session if its full binding matches. Delegated callers cannot use
interactive or unspecified sessions, and those callers cannot use delegated
sessions, even for the same user. See the [admission route rules](17-token-exchange-delegation.md#delegated-access-marker)
for the validator configuration this isolation requires.

A token on an unrecognised route cannot create or use a session. Delegated tokens
must have a nonempty string `client_id` without NUL bytes. An absent `act` is
allowed; a present `act` must have nonempty `iss` and `sub` strings without NUL
bytes. A malformed `act`, including a malformed nested actor, or an explicit
`act: null` prevents session creation and reuse.
`makeSession` rejects an invalid binding before dialing any backends.

`sessionOwnershipMiddleware` (`pkg/vmcp/server/session_ownership.go`) checks the
binding on **every Legacy request** that carries `Mcp-Session-Id`, after
authentication and before the Streamable HTTP transport routes the request: the
standalone GET stream, DELETE, list methods, calls, client responses and
notifications. The check also precedes cross-replica rehydration. Legacy
initialize requests without a session ID pass through; Modern (2026-07-28)
requests are dispatched by `classifyingHandler` before this middleware and never
reach it.

- The owner is read from the session store (`Manager.LookupOwner`) without
  restoring the session or refreshing its TTL, so with Redis-backed storage the
  check holds on a replica that did not create the session, before it is
  rehydrated there, and a rejected caller cannot keep the session alive.
- The caller must match the full stored binding via `sessionbinding.Validate`,
  the check shared with the other proxies. A session created without an identity
  (authentication disabled) matches only a caller without an identity. A non-nil
  identity without valid `iss` and `sub` claims never matches, even a session
  bound to the unauthenticated sentinel.
- The owner is persisted before the client learns the session ID: the SDK shim
  runs `OnRegisterSession` (and so `CreateSession`) synchronously inside the
  initialize dispatch. A record without an owner is a session still being
  created or whose creation failed, and is rejected.
- Missing, unowned (still being created), foreign and ambiguous-carrier
  requests all get the same plain-text 404 `Session terminated`, byte for byte.
  Unlike the direct proxies' JSON-RPC 404, it has no JSON-RPC body: go-sdk
  clients treat a JSON-RPC error body on a 404 as a per-call rejection and never
  re-initialize, while a plain-text 404 (what the transport returns for an
  unknown session) makes them start a new session.
  A store failure gets 503. A rejected request never terminates or otherwise
  disturbs the owner's session. Rejections of foreign callers are logged at WARN.
- The owner's DELETE first cancels the session's Legacy requests still running
  on the replica that receives it, because the transport closes a session by
  waiting for its open requests. Requests running on other replicas are not
  cancelled.
- Because the check precedes the pre-dispatch authorization gate, a Cedar-denied
  call on a foreign or unknown session ID gets 404 rather than 403. The loopback
  Host guard and call binding run before this check, so their 403 (or call
  binding's 401) comes first.
- The middleware answers 404 for absent sessions before the transport runs, so
  the transport's cleanup of its pod-local session copy no longer happens on that
  path. `Handler` therefore sets the transport's session idle timeout to
  `SessionTTL`: a copy with no POST for that long is released, the stored record is
  left alone, and a returning client is rehydrated if the session is still valid.
  An open standalone GET stream alone does not count as activity, so a client that
  only listens must send a POST (for example a ping) within `SessionTTL` to keep this
  pod's copy; otherwise the stream is closed, and a reconnecting GET is rehydrated if
  the stored record is still valid and answered 404 if not.
- `enforceSessionBinding` still re-checks the binding inside the call handlers,
  for embedders that mount the MCP server without this middleware.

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

### Discovery Middleware

Discovery (`pkg/vmcp/aggregator/discoverer.go`) is central to vMCP's multi-tenant design:

- **Initialize requests** (no session ID): Discovers capabilities from all backends in the MCPGroup, stores routing table in session
- **Subsequent requests** (with session ID): Retrieves cached capabilities from session

This lazy per-session discovery ensures:
- Deterministic behavior within a session
- Support for dynamic backends (Kubernetes)
- No notification spam from redundant capability updates

**Timeouts**: Discovery has a 15-second timeout. Timeout returns HTTP 504, discovery failure returns HTTP 503.

### Backend Enrichment Middleware

When Audit is configured, the Backend Enrichment middleware (`pkg/vmcp/server/backend_enrichment.go`) parses the MCP request to determine which backend will handle it:

| MCP Method | Lookup |
|------------|--------|
| `tools/call` | `name` → `RoutingTable.Tools` |
| `resources/read` | `uri` → `RoutingTable.Resources` |
| `prompts/get` | `name` → `RoutingTable.Prompts` |

This enriches audit events with the backend name for better observability.

### Authentication Composition

`pkg/vmcp/auth/factory/incoming.NewIncomingAuthMiddleware()` returns two separate middlewares:

- `authMw`: Authentication composed with MCP Parsing (parsing runs immediately after auth so downstream layers see `ParsedMCPRequest`).
- `authzMw`: Authorization, returned independently so the server can place it after discovery and annotation enrichment in the chain.

The server wires them around discovery/annotation-enrichment so the effective execution order is:

```
Audit → Authentication → MCP Parsing → Discovery → Annotation Enrichment → Authorization → Next Handler
```

**Implementation**: `pkg/vmcp/server/server.go`, `pkg/vmcp/aggregator/discoverer.go`, `pkg/vmcp/auth/factory/`

### Authorization Enforcement (core admission seam + pre-dispatch gate)

On the New/Serve path, authorization is enforced by the **core admission seam**
(`pkg/vmcp/core`), not by HTTP middleware. The seam applies one Cedar decision to both
the list side (`ListTools`/`ListResources`/`ListPrompts` filter the advertised set) and
the call side (`CallTool`/`ReadResource`/`GetPrompt` deny before dispatch), closing the
"list says yes / call says no" gap.

For tool decisions, admission carries the advertised capability's trusted logical
`BackendID` into Cedar. The request's `Tool` entity remains a child of the vMCP's
`MCP` entity and also becomes a child of `Backend::<BackendID>`. Direct
`resource in Backend::"..."` policies evaluate from that parent UID without a
Backend entity in the request map; `entities_json` is needed only when the Backend
has attributes or participates in a transitive hierarchy. Tool names and arguments
are never used to infer backend membership.

Composite tools have no single origin and therefore no Backend parent. Neither a
backend-scoped `permit` nor a backend-scoped `forbid` matches them. A composite
authorized by another policy may still invoke steps on a backend named by such a
`forbid`, because workflow steps route internally rather than entering admission as
separate top-level tool calls. Policies that restrict backends must encode the
allowed backends in `permit` conditions and authorize composite Tool entities
separately.

Because the SDK maps a call-side deny to a tool result, a raw denied `tools/call` would
otherwise return **HTTP 200** (either the SDK's `-32602 "not found"` for a list-filtered
tool, or a `200 + IsError` tool result for an argument-gated deny). To make a denial a
first-class wire rejection, Serve installs a **pre-dispatch authorization gate**
(`pkg/vmcp/server/call_gate.go`) on the Streamable HTTP transport, but only when Cedar
policies are configured:

- The gate re-runs the core admission decision for `tools/call`, `resources/read`, and
  `prompts/get` via `core.CheckToolCall` / `CheckResourceRead` / `CheckPromptGet` — the
  same helpers the call path uses, so a pre-check and the call can never drift. A
  resource URI not in canonical form is denied here, before any policy runs. Non-gated
  methods (e.g. `initialize`, `tools/list`) are admitted untouched.
- A denial is rejected as **HTTP 403 + JSON-RPC error code 403** (`pkg/mcp.JSONRPCCodeDenied`)
  with a kind-only message (`"call denied by authorization policy"`,
  `"read denied by authorization policy"`, `"prompt denied by authorization policy"`) —
  identical to the single-server `thv run` authorization response. The message never
  names the capability or reveals advertised-vs-nonexistent, so a denial is not an
  **enumeration oracle**: a filtered tool, an argument-gated deny, and a nonexistent tool
  under a default-deny policy all converge on the same 403.
- The gate runs **before the transport's session-existence validation**: a denial is
  determinable from the caller's own identity without session state. Session *ownership*
  is checked earlier still (see [Session Ownership](#session-ownership)), so a denied
  call on a foreign or unknown session ID gets 404 before any 403 from the gate. Only the
  loopback Host guard and a call-binding refusal (see
  [Call-bound access tokens](#call-bound-access-tokens)) come before it.
- It sits **inside the audit middleware**, so a denied call is audited with outcome
  `denied` (403 → `OutcomeDenied`). The gate also marks the request's
  `mcp.AuthzDenialMarker` with reason `policy_denied`, as the Modern dispatcher's gate
  does, so the event carries `metadata.extra.denial_reason: policy_denied` and an
  auditor with an actor resolver records the denial as a refusal rather than a backend
  answer.
- An authorizer error fails **closed** (treated as a denial); a non-authorization
  (infrastructure) error admits, so the call path surfaces it through existing mapping —
  the gate never converts a plumbing fault into a 403.
- **One decode per `tools/call`**: dispatch (`coreToolHandler`) prefers the transport
  parse (`pkg/mcp`) the gate authorized on — via `gateParsedArgs`, keyed on matching
  method + tool — so the gated decision, the enforced call-path decision, and the
  forwarded backend arguments all derive from a single decoded map. Where no matching
  parse exists (batch, embedders bypassing the transport, method/tool mismatch), dispatch
  falls back to the SDK decode and makes a single decision on that single map, so no path
  can produce an allow-then-deny split between gate and call.
- **Code mode carve-out**: `execute_tool_script` is not in the admission seam (the feature
  flag is the grant, and each inner tool call the script makes is re-authorized by its real
  name), so the codemode decorator's `CheckToolCall` admits it while delegating every other
  name to the inner core. A backend that advertised a tool named `execute_tool_script`
  would be silently shadowed by the virtual tool and skip its own Cedar admission, so the
  decorator fails **loud** (`ErrReservedToolName`) on that collision — `ListTools`,
  `LookupTool`, and the `CallTool` script-binding path all refuse to serve rather than mask it,
  and `LookupBackendCapabilities` refuses that backend's `tools/list`, while its other lists
  are still answered.

The `Call*` methods keep their internal admission checks as defense-in-depth for other
embedders and misconfigured gates.

**Implementation**: `pkg/vmcp/core/core_checks.go`, `pkg/vmcp/server/call_gate.go`,
`pkg/vmcp/server/serve_handlers.go`, `pkg/vmcp/codemode/decorator.go`, `pkg/mcp/errors.go`

### Call-bound access tokens

An authorization server can narrow an access token to one MCP call with an RFC 9396
`authorization_details` entry of type `https://toolhive.dev/mcp_tool_call`
(`pkg/mcp/toolcalldetails`). A tool-call entry names the backend (`server`), the
tool as the client sends it in `params.name` (`tool`), the argument hash
(`arguments_sha256`) and the operation (`operation_id`); a list-call entry names the
backend and a list method (`method`). The vMCP enforces such a
token in an HTTP middleware (`pkg/vmcp/server/call_binding.go`) that runs after
authentication and parsing and before classification, so it covers Legacy and Modern
requests and runs before session ownership, the pre-dispatch gate and Cedar. It runs
whether or not Authorization is configured, and it can only refuse a request or
narrow a list-call answer. A request it
refuses gets its 401 or 403 whatever session it names, or a 503 when it cannot check
the request, or, for a list call, a 500 when the handler's answer holds no list; a
request it passes still gets the ownership 404 on a foreign session. The core repeats the backend check at dispatch
(see below).

Which tokens it checks:

- A token that carries an `mcp_tool_call` entry is enforced, whatever its client.
  Entries of other types are ignored. Two or more `mcp_tool_call` entries are refused
  (`single_entry_required`), and so is a malformed entry or an `authorization_details`
  claim that is not an array of objects with a non-empty string `type`
  (`malformed_entry`), whatever the client. The token must also carry `jti`, `iss`
  and `exp`; an empty `jti` or `iss`, or one holding a NUL, is refused
  (`claims_required`), as `sessionbinding.Format` refuses them.
- The embedder can list clients (`callbinding.Config.Clients`) whose tokens must carry an
  entry. A token's client is its `client_id` claim, or its `azp` claim when
  `client_id` is absent or empty; other claims such as `cid` or `appid` are not read.
  A listed client's token without an entry is refused (`entry_required`). The list is
  empty by default; a token without an entry from an unlisted client is unaffected.
  When the list is set and a token names its client in neither claim, the vMCP logs
  one warning.

What a call-bound token may send to the MCP endpoint while it is valid (a request to
another path that goes through the authenticated MCP chain is refused; `/health`,
`/metrics` and the other separately registered routes do not go through it):

- One `tools/call` that matches its entry: `params.name` equals `tool`; the backend the
  vMCP routes the call to equals `server`; and the argument hash of `params.arguments`
  as received, before any routing or rewrite, equals `arguments_sha256` (absent and
  `null` arguments hash as `{}`; arguments that are not I-JSON are refused). Params
  that cannot be read the one way dispatch reads them are refused (`invalid_params`):
  params that is not one object, a non-string `name`, or a member that a
  lenient decoder would read as `name`, `arguments` or `_meta` without being spelled
  exactly so (another letter case, `_` or `-`, a `\u0000` suffix, `İ`/`ı`). The MCP
  parser already refuses such a member at admission, with 400, JSON-RPC error `-32600`
  and the request id, so the binding's 403 is a second line. A tool whose route has no single backend is refused
  (`tool_not_bindable`): composite tools, code mode's `execute_tool_script`, and every
  tool on an optimizer-enabled instance, whose sessions expose only `find_tool` and
  `call_tool`. The decision follows the route, not a list of names.
- The handshake (`initialize`, `notifications/initialized`), the Modern
  `server/discover` probe and `ping`. Once the token has started its call,
  `initialize` is refused (`token_reused`): a spent token has no call left to open a
  session for.
- `tools/list`, for a tool-call entry. It is read-only and filtered by admission as
  usual, and it does not use up the token. MCP clients list tools around a call, for
  example to read a tool's output schema.
- For a list-call entry, instead of any `tools/call` or `tools/list` above: the list
  method the entry names, answered with all of the items whose backend is the entry's
  `server`, in one response without `nextCursor` (a list request names no server, so
  the binding narrows the answer). The items come from one admission-filtered core
  list, each attributed by its own backend, so another backend's item with the same
  name or URI is never answered; they are rendered as a Modern list renders them and
  replace the items of the response the usual handler gives, after every later
  check. Legacy lists are served from the SDK's per-session store, which offers no
  filter hook, and both revisions cut pages whose cursor names the last unfiltered
  item, so neither the handler's items nor its cursor reach the client. An item
  without a single backend, such as a composite tool, or any tool on an
  optimizer-enabled instance, is never listed. A Legacy session the SDK rehydrated
  answers in `text/event-stream`; the list call is answered in JSON all the same. The
  `server` must be a backend in the caller's view: one the caller is admitted to at
  least one tool, resource, resource template or prompt of. A server that is unknown,
  hidden by authorization, offers the caller nothing, or contributes nothing to the
  view (its discovery fails while another backend's succeeds) gets the same 403
  `server_not_found`, as an unknown tool gets `tool_not_found`: AS-1 signs any
  `server` name, so the answer must not tell whether a backend the caller cannot see
  exists. A backend in the caller's view that
  the core's lists leave out for its health status (unhealthy, unknown or
  unauthenticated, even while it still answers) gets 503; a degraded one stays in the
  lists and is listed. A backend in the caller's view whose list of the method's
  items cannot be listed now also gets 503: the list failed transiently (a Modern
  backend's optional list, which the lists report as empty), or code mode refuses the
  backend's `tools/list` because it advertises `execute_tool_script`. One the caller
  could see only through a list that failed is not known to be in view, so it gets
  403. A [pending](#backends-the-user-has-not-connected) backend answers discovery
  but offers nothing, so with every backend pending and sign-in tools off, a
  per-server list gets 403 `server_not_found`. With sign-in tools on, the sign-in
  tool is the backend's item and the list call returns it.
  While no backend in a non-empty group answers discovery, a list call that
  reaches the check on a capability-cache miss gets 503, whatever its `server`, so the
  outage tells nothing about which backends exist; an empty group has no backend to
  find, so every `server` gets 403. The check and the items come from one aggregation
  when the core offers `core.BackendCapabilitiesLookup`, so they cannot disagree. That
  interface is separate from `core.VMCP`, so a decorator that only embeds `core.VMCP`
  does not promote it; the list call then falls back to the decorator's own
  `LookupBackend` and `List*` answers, from separate aggregations. A list call that
  is answered runs admission over its backend's items only. Every 403
  `server_not_found` and every health 503 runs the same aggregations and, in each,
  admission over every item once, as the lists do (the items of the other backends
  are checked and the results discarded), so its time does not tell an unknown
  `server` from a hidden backend with many items. A list call that
  carries a cursor is refused with `invalid_params`. A `tools/call` or another list
  method is refused with `method_mismatch`. The list call is the token's one call, as a `tools/call` is for
  a tool-call entry: it uses up the token. It is recorded only once its answer is
  ready, and ended at once: of concurrent duplicates, each runs the handler, but only
  the first to record is answered, and the others get `token_reused`.
- GET and DELETE. The session-ownership check then limits them to sessions the
  token's principal owns. Once the token has started its call, they are limited to
  that call's session (`session_mismatch`); a Modern call has none. Neither uses up
  the token.
- On the Legacy session of its tool call, while the call is open and
  younger than the maximum call duration: a `notifications/cancelled` for the call's
  JSON-RPC ID, and any JSON-RPC response (for example an in-band elicitation reply).
  A list call is never open, so it admits neither (`no_open_call`). The vMCP
  does not see which server-to-client requests the SDK is waiting on, so any response
  on that session is accepted. A Modern call has no session, whatever
  `Mcp-Session-Id` it sends, so it admits neither: a Modern client cancels by closing
  the request. These messages are accepted after the token's `exp` too (see **After
  `exp`** below); a fresh token gets `no_open_call`, as it has no call of its own. A
  call is open while its request is, and on Legacy also while its dispatch still
  runs on the replica: go-sdk keeps a Legacy call running after the client closes
  its POST, and a go-sdk client closes the POST before it sends the cancellation,
  so the request returning does not end the call. The dispatch marks itself running
  (`Binding.BeginDispatch`), the request's return defers to it (`Binding.EndCall`),
  and the last dispatch ends the call in the record. A dispatch that starts after
  the call has ended does not reopen it.

Everything else is refused, including list methods a tool-call entry does not allow.
Single use means
one token, one call: a retried `tools/call`, such as the retry after a URL elicitation
(Legacy `-32042`, Modern `input_required`), is a second call and is refused with
`token_reused`. The client needs a fresh call-bound token for the retry.

**After `exp`.** By default `exp` is strict: once a call-bound token expires, every
request with it gets 401, as RFC 7519 section 4.1.4 and RFC 9068 require, even one
that cancels or answers a call still running. `vmcp serve` and the operator keep it
strict, with no setting to change it. A Go embedder can opt in per issuer and client
with `callbinding.Config.ExpiredTokenAdmission`, a list of
`callbinding.ExpiredTokenAdmission{Issuer, ClientID, Grace}` entries:

```go
binding, err := callbinding.New(callbinding.Config{
	ExpiredTokenAdmission: []callbinding.ExpiredTokenAdmission{
		{Issuer: "https://as.example.com", ClientID: "agent-gateway", Grace: 2 * time.Minute},
	},
})
```

An entry matches a token whose `iss` and `client_id` claims equal its `Issuer` and
`ClientID` exactly; `azp` is not read. `client_id` names the client the token was
issued to, not the one presenting it, so on an authorization server that several
clients share, the list limits which tokens get the grace, not which clients can be
issued a call entry; that is for the authorization server's grant policy. Each
`Grace` must be positive and at most the maximum call duration, and no two entries
may name the same issuer and client; `callbinding.New` refuses such a list. When
sender-constrained tokens (DPoP or mTLS) arrive, admission after `exp` is expected to
require the proof as well, switched on in the same list.

For a matching token, `exp` limits only when a call can start. A tool call that
outlives its token keeps its own messages, for the entry's `grace` after `exp`,
while the call is open and younger than the maximum call duration, on the call's
session: a `notifications/cancelled` for the call's ID, a JSON-RPC response such as an
elicitation answer, and a GET or DELETE. The GET lets a client whose stream dropped
receive the call's messages again: the vMCP sends a backend's elicitation on the
session's standalone stream. The DELETE ends the session. Neither starts anything.
Nothing else is accepted after `exp`: no new call, list, handshake or `ping`. A list
call has no messages after `exp`: it is recorded ended, and the entry type is checked
as well, since that end is a second write a shared record may miss. A Modern call has
no session, so it has none either. A stream is checked only when it opens: one opened before `exp`, or
by a GET admitted after it, keeps running after the call ends, until the client or
the session closes it. Once the call has ended or reached the maximum call duration,
a matching token on its session within the grace is answered as before `exp` and
nothing is dispatched: its cancellation and a JSON-RPC response get 202 (a receiver
may ignore a cancellation for a finished request), and a GET or DELETE gets 403
`no_open_call` with a JSON-RPC error. A 401 there would make a go-sdk client fail its
connection over a cancellation that merely raced the call's end.

The token validator refuses an expired JWT before this middleware runs, so the two
share one `callbinding.Binding`, built by `callbinding.New` from the configuration:
the embedder passes it as `ServerConfig.CallBinding` and to the incoming auth factory
(`factory.WithCallBinding`), which gives the OIDC validator
`Binding.TokenValidatorOption`. Without an `ExpiredTokenAdmission` entry, that option
is `auth.WithStrictExpiry`, so `exp` stays strict by construction. With one, it is
`auth.WithExpiredTokenAdmission`: the validator takes a JWT refused for its `exp`
alone, checks it again on everything else (signature, `iss`, `aud`, `nbf`, subject
restriction), requires its `exp` to be less than the maximum call duration in the
past, and asks the binding (`Binding.AdmitExpiredToken`). The binding admits a POST,
GET or DELETE only when the token carries a tool-call entry, its `iss` and `client_id`
match an `ExpiredTokenAdmission` entry and its `exp` is less than that entry's grace
in the past, its key has a call in this replica's record, and the request names that
call's session; it never reads the body. Anything else gets the
validator's usual 401, and opaque tokens never qualify. An admitted identity is marked
(`auth.Identity.AdmittedAfterExpiry`) and gets no upstream tokens: its messages travel
on the open call's backend connection. The middleware checks the list, the grace and the
call again, since the validator and the server are wired separately, admits only the
open call's own messages, answers an ended call's as above, and refuses the rest with
401 `token_expired`;
`core.CallTool` and the pre-dispatch gate refuse a marked identity as a backstop. The
audit event of an admitted request carries `metadata.extra.admitted_after_expiry` and
the entry's `operation_id`. With a list but without the option, every request after
`exp` gets the validator's 401, and the vMCP warns once when a call-bound tool call
starts. With the default in-memory record, a message sent to
another replica after `exp` gets 401, so the window does not widen the single-use
gap; with a shared `Record`, another replica admits it, as it does before `exp`.

**Single use.** The `jti` (keyed with the issuer) is recorded when the call starts, in
a `callbinding.Record`, and stays recorded until `exp` or until the call has run for
the maximum call duration (`callbinding.Config.MaxCallDuration`, 30 minutes by default),
whichever is later, plus a one-minute margin for a record whose clock runs ahead of
the replica's. Once the token has started its call, a `tools/call` or a list
method is refused with `token_reused`, whatever it names, so the client learns it
needs a new token; a tool-call token's `tools/list` stays allowed (see above). A refusal by this middleware does not use
up the token; a later refusal of a `tools/call`, such as the session-ownership 404 or
a Cedar 403, does. A list call that gives the client no list (a JSON-RPC error, a
later refusal, a response that cannot be read, a handler that panics, or a client that
went away before the answer reached it, even when the handler had answered) is not
recorded, so the token stays unused; a call cancelled that way is answered, and
audited, as a 503. The default record is in memory, so it
covers one replica: a replay to another replica is accepted, and the vMCP warns at
startup when sessions are stored in Redis without a shared `Record`. An embedder may
supply another `Record`. When the call returns, the record marks it ended, with a
deadline of its own; if that fails, the replica that ran the call remembers it and
refuses its messages, while other replicas follow the record.

**Dispatch.** The middleware resolves the route on one aggregation and the core
dispatches on another, and a backend can drop out of the view in between, moving the
tool name to another backend. So `core.CallTool` repeats
the check on the view it dispatches from, as it repeats admission: for a call-bound
token it refuses a composite tool and a backend other than the entry's `server`, with
`ErrAuthorizationFailed`, before reaching any backend. It refuses every call from an
identity accepted after its token expired.

**Refusal.** A refusal that describes the token gets HTTP 401 with an `invalid_token`
challenge and an RFC 6750 error body: `token_expired`, `token_reused`,
`malformed_entry`, `single_entry_required` and `claims_required`. The client needs a
new token. The challenge carries the token validator's `realm`, `resource_metadata`
and `scope` (`callbinding.Config.Challenge`, which `pkg/vmcp/cli` fills from the incoming
OIDC configuration). Every other refusal is about the request and gets HTTP 403 with a
JSON-RPC error with code 403 and no `WWW-Authenticate`, as the pre-dispatch gate
answers a Cedar denial: `insufficient_scope` is what MCP clients read as a step-up
hint, and no scope would make these requests acceptable. Both messages end with the
reason, and both carry it as a field for clients to read: a `reason` auth-param on the
challenge and a `reason` member of the body on a 401 (`auth.BearerChallenge.WriteInvalidTokenReason`),
`error.data.reason` on a 403. See [Authorization](../authz.md) for the values. The refusal is audited like a Cedar denial (outcome `denied`), with the reason
in `metadata.extra.denial_reason`, for a stream-opening GET too. Logs carry the `jti`,
the client, the entry's server, tool, method and operation ID, and the reason; never
the token or the arguments. When the record, the route lookup or a list-call token's
list lookup fails for a reason other than authorization, or the list call's server is
not in the current view, the vMCP answers 503 and the token stays unused.

**Implementation**: `pkg/vmcp/server/call_binding.go`,
`pkg/vmcp/server/call_binding_params.go`, `pkg/vmcp/callbinding` (list results:
`list.go`),
`pkg/vmcp/core/core_calls.go`

### Incoming scope authorization in the core

Optional `core.Config.ScopeAuthorization` requires incoming-token scopes for
direct tool calls. `CheckToolCall` and `CallTool` share this decision after Cedar
admission, using the current identity and exact final advertised tool name.
Missing scopes do not hide otherwise permitted tools from discovery. Unmapped
tools retain their existing authorization behavior.

The policy selects one validated claim (`scope` by default), accepts OAuth scope
strings or arrays of individual tokens, and supports explicit transitive scope
implications without prefix inference. Core construction validates and deep-copies
the policy and rejects composite workflows when it is configured. Missing scopes
produce `vmcp.InsufficientScopeError` with the complete operation requirement;
malformed claims and Cedar refusals remain ordinary authorization failures.

This core capability is opt-in. `server.New` projects
`server.Config.ScopeAuthorization` into the core and transport; embedders using
`core.New` and `server.Serve` separately supply the same policy to both. Standalone
YAML and operator deployments enable it through optional
`incomingAuth.scopeAuthorization`; omitting it preserves existing behavior. The
core never forwards backend authentication headers or determines which
authorization server grants new scopes.

The unified configuration embeds the core policy and adds `responseMode` and
`toolResultClients`. Its own `Validate` method checks the complete policy and
response settings; `config.ValidateScopeAuthorization` additionally checks OIDC
authentication, the canonical gateway resource URL, and unsupported execution
paths. Configuration and transport use the same resource URL parser. The CLI
resolves optimizer/embedding flags into the effective configuration before
validation, then `scopeServerConfig` copies the validated policy and response
settings into `server.Config`. Side effects such as starting TEI occur later.
Independent core and transport constructors retain validation and ownership
copies for embedders. Scope challenges use the same explicit
`incomingAuth.oidc.resource` as incoming authentication and protected-resource
metadata; there is no audience fallback. This feature requires a direct bearer
token in `Authorization`; `oidc.tokenHeader` must be unset or `Authorization`
(case insensitive).
Custom proxy token headers are unsupported because the proxy owns sign-in;
configurations without scope authorization retain that mode.

The resource must be the exact externally used identifier, including the public
path behind a reverse proxy. The shared parser rejects decoded `.` and `..` path
segments without rewriting the configured identifier. Root URLs, uppercase hosts,
and explicit default ports remain accepted; syntax validation cannot infer the
external deployment identity or establish client reachability.

The operator exposes the policy at `spec.incomingAuth.scopeAuthorization`. Its
converter deep-copies the policy and resolves an explicitly configured
`oidcConfigRef.resourceUrl` into the runtime OIDC resource. Scope authorization
cannot use the operator's default service URL. Explicit internal URLs are allowed
when intended clients can access them; syntax validation cannot establish
reachability. Admission rejects unsupported combinations and the ignored
`spec.config.incomingAuth.scopeAuthorization` location. Reconciliation validates
the resolved configuration before creating the ConfigMap; an invalid policy or
resource sets `AuthConfigured=False` and returns a terminal specification error.
The existing configuration checksum rolls out policy changes through the normal
deployment path. Optimizer, embedding optimization, enabled code mode, and
composite tools/references are unsupported while scope authorization is enabled.

After a successful aggregation refresh, the observer emits at most one grouped
warning per server instance for configured scope keys absent from the current
aggregated view. Later missing views are logged at DEBUG, bounding WARN volume
across caller-specific cache keys and invalidations. The observer runs inside the
aggregation cache, so cache hits stay quiet. Identity or health filtering can
explain absent tools; known pending backends or failed tool listings suppress the
diagnostic without consuming the warning. It does not alter authorization or
mark the operator resource as failed.

### Scope challenge rendering

The transport owns `ScopeChallengeConfig`, independently of the core scope policy.
It validates the canonical resource URL, authentication/metadata handlers,
response mode, and configured client profiles before allocating transport
resources. Core refusal remains authoritative: changing response encoding never
changes Cedar precedence, the current-request scope decision, or whether a tool
executes.

Legacy tool calls are checked inside session ownership and before SDK dispatch,
where HTTP headers can still be written. Modern calls use the same renderer after
protocol and argument validation. The standard response is HTTP 403 with the full
scope requirement and gateway protected-resource metadata. The forced
`tool-result` mode returns HTTP 200 with an error result and authentication
metadata. Both encodings set the existing denial marker, with no reason, before
the rendering is chosen, so the audit outcome is `denied` with no
`denial_reason`, and an auditor with an actor resolver records the request as a
refusal.

Opt-in `auto` selects tool-result encoding for exact configured client name/version
profiles and HTTP 403 for everything else. Legacy initialization captures bounded
client information through the existing factory decorator before the manager
persists or caches the session. Restoration preserves
those keys, and lookup after ownership neither refreshes the TTL nor restores
backend connections. Modern requests use their per-request client information.
Both configured profiles and runtime hints limit each name and version to 128
Unicode code points; the profile table allows at most 64 distinct pairs.
There is no user/token-keyed profile cache or separate global client map.

Client information is a self-reported formatting hint, never authorization
evidence. The opt-in matcher is a deliberate compatibility exception to the MCP
schema's advice against behavior changes based on client information. Discovery
always annotates mapped tools with their actual OAuth scope requirements, keeping
the descriptors independent of response mode. No backend authentication headers
are translated, and no denied operation is retried automatically. See
[configuration examples](../authz.md#incoming-scope-authorization-for-vmcp) and
[the embedding contract](../authz.md#incoming-scope-challenges-for-vmcp-embedders)
for response modes and client verification requirements. Runtime configuration
adapters activate the same transport API.

## Health Monitoring

vMCP monitors backend health with configurable intervals. Health status (healthy, degraded, unhealthy, unauthenticated, unknown) affects routing decisions and is reported in VirtualMCPServer status.

**Implementation**: `pkg/vmcp/health/`

Backend health is not session health. A client's `initialize` makes the session
factory (`pkg/vmcp/session/factory.go`) open its own connection to each backend,
at most 10 at a time, so a backend that passes the health probe can still stall
session creation while `/health` (process liveness only) and the `Ready`
condition stay green. Two opt-in timeouts bound that fan-out:
`operational.timeouts.backendInit` caps each backend, and
`operational.timeouts.sessionInit` caps the whole fan-out on both create and
restore. Backends that miss the session deadline are left out of that session,
and the factory logs one WARN naming them. Neither timeout covers the capability
aggregation that runs after the backends connect. See
[VirtualMCPServer API](../operator/virtualmcpserver-api.md#health-readiness-and-session-initialization).

## Deployment

vMCP can be deployed in three ways:

- **Kubernetes** - Via the VirtualMCPServer CRD managed by the operator
- **Local CLI (`thv vmcp`)** - Recommended path for local and non-Kubernetes use; built into the main `thv` binary
- **Standalone `vmcp` binary** - Preserved for backwards compatibility and advanced CLI use

**Implementation**:
- Kubernetes: `cmd/thv-operator/controllers/virtualmcpserver_controller.go`
- Local CLI: `cmd/thv/app/vmcp.go`, `pkg/vmcp/cli/`
- Standalone binary: `cmd/vmcp/`

## Local CLI Mode

`thv vmcp` is the recommended way to run a vMCP server outside of Kubernetes. It provides the same aggregation, tool routing, and optimizer capabilities as the Kubernetes-managed VirtualMCPServer, but runs as a local foreground process driven by Cobra CLI flags.

Key features:

- **Zero-config quick mode**: `thv vmcp serve --group <name>` generates an in-memory config from a running ToolHive group — no YAML file required.
- **Config-file workflow**: `thv vmcp init` → `thv vmcp validate` → `thv vmcp serve --config` for reproducible deployments.
- **Optimizer tiers**: optional FTS5 keyword search (Tier 1) and managed TEI semantic search (Tier 2) reduce tool count for MCP clients.
- **Loopback-only binding**: quick mode enforces a loopback-only host via `ServeConfig.validateQuickModeHost` — `localhost`, `127.0.0.1`, `::1`, or any other loopback IP is accepted; non-loopback addresses are rejected.

See [Local vMCP CLI Mode](vmcp-local.md) for the full architecture, optimizer tier table, and TEI container lifecycle documentation.

## Status Reporting

Status reporting enables vMCP runtime to report operational status directly instead of relying on the operator to infer state. Status reporting is optional and pluggable so different environments can consume status (CLI vs Kubernetes) without duplicating discovery logic.

### Why Status Reporting

- **Avoid duplicate backend discovery**: vMCP already discovers backends for capability aggregation; we reuse that data for status instead of having the operator rediscover.
- **Provide authoritative runtime view**: backend availability, phase, and conditions are produced at runtime by the component that actually talks to backends.
- **Enable multiple sinks**: logging for CLI, Kubernetes CRD status for clusters, future file/metrics reporters.

### Key Concepts

- `vmcp.StatusReporter` interface (`pkg/vmcp/status_reporter.go`, aliased as `status.Reporter`); set via `Config.StatusReporter` field: `ReportStatus(ctx, *vmcp.Status)` and `Start(ctx)` returning shutdown func.
- Status model (`pkg/vmcp/types.go`):
  - Phase: Pending, Ready, Degraded, Failed
  - Conditions: `metav1.Condition` (ready, backends discovered, auth configured) using shared constants
  - DiscoveredBackends: backend URL/auth type/health with timestamps
- Kubernetes reporter: writes the runtime-owned `status.runtime` snapshot. The operator is the sole writer of top-level status fields and projects runtime phase, message, backend observations, and runtime conditions into their existing top-level compatibility fields during reconciliation. This ownership boundary prevents the runtime and operator from replacing the same conditions array concurrently.
- CLI reporter: Logging-only reporter (no persistence) logs status updates at Debug level (visible when `--debug` is set).
- Lifecycle hook: server starts the reporter, collects shutdown funcs, and stops them during graceful shutdown.

### Integration in vMCP Runtime

- Server config (`pkg/vmcp/server/server.go`): optional `StatusReporter`; nil disables status reporting.
- Startup: reporter `Start` is invoked; failure is treated as fatal when configured. Shutdown funcs are collected and run on `Stop`.
- Reporting: runtime components call `ReportStatus` as discovery and health change.

### Extensibility

- Additional reporters can be added under `pkg/vmcp/status/` implementing `Reporter` and using shared `vmcp.Status` types.
- Future sinks: file-based reporter for CLI (`thv status`), metrics exporter.

**Implementation**: `pkg/vmcp/status/`

## Related Documentation

- [Core Concepts](02-core-concepts.md) - Virtual MCP Server concept
- [Groups](07-groups.md) - MCPGroup for backend organization
- [Operator Architecture](09-operator-architecture.md) - CRD details
- [Transport Architecture](03-transport-architecture.md) - Transport types used by backends
- [Middleware Architecture](../middleware.md) - Shared middleware system (Authentication, Audit, Telemetry, etc.)
- [Local vMCP CLI Mode](vmcp-local.md) - `thv vmcp` CLI surface, optimizer tiers, and TEI lifecycle
- [vMCP Library Embedding](vmcp-library.md) - Embedding `pkg/vmcp/` in downstream Go projects
- [vMCP Scalability Limits and Constraints](13-vmcp-scalability.md) - Per-pod session cap, TTL mechanics, Redis sizing, and pod restart behaviour
- [Deployment Modes](01-deployment-modes.md) - Where vMCP fits among local and Kubernetes deployment patterns
