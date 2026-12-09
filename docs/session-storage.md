# Redis session storage

**Upgrading to this version resets every Redis-backed session once.** Session
keys are now scoped to each workload, so records written before the upgrade
are never read again. Read [Sessions are reset once](#sessions-are-reset-once)
before you upgrade.

This page covers what a client or operator sees when MCP proxies and
VirtualMCPServers keep their sessions in Redis. For the design, see
[Transport Architecture](arch/03-transport-architecture.md) (session ownership).

## Sessions are reset once

### Who is affected

- Every MCPServer, MCPRemoteProxy and VirtualMCPServer that uses Redis session
  storage, through `spec.sessionStorage` or the operator-wide default Redis
  (`operator.defaultRedis`). This includes workloads that already had their own
  `keyPrefix`, because the workload segment is always added.
- Every RunConfig workload (`thv run --from-config`, a standalone proxy runner)
  that uses Redis without a `key_prefix`, when it restarts on the new binary.

- Sessions with a backend whose session IDs are not lower-case canonical UUIDs,
  behind any Redis-backed proxy, even one with an explicit `key_prefix`. The
  transparent proxy now stores such an ID under a UUID derived from it (see
  [Session IDs](#session-ids)), so the key changes even when the prefix does
  not. The Python MCP SDK, for example, issues 32 hex characters without
  hyphens.

Not affected: workloads with in-memory sessions, RunConfig workloads with an
explicit `key_prefix` whose backends issue canonical UUIDs, and a vMCP started
outside the operator (`vmcp serve`, or any program that embeds the vMCP
library), which keeps its `keyPrefix` as written.

Records under the old keys expire at their normal session TTL. They hold
routing state only, so no data or credentials are lost.

### What clients see, and what fixes it

- **A direct MCP client** gets a 404 on its next request with a pre-upgrade
  session ID. The MCP specification asks clients to start a new session after
  a 404, but SDKs may surface it to the host application as a terminal error
  and leave re-initializing to it, so a client may show a failed call and need
  to reconnect.
- **A client of a VirtualMCPServer in front of reset backends** (Redis-backed
  MCPServers or MCPRemoteProxies) only needs to open a new vMCP session. A vMCP
  session holds one session per backend for its whole life and does not
  re-initialize a backend that starts answering 404, so in an existing vMCP
  session tool calls to those backends keep failing, and the client gets a
  failed call rather than a 404 it could react to. A new vMCP session opens new
  backend sessions and works normally. Restarting the VirtualMCPServer is not
  required, but also helps: a vMCP session restored from Redis after a restart
  initializes each backend again, except that a backend behind the stdio proxy
  refuses the old backend session ID and stays out of that restored session
  until the client opens a new one.
- **A VirtualMCPServer's own sessions** also move to the scoped prefix, so its
  clients get the vMCP's 404 (`Session terminated`) once and must start a new
  session, which also gives them new backend sessions. Shared optimizer
  embeddings, stored under the same prefix, are computed again once and are no
  longer shared between different VirtualMCPServers.

### Upgrade the operator and the proxy runner together

An older operator writes no key prefix for an MCPServer or MCPRemoteProxy
without `spec.sessionStorage.keyPrefix`, or one on the operator-wide default
Redis. A new proxy runner under that operator derives its own prefix,
`thv:proxy:session:{workload:<namespace>:<name>}:`, which resets sessions once.
When the operator is upgraded later, it writes
`thv:proxy:session:{mcpserver:<namespace>:<name>}:` (or `mcpremoteproxy`), and
sessions reset a second time. Upgrade the operator and the proxy runner image in
one step to reset once.

### During the rollout

The operator upgrade changes the RunConfig of every workload that uses Redis
session storage, which rolls those Deployments. While a Deployment rolls, old
replicas use the old prefix and new replicas the new one, so neither reads the
other's records. A client that stays on one replica, such as through the
Service's ClientIP affinity, sees one 404 when it moves to a new replica. A
client without affinity, for example behind an ingress that routes straight to
pod endpoints, can get a 404 on any request that lands on the other generation
until the rollout finishes.

### What stays shared until it restarts or upgrades

- **CLI and standalone proxy runner workloads** compute their prefix at
  startup. A workload that is still running the old binary keeps the old shared
  prefix, and stays exposed to session reuse from other workloads, until it is
  restarted on the new version.
- **An older operator** passes an explicit `keyPrefix` through unchanged, and
  the proxy runner uses an explicit prefix as-is. Workloads that share a
  `keyPrefix` therefore keep sharing sessions until the operator itself is
  upgraded.

### Rolling back

What matters is whether the effective prefix changes, not which binary runs:

- **Rolling back only the proxy runner** under the new operator keeps the
  scoped prefixes: an older runner uses the explicit prefix the operator wrote
  as-is. Sessions survive and stay isolated, except those with a backend whose
  session IDs are not canonical UUIDs: the older runner looks them up under
  the ID as written, so it misses the records the new runner stored, and those
  sessions reset.
- **Rolling back the operator** writes unscoped prefixes again. Its workloads
  share sessions again, and their sessions reset.
- **Rolling back a RunConfig workload without a `key_prefix`** returns it to the
  shared `thv:proxy:session:` default, with the same exposure and another reset.

## Which keys a workload uses

Every workload keeps its session records under its own key prefix. Replicas of
one workload share that prefix, so a session opened on one replica works on the
others. A different workload never finds the session: it answers with the usual
non-disclosing 404 and does not contact any backend.

| Workload | Key prefix |
| --- | --- |
| MCPServer | `<keyPrefix or thv:proxy:session:>{mcpserver:<namespace>:<name>}:` |
| MCPRemoteProxy | `<keyPrefix or thv:proxy:session:>{mcpremoteproxy:<namespace>:<name>}:` |
| VirtualMCPServer | `<keyPrefix or thv:vmcp:session:>{virtualmcpserver:<namespace>:<name>}:` |
| RunConfig without `key_prefix` (`thv run --from-config`, a standalone proxy runner) | `thv:proxy:session:{workload:<namespace>:<name>}:` |
| RunConfig with `key_prefix` | the prefix, unchanged |
| vMCP outside the operator (`vmcp serve`, the embedded vMCP library) | `sessionStorage.keyPrefix` (or `thv:vmcp:session:`), unchanged |

`keyPrefix` is `spec.sessionStorage.keyPrefix`. The operator applies the same
scoping when a workload uses the operator-wide default Redis
(`operator.defaultRedis`). For a RunConfig, the namespace is the pod's namespace
in Kubernetes and empty elsewhere, so a CLI workload named `github` uses
`thv:proxy:session:{workload::github}:`.

The configured prefix (or the default) is still the leading part of every key,
so Redis ACL patterns such as `~thv:proxy:session:*` keep matching.

Limits of the scoping:

- The scope is the kind, namespace and name, not the resource UID, because
  RunConfig workloads have no UID to scope by. A resource deleted and recreated
  under the same kind, namespace and name (for example by a GitOps re-apply)
  reaches the sessions of the old one that are still inside their TTL.
- Two clusters that point at the same Redis server and database with the same
  base prefix share keys for resources with the same kind, namespace and name.
  Give each cluster its own `keyPrefix` or Redis database.
- Hand-written RunConfigs that set the same `key_prefix` share sessions, as
  their configuration asks. Give each workload its own prefix, or leave it
  unset.
- `vmcp serve` and programs that embed the vMCP library are not scoped by this
  change. Several of them on one Redis database without distinct
  `sessionStorage.keyPrefix` values share sessions. Give each vMCP its own
  prefix.

## Session IDs

The Redis session stores of the proxies and of vMCP key records by session IDs
in canonical UUID form (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, lower case).

- **Behind the transparent proxy**, the client gets the backend's
  `Mcp-Session-Id` as the backend issued it, canonical or not (the Python MCP
  SDK, for example, issues 32 hex characters). That ID keeps working: the proxy
  maps an ID that is not canonical to a UUID derived from it before the lookup.
- **Any other form of the same ID gets a 404.** A client that sends the ID it
  was given in a different spelling, such as `{...}`, `urn:uuid:...` or upper
  case instead of the canonical form ToolHive issued, gets a 404, because the
  different spelling maps to a different key.

## Starting a proxy runner without a key prefix

When a RunConfig enables Redis session storage without `key_prefix`, the proxy
runner derives the prefix from the workload name and namespace. It checks this
before it deploys the workload, and refuses to start, with an error that names
the fix, when:

- the RunConfig has no name,
- the name contains `:`, `{` or `}`, or
- it runs in Kubernetes and cannot read its namespace from the service account
  mount or `POD_NAMESPACE`. Set `POD_NAMESPACE` from the downward API, or set
  `key_prefix`.

The operator always writes a scoped `key_prefix`, so operator-managed workloads
are not affected.

## Behaviour changes

- **A session presented to the wrong workload gets a 404.** Before: workload B
  accepted a session opened on workload A and routed the request to A's
  backend. After: B answers 404 and contacts no backend. The same holds between
  VirtualMCPServers, which before could resume, rewrite or delete each other's
  session records.
- **Different names no longer share sessions by default.** Before: RunConfig
  workloads that set no `key_prefix` and pointed at one Redis shared all
  sessions. After: only workloads with the same name (and namespace) share
  them. Several processes meant to serve one logical workload must use the same
  name, or the same explicit `key_prefix`.
- **Optimizer embeddings are no longer shared between VirtualMCPServers.**
  Before: VirtualMCPServers on one Redis with the same `keyPrefix` (or none)
  reused each other's stored tool embeddings. After: the embeddings sit under
  each VirtualMCPServer's scoped prefix, so its replicas share them and other
  VirtualMCPServers compute their own.
- **Renaming a workload resets its sessions**, because the name is part of the
  prefix. This applies to operator resources and RunConfig workloads alike.
- **A `keyPrefix` without a trailing `:` now works.** Before: an MCPServer,
  MCPRemoteProxy or VirtualMCPServer whose `keyPrefix` did not end in `:`
  failed at startup. After: the added segment ends in `:`, so, for example,
  `myapp` becomes `myapp{mcpserver:<namespace>:<name>}:` and the workload
  starts. A hand-written RunConfig `key_prefix` is used as-is and must still end
  in `:`.
- **Tooling that reads session keys directly** must account for the new
  segment: keys are `<scoped prefix><session-id>`, not `<keyPrefix><session-id>`.
- **A `keyPrefix` containing `{` or `}` is refused.** Before: it was used as
  written. After: the MCPServer, MCPRemoteProxy or VirtualMCPServer reports a
  configuration error naming the prefix, because the added segment is the Redis
  Cluster hash tag and a brace in the prefix would replace it. A hand-written
  RunConfig `key_prefix` is used as-is and is not checked.
