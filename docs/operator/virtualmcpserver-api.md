# VirtualMCPServer API Reference

## Overview

The `VirtualMCPServer` CRD enables aggregation of multiple backend MCPServers into a unified virtual endpoint. This allows clients to interact with multiple MCP servers through a single interface, with features like:

- **Unified authentication**: Single authentication point for clients
- **Backend discovery**: Automatic discovery of backend authentication configurations
- **Tool aggregation**: Intelligent conflict resolution when multiple backends expose tools with the same name
- **Composite tools**: Define workflows that orchestrate calls across multiple backends
- **Token caching**: Efficient token exchange and caching for improved performance

## API Group and Version

- **Group**: `toolhive.stacklok.dev`
- **Version**: \`v1beta1\`
- **Kind**: `VirtualMCPServer`

## Resource Names

- **Singular**: `virtualmcpserver`
- **Plural**: `virtualmcpservers`
- **Short Names**: `vmcp`, `virtualmcp`

## Spec Fields

### `.spec.groupRef` (required)

References an existing `MCPGroup` that defines the backend workloads to aggregate.
The referenced MCPGroup must exist in the same namespace.

**Type**: `MCPGroupRef` (object with `name` field)

**Example**:
```yaml
spec:
  groupRef:
    name: engineering-team
```

### Backend Types

A `VirtualMCPServer` aggregates three types of backends from the referenced `MCPGroup`:

| Type | CRD | Infrastructure | Use Case |
|------|-----|----------------|----------|
| **Container** | `MCPServer` | Pod + Service | MCP servers running as containers in the cluster |
| **Proxy** | `MCPRemoteProxy` | Proxy Pod + Service | Remote servers requiring a proxy with its own auth/audit layer |
| **Entry** | `MCPServerEntry` | None (config only) | Remote servers where VirtualMCPServer connects directly |

**When to use MCPServerEntry vs MCPRemoteProxy:**

- Use `MCPServerEntry` when VirtualMCPServer can connect directly to the remote server. This is simpler (zero infrastructure) and eliminates the dual auth boundary problem where both the proxy and vMCP need separate auth configs.
- Use `MCPRemoteProxy` when you need the proxy's own authentication middleware, audit logging, or observability for standalone (non-vMCP) access to the remote server.

**Backend names must be unique across kinds.** A backend's ID is its object
name, and per-backend settings such as `outgoingAuth.backends.<name>` and
`config.aggregation.tools` are keyed by it. When objects of different kinds in
the group share a name, only one becomes a backend: the first in the order
`MCPServer`, `MCPRemoteProxy`, `MCPServerEntry`. The others are skipped, and the
VirtualMCPServer reports them on the `BackendNameConflict` condition. Rename a
skipped object to serve it. A same-named object in another group is not a
conflict.

Before this rule, which object was served depended on `outgoingAuth.source`:

| Mode | Before | Now |
|---|---|---|
| `discovered` | `MCPServer`, then `MCPRemoteProxy`, then `MCPServerEntry`, but chosen across all groups: a same-named object in another group could hide this group's backend | `MCPServer`, then `MCPRemoteProxy`, then `MCPServerEntry`, chosen only among this group's objects |
| `inline` | The last object with that name: the `MCPServerEntry` if there is one, otherwise the `MCPRemoteProxy` | `MCPServer`, then `MCPRemoteProxy`, then `MCPServerEntry` |

In `inline` mode a group with such a duplicate therefore switches to serving
the `MCPServer` after the upgrade.

**Example: MCPServerEntry backend**

```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPServerEntry
metadata:
  name: context7
spec:
  remoteUrl: https://mcp.context7.com/mcp
  transport: streamable-http
  groupRef:
    name: engineering-team
  # No externalAuthConfigRef — public endpoint, no auth needed
```

### `.spec.incomingAuth` (optional)

Configures authentication for clients connecting to the Virtual MCP server. Reuses MCPServer OIDC and authorization patterns.

**Type**: `IncomingAuthConfig`

**Fields**:
- `type` (string, required): Authentication type. Must be explicitly specified.
  - `anonymous`: No authentication required (use this when no auth is needed)
  - `oidc`: OIDC/OAuth2 authentication
- `oidcConfigRef` (MCPOIDCConfigReference, optional): Reference to a shared MCPOIDCConfig resource (required when type=oidc).
  - `name` (string, required): Name of the MCPOIDCConfig resource (same namespace)
  - `audience` (string, required): Must be unique per server to prevent token replay
  - `scopes` ([]string, optional): Defaults to `["openid"]`
- `authzConfig` (AuthzConfigRef, optional): Authorization policy configuration
  - `type` (string, required): `inline` or `configMap`
  - `inline` (InlineAuthzConfig, required when type=inline): Inline Cedar policies
    - `policies` ([]string, required): Cedar policy strings
    - `entitiesJson` (string, optional): Cedar entities (JSON). Required when
      transitive policies (e.g. `ClaimGroup` → `PlatformRole`) need a static
      entity store. Defaults to `"[]"`.
    - `primaryUpstreamProvider` (string, optional): **Deprecated.** Use
      `.spec.authServerConfig.primaryUpstreamProvider` instead. Setting this
      field still resolves a primary upstream for backward compatibility and
      emits a Warning event with reason
      `AuthzPrimaryUpstreamProviderDeprecated`. Planned removal one release
      after the deprecation cycle.
  - `configMap` (ConfigMapAuthzRef, required when type=configMap): Reference to
    a ConfigMap holding Cedar policies. The operator resolves the ConfigMap at
    reconcile time and bakes the policies into the rendered vmcp `config.yaml`.
    Failures surface as `AuthConfigured=False` with reason
    `AuthzConfigMapNotFound` (missing reference) or `AuthzConfigMapInvalid`
    (parse, validation, or non-Cedar payload).
  - `groupClaimName` (string, optional): JWT claim key Cedar should treat as
    the group list (overrides the well-known defaults `groups`, `roles`,
    `cognito:groups`). When `type` is `configMap`, the spec value overrides
    any `group_claim_name` set in the ConfigMap payload.
  - `roleClaimName` (string, optional): JWT claim key Cedar should treat as
    the role list. Same spec-over-ConfigMap precedence as `groupClaimName`.
  - `groupEntityType` (string, optional): Cedar entity type used for principal
    parent UIDs synthesised from JWT group/role claims. Defaults to
    `THVGroup`. Must match the entity type used in the static entity store
    for transitive `in` checks to resolve. Same spec-over-ConfigMap
    precedence as `groupClaimName`.
  - `multiValuedClaims` ([]string, optional): JWT claim names (bare, e.g.
    `scope`, `scp`) exposed to Cedar as both `claim_<name>` (space-delimited
    string) and `claimset_<name>` (Cedar Set). Only list claims whose
    elements never contain spaces, such as OAuth scopes; never group or role
    claims, which would be split on spaces. When `type` is `configMap`, a
    non-empty spec list replaces any `multi_valued_claims` in the ConfigMap
    payload; an empty or unset list leaves the ConfigMap value in place.

**Important**: The `type` field must always be explicitly specified. When no authentication is required, use `type: anonymous`.

**Example (anonymous auth)**:
```yaml
spec:
  incomingAuth:
    type: anonymous
```

**Example (OIDC auth with shared MCPOIDCConfig — preferred)**:
```yaml
spec:
  incomingAuth:
    type: oidc
    oidcConfigRef:
      name: corporate-idp       # references an MCPOIDCConfig resource
      audience: vmcp-api         # unique per server
      scopes: ["openid"]
    authzConfig:
      type: inline
      inline:
        policies:
          - |
            permit(
              principal,
              action == Action::"tools/call",
              resource
            );
```

### `.spec.outgoingAuth` (optional)

Configures authentication from Virtual MCP to backend resources.

**Type**: `OutgoingAuthConfig`

**Fields**:
- `source` (string, optional): How backend authentication configurations are determined
  - `discovered` (default): Automatically discover from backend `MCPServer`, `MCPRemoteProxy`, and `MCPServerEntry` `externalAuthConfigRef` fields
  - `inline`: Explicit per-backend configuration in VirtualMCPServer
- `default` (BackendAuthConfig, optional): Default behavior for backends without explicit auth config
- `backends` (map[string]BackendAuthConfig, optional): Per-backend authentication overrides

In both modes the operator reads `spec.externalAuthConfigRef` from the backend
workload (`MCPServer`, `MCPRemoteProxy` or `MCPServerEntry`) and mounts the secrets
that strategy needs onto the vMCP Deployment. An entry under `backends` with
`type: externalAuthConfigRef` overrides the workload's configuration for that
backend in both modes, and only the override's secrets are mounted. `source`
selects how the running vMCP resolves backend auth, not whether the operator reads
these workload references.

For each backend, the vMCP resolves outgoing auth in this order:

1. An entry under `backends` with `type: externalAuthConfigRef` wins, even when the
   backend's workload references its own `externalAuthConfigRef`. Use it to give a
   backend a narrower credential than the workload's.
2. Otherwise the backend uses the auth its workload references. An entry with
   `type: discovered` asks for exactly this. If the workload references no auth, a
   `type: discovered` entry leaves the backend unauthenticated; it does not fall
   back to `default`.
3. Otherwise `default` applies, and with no `default` the backend is called
   without authentication.

When an entry or `default` supplies a backend's auth,
`status.discoveredBackends[].authConfigRef` is empty for that backend, because
the workload's `MCPExternalAuthConfig` is not the auth in use.

If the `externalAuthConfigRef` on a backend's own workload cannot be resolved
(for example, the `MCPExternalAuthConfig` or its Secret is missing), the backend
is left out, even when a `backends` entry would override it. Fix the workload's
reference to serve the backend.

**Upgrades:** upgrade and roll back the operator and the vMCP image
(`operator.vmcpImage` in the operator chart) together. The operator now writes a
`type: discovered` entry under `backends` as a marker strategy named
`discovered`, which older vMCP images reject at startup, so the new pods do not
become ready. An older operator writes such an entry as `unauthenticated`,
which a newer vMCP treats as an override, so that backend gets no credentials.
Neither mismatch sends a broader credential than configured, but both break
backends that use `type: discovered` entries until the versions match.

**Example (discovered mode)**:
```yaml
spec:
  outgoingAuth:
    source: discovered
    default:
      type: discovered
```

**Example (inline mode)**:
```yaml
spec:
  outgoingAuth:
    source: inline
    backends:
      github:
        type: externalAuthConfigRef
        externalAuthConfigRef:
          name: github-token-exchange
      slack:
        type: externalAuthConfigRef
        externalAuthConfigRef:
          name: slack-header-injection
```

#### BackendAuthConfig

**Fields**:
- `type` (string, required): Authentication type
  - `discovered`: Automatically discover from backend
  - `externalAuthConfigRef`: Reference an MCPExternalAuthConfig resource
- `externalAuthConfigRef` (ExternalAuthConfigRef, optional): Auth config reference (when type=externalAuthConfigRef)

Referenced `MCPExternalAuthConfig` resources support `tokenExchange`,
`headerInjection`, `unauthenticated`, `awsSts`, `upstreamInject`, `obo`, and
`xaa`. Unsupported types are reported through an `UnsupportedAuthType`
condition instead of being silently ignored. When the unsupported type is on
an entry declared here (`default` or `backends`), no new configuration is
published and the VirtualMCPServer reports `Phase: Failed` until the entry is
fixed.

### `.spec.passthroughHeaders` (optional)

Allowlist of incoming client request headers forwarded verbatim to every
backend. The value is captured at the auth boundary and injected into the
session's outgoing backend requests. **Type**: `[]string`. Names are matched
case-insensitively; restricted headers (`Host`, `X-Forwarded-*`,
`Transfer-Encoding`, `Content-Length`, hop-by-hop) are rejected at startup.
`Authorization` and `Cookie` are also rejected unless
[`spec.allowCredentialHeaderPassthrough`](#specallowcredentialheaderpassthrough-optional)
is `true`. Takes precedence over `spec.config.passthroughHeaders`.

```yaml
spec:
  passthroughHeaders:
    - x-litellm-api-key   # forwarded to all backends; absent on a request → not forwarded
```

> **Security:** forwarded headers are caller-controlled. Use only behind a
> trusted upstream (gateway/mesh) that sets or strips them; pair with
> `incomingAuth: anonymous` only in that case.
>
> **Horizontal scaling:** forwarded headers are not persisted across replicas
> (only the `(issuer, subject)` identity tuple is). A session restored on
> another replica re-captures them from the next request — keep clients pinned
> with `sessionAffinity: ClientIP`.

### `.spec.allowCredentialHeaderPassthrough` (optional)

Opts in to listing `Authorization` and `Cookie` in `passthroughHeaders`.
**Type**: `bool`. **Default**: `false`, which rejects both at startup.

The opt-in is scoped to those two names. `Host`, `X-Forwarded-*`,
`Transfer-Encoding`, `Content-Length` and hop-by-hop headers stay rejected
regardless — those are request-smuggling and identity-spoofing vectors, not a
credential policy question. Setting this field also enables
`spec.config.allowCredentialHeaderPassthrough`; it never disables it.

```yaml
spec:
  allowCredentialHeaderPassthrough: true
  passthroughHeaders:
    - Authorization
```

When enabled, vMCP logs a warning at startup naming the credential headers it
will forward, and marks every audit event whose request carried one with
`metadata.extra.credential_header_passthrough` (header names only, never
values).

A forwarded header reaches every backend whose outgoing auth strategy does not
set that same header:

- A backend on `token_exchange`, `upstream_inject`, `obo` or `xaa` gets the
  `Authorization` its strategy sets, never the caller's. So does an `aws_sts`
  backend, whose requests are signed.
- A `header_injection` backend that sets another header, such as `X-API-Key`,
  still receives the caller's `Authorization`.
- `Cookie` reaches every backend, because no strategy sets it.

> **Security:** enabling this forwards the caller's credential verbatim to every
> backend that sets no competing header of its own. vMCP cannot verify the token
> was ever intended for those backends. Enable it only when a trusted upstream
> mints per-backend, audience-scoped credentials (for example a gateway
> implementing [LiteLLM's MCP zero-trust
> pattern](https://docs.litellm.ai/docs/mcp_zero_trust)). A vMCP running its own
> OIDC incoming auth would forward a token minted for *vMCP* to backends that
> are not its audience.

### `.spec.config.aggregation` (optional)

Defines tool aggregation and conflict resolution strategies.

**Type**: `AggregationConfig`

**Fields**:
- `conflictResolution` (string, optional, default: "prefix"): Strategy for resolving tool name conflicts
  - `prefix`: Automatically prefix tool names with workload identifier
  - `priority`: First workload in priority order wins
  - `manual`: Explicitly define overrides for all conflicts
- `conflictResolutionConfig` (ConflictResolutionConfig, optional): Configuration for the chosen strategy
- `tools` ([]WorkloadToolConfig, optional): Per-workload tool filtering and overrides
- `excludeAllTools` (bool, optional): Excludes all tools from aggregation when true
- `defaultToolVisibility` (string, optional, default: "allow"): Whether a backend with no `tools` entry is advertised
  - `allow`: every tool from an unlisted backend is advertised
  - `deny`: an unlisted backend contributes no tools, so only backends named in `tools` are advertised

**Example (prefix strategy)**:
```yaml
spec:
  groupRef:
    name: my-services
  config:
    aggregation:
      conflictResolution: prefix
      conflictResolutionConfig:
        prefixFormat: "{workload}_"
      tools:
        - workload: github
          filter: ["create_pr", "merge_pr"]
        - workload: jira
          toolConfigRef:
            name: jira-tool-config
```

**Example (deny-by-default)**:

By default, a workload in the group with no `tools` entry has all of its tools
advertised, so adding a workload to the group exposes it. Set
`defaultToolVisibility: deny` to invert that, so only the workloads you list
contribute tools:

```yaml
spec:
  groupRef:
    name: my-services
  config:
    aggregation:
      conflictResolution: prefix
      defaultToolVisibility: deny
      tools:
        # Only these two workloads are advertised. Any other workload in
        # my-services contributes no tools, including ones added later.
        - workload: github
          filter: ["get_issue", "list_prs"]
        - workload: jira
          filter: ["get_issue"]
```

A workload that *is* listed is opted in by its entry: `excludeAll` and `filter`
on that entry then decide which of its tools are advertised. An entry with
neither advertises all of that workload's tools.

`defaultToolVisibility: deny` cannot be combined with the `priority` conflict
strategy unless every `priorityOrder` entry also has a `tools` entry. An unlisted
backend can win a name conflict and then be withheld, which would hide the tool
from every workload offering it; the configuration is rejected rather than
silently dropping the tool.

> **Note**: `defaultToolVisibility` controls **advertising** only, as do
> `excludeAllTools` and `excludeAll`. Tools hidden this way remain in the routing
> table so composite tools can still call them, and `defaultToolVisibility` does
> not affect resources or prompts, which are advertised regardless. For
> per-identity authorization, use Cedar policies (see
> [Authorization](../authz.md)).

**Example (priority strategy)**:
```yaml
spec:
  groupRef:
    name: my-services
  config:
    aggregation:
      conflictResolution: priority
      conflictResolutionConfig:
        priorityOrder: ["github", "jira", "slack"]
```

**Example (manual strategy)**:
```yaml
spec:
  groupRef:
    name: my-services
  config:
    aggregation:
      conflictResolution: manual
      tools:
        - workload: github
          filter: ["create_pr", "merge_pr", "list_repos"]
          overrides:
            create_pr:
              name: github_create_pr
              description: "Create a pull request in GitHub"
        - workload: jira
          filter: ["create_issue", "update_issue"]
          overrides:
            create_issue:
              name: jira_create_issue
              description: "Create an issue in Jira"
        # All tool name conflicts must be explicitly resolved via overrides
        # Runtime validation ensures no unresolved conflicts exist
```

#### WorkloadToolConfig

**Fields**:
- `workload` (string, required): Name of the backend MCPServer workload
- `toolConfigRef` (ToolConfigRef, optional): Reference to MCPToolConfig resource for Kubernetes deployments
- `filter` ([]string, optional): Inline list of tool names to allow (only used if toolConfigRef not specified)
- `overrides` (map[string]ToolOverride, optional): Inline tool overrides (only used if toolConfigRef not specified)
- `excludeAll` (bool, optional): Excludes all tools from this workload when true

### `.spec.compositeTools` (optional)

Defines inline composite tool workflows. For complex workflows, reference VirtualMCPCompositeToolDefinition resources instead.

**Type**: `[]CompositeToolSpec`

**Fields**:
- `name` (string, required): Name of the composite tool
- `description` (string, required): Description of the composite tool
- `parameters` (map[string]ParameterSpec, optional): Input parameters
- `steps` ([]WorkflowStep, required): Workflow steps
- `timeout` (string, optional, default: "30m"): Maximum execution time

**Example**:
```yaml
spec:
  compositeTools:
    - name: deploy_and_notify
      description: Deploy PR with user confirmation and notification
      parameters:
        pr_number:
          type: integer
          required: true
      steps:
        - id: merge
          tool: github.merge_pr
          arguments:
            pr: "{{.params.pr_number}}"
        - id: confirm_deploy
          type: elicitation
          message: "PR {{.params.pr_number}} merged. Proceed with deployment?"
          dependsOn: ["merge"]
        - id: deploy
          tool: kubernetes.deploy
          arguments:
            pr: "{{.params.pr_number}}"
          dependsOn: ["confirm_deploy"]
```

### `.spec.config.operational` (optional)

Defines operational settings like timeouts and health checks.

**Type**: `OperationalConfig`

**Fields**:
- `logLevel` (string, optional): Log level for the Virtual MCP server. Set to "debug" to enable debug logging.
- `timeouts` (TimeoutConfig, optional): Timeout configuration
  - `default` (duration, default: `30s`): Timeout for backend requests
  - `perWorkload` (map of duration, optional): Per-backend overrides of `default`
  - `backendInit` (duration, optional): Caps how long a new client session
    waits for any single backend to connect and initialize. Unset keeps the
    built-in 30s allowance, which a longer `default`/`perWorkload` value can
    extend; an explicit value is never extended.
  - `sessionInit` (duration, optional): Caps the whole backend fan-out when a
    session is created or restored. Unset means no overall cap. Backends are
    initialized at most 10 at a time, so with more stalling backends than that
    the total can exceed `backendInit`; `sessionInit` bounds it. Backends that
    have not finished in time are left out of that session (best-effort); on
    restore, a backend left out is dropped from the stored session and is not
    reconnected for it (restore already has its own 15s cap, so a longer
    value has no effect there). It does not bound the capability aggregation that runs
    after the backends connect, and it is not a hard cap: a backend that
    accepts the connection but never answers can add up to about 5s of
    connection cleanup. When both are set, `sessionInit` must not be shorter
    than `backendInit`.
- `failureHandling` (FailureHandlingConfig, optional): Failure handling configuration

**Example**:
```yaml
spec:
  config:
    operational:
      logLevel: debug
      timeouts:
        default: 30s
        perWorkload:
          github: 45s
        backendInit: 5s
        sessionInit: 10s
      failureHandling:
        healthCheckInterval: 30s
        unhealthyThreshold: 3
        partialFailureMode: fail
        circuitBreaker:
          enabled: true
          failureThreshold: 5
          timeout: 60s
```

#### Health, readiness, and session initialization

Three signals describe different things, so one can be healthy while another
is not:

- `/health` reports only that the vMCP process is up and serving HTTP. It does
  not contact backends.
- The `Ready` condition combines pod readiness with the backend statuses from
  the most recent periodic health check (when health monitoring is enabled),
  which probes each backend with a capability listing (`ListCapabilities`)
  made without any client's credentials.
- A client's MCP `initialize` opens the new session's own connection to each
  backend and runs the MCP handshake. A backend that passes the health check
  can still stall this handshake, for example one that requires per-user
  authentication, so `initialize` can outlast a gateway or client timeout while
  `/health` and `Ready` stay green. Bound it with `timeouts.backendInit` (each
  backend) and `timeouts.sessionInit` (the whole fan-out).

### `.spec.podTemplateSpec` (optional)

Defines the pod template for customizing the Virtual MCP server pod configuration. Use the `vmcp` container name to modify the Virtual MCP server container.

**Type**: `runtime.RawExtension`

**Example**:
```yaml
spec:
  podTemplateSpec:
    spec:
      containers:
        - name: vmcp
          resources:
            requests:
              memory: "256Mi"
              cpu: "500m"
            limits:
              memory: "512Mi"
              cpu: "1000m"
```

### `.spec.config.telemetry` (optional)

Configures OpenTelemetry-based observability for the Virtual MCP server, including distributed tracing, OTLP metrics export, and Prometheus metrics endpoint.

**Type**: `telemetry.Config`

**Fields**:
- `endpoint` (string): OTLP endpoint URL for tracing and metrics
- `serviceName` (string): Service name for telemetry
- `serviceVersion` (string): Service version for telemetry
- `tracingEnabled` (boolean): Controls whether distributed tracing is enabled
- `metricsEnabled` (boolean): Controls whether OTLP metrics are enabled
- `samplingRate` (string): Trace sampling rate (0.0-1.0), only used when tracingEnabled is true. Example: "0.05" for 5% sampling.
- `headers` (map[string]string): Authentication headers for the OTLP endpoint
- `insecure` (boolean): Use HTTP instead of HTTPS for the OTLP endpoint
- `enablePrometheusMetricsPath` (boolean): Controls whether to expose Prometheus-style /metrics endpoint
- `environmentVariables` ([]string): Environment variable names to include in telemetry spans as attributes
- `customAttributes` (map[string]string): Custom resource attributes to be added to all telemetry signals

**Example**:
```yaml
spec:
  groupRef:
    name: my-group
  config:
    telemetry:
      endpoint: "otel-collector:4317"
      serviceName: "my-vmcp"
      insecure: true
      tracingEnabled: true
      samplingRate: "0.1"
      metricsEnabled: true
      enablePrometheusMetricsPath: true
```

For details on what metrics and traces are emitted, see the [Virtual MCP Server Observability](./virtualmcpserver-observability.md) documentation.

## Status Fields

### `.status.conditions`

Standard Kubernetes conditions representing the latest observations of the VirtualMCPServer's state.

**Type**: `[]metav1.Condition`

**Standard Condition Types**:
- `Ready`: Indicates whether the VirtualMCPServer is ready
- `AuthConfigured`: Indicates whether authentication is configured
- `BackendsDiscovered`: Indicates whether backends have been discovered
- `GroupRefValidated`: Indicates whether the GroupRef is valid
- `BackendNameConflict`: Advisory. `True` with reason `NameConflict` when
  objects of different kinds in the group share a name; the message names the
  skipped objects (see [Backend Types](#backend-types)). Removed once every name
  is unique.
- `CABundleRefValidated`: Checks the incoming OIDC CA ConfigMap and selected key
  referenced through `spec.incomingAuth.oidcConfigRef`. The key defaults to
  `ca.crt`. Reasons are `CABundleRefValid` (`True`), `CABundleRefNotFound`
  (`False`, missing ConfigMap), and `CABundleRefInvalid` (`False`, invalid
  reference or missing key). Missing or invalid references are advisory and allow
  reconciliation to continue. Removing the CA reference removes the condition;
  ConfigMap create, update, and delete events refresh it. Transient ConfigMap read
  errors preserve the previous condition and retry before resource reconciliation
  and the status flush, deferring pending updates while deployed resources remain
  in place.

### `.status.discoveredBackends`

Lists discovered backend configurations when `source=discovered`.

**Type**: `[]DiscoveredBackend`

**Fields**:
- `name` (string): Name of the backend MCPServer
- `authConfigRef` (string): Name of the discovered MCPExternalAuthConfig
- `authType` (string): Type of authentication configured
- `status` (string): Current status (`ready`, `degraded`, `unavailable`)
- `lastHealthCheck` (metav1.Time): Timestamp of the last health check
- `url` (string): URL of the backend MCPServer

### `.status.capabilities`

Summarizes aggregated capabilities from all backends.

**Type**: `CapabilitiesSummary`

**Fields**:
- `toolCount` (int): Total number of tools exposed
- `resourceCount` (int): Total number of resources exposed
- `promptCount` (int): Total number of prompts exposed
- `compositeToolCount` (int): Number of composite tools defined

### `.status.phase`

Current phase of the VirtualMCPServer.

**Type**: `VirtualMCPServerPhase`

**Values**:
- `Pending`: VirtualMCPServer is being initialized
- `Ready`: VirtualMCPServer is ready and serving requests
- `Degraded`: VirtualMCPServer is running but some backends are unavailable
- `Failed`: VirtualMCPServer has failed

### `.status.message`

Provides additional information about the current phase.

**Type**: `string`

### `.status.url`

URL where the Virtual MCP server can be accessed.

**Type**: `string`

### `.status.oidcConfigHash`

Hash of the referenced MCPOIDCConfig spec, used for change detection. Only present when `oidcConfigRef` is set.

**Type**: `string`

### `.status.observedGeneration`

The most recent generation observed for this VirtualMCPServer.

**Type**: `int64`

## Complete Example

```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: VirtualMCPServer
metadata:
  name: engineering-vmcp
  namespace: default
spec:
  # Reference to MCPGroup defining backend workloads
  groupRef:
    name: engineering-team
  # Tool aggregation
  config:
    aggregation:
      conflictResolution: prefix
      conflictResolutionConfig:
        prefixFormat: "{workload}_"
      tools:
        - workload: github
          filter: ["create_pr", "merge_pr"]
        - workload: jira
          toolConfigRef:
            name: jira-tool-config

  # Client authentication (preferred: reference a shared MCPOIDCConfig)
  incomingAuth:
    type: oidc
    oidcConfigRef:
      name: engineering-idp   # references an MCPOIDCConfig in the same namespace
      audience: engineering-vmcp
    authzConfig:
      type: inline
      inline:
        policies:
          - |
            permit(
              principal,
              action == Action::"tools/call",
              resource
            );

  # Backend authentication (discovered mode)
  outgoingAuth:
    source: discovered
    default:
      type: discovered
    backends:
      slack:  # Override for specific backend
        type: externalAuthConfigRef
        externalAuthConfigRef:
          name: slack-header-injection

  # Composite tools
  compositeTools:
    - name: investigate_incident
      description: Gather logs and metrics for incident analysis
      parameters:
        incident_id:
          type: string
          required: true
      steps:
        - id: fetch_logs
          tool: fetch.fetch
          arguments:
            url: "https://logs.company.com/api/query?incident={{.params.incident_id}}"
        - id: create_report
          tool: jira.create_issue
          arguments:
            title: "Incident {{.params.incident_id}} Analysis"
            description: "{{.steps.fetch_logs.output}}"
          dependsOn: ["fetch_logs"]

  # Operational settings
  operational:
    timeouts:
      default: 30s
      perWorkload:
        github: 45s
    failureHandling:
      healthCheckInterval: 30s
      unhealthyThreshold: 3
      partialFailureMode: fail
      circuitBreaker:
        enabled: true
        failureThreshold: 5
        timeout: 60s

  # Observability is configured in spec.config.telemetry (see .spec.config.telemetry section above)

status:
  phase: Ready
  message: "Virtual MCP serving 3 backends with 15 tools"
  url: "http://engineering-vmcp.default.svc.cluster.local:8080"
  observedGeneration: 1

  conditions:
    - type: Ready
      status: "True"
      lastTransitionTime: "2025-10-20T10:00:00Z"
      reason: AllBackendsReady
      message: "Virtual MCP is ready and serving requests"
    - type: AuthConfigured
      status: "True"
      reason: IncomingAuthValid
      message: "Incoming authentication configured"
    - type: BackendsDiscovered
      status: "True"
      reason: DiscoveryComplete
      message: "Discovered 3 backends with authentication"

  discoveredBackends:
    - name: github
      authConfigRef: github-token-exchange
      authType: token_exchange
      status: ready
      lastHealthCheck: "2025-10-20T10:05:00Z"
      url: "http://github-mcp.default.svc.cluster.local:8080"
    - name: jira
      authConfigRef: jira-token-exchange
      authType: token_exchange
      status: ready
      lastHealthCheck: "2025-10-20T10:05:00Z"
      url: "http://jira-mcp.default.svc.cluster.local:8080"
    - name: slack
      authConfigRef: ""
      authType: service_account
      status: ready
      lastHealthCheck: "2025-10-20T10:05:00Z"
      url: "http://slack-mcp.default.svc.cluster.local:8080"

  capabilities:
    toolCount: 15
    resourceCount: 3
    promptCount: 2
    compositeToolCount: 1
```

## Validation

The VirtualMCPServer CRD includes comprehensive validation:

1. **Required Fields**:
   - `spec.groupRef.name` must be specified
   - `spec.incomingAuth.type` must be explicitly specified (use `anonymous` when no auth is needed)
2. **Reference Validation**: All references (groupRef, authConfigRef, toolConfigRef) must be valid
3. **Conflict Resolution**: Priority strategy requires `priorityOrder` configuration
4. **Composite Tools**: Must have unique names, valid steps with IDs, and proper dependencies
5. **Token Cache**: Redis provider requires valid address configuration
6. **Same-Namespace References**: All references must be in the same namespace for security

## Related Resources

- [MCPGroup](./crd-api.md#apiv1beta1mcpgroup): Defines groups of MCPServers
- [MCPServer](./crd-api.md#apiv1beta1mcpserver): Individual MCP server instances
- [MCPOIDCConfig](../../examples/operator/mcp-servers/mcpserver_with_oidcconfig_ref.yaml): Shared OIDC provider configuration (referenced via `oidcConfigRef`)
- [MCPExternalAuthConfig](./crd-api.md#apiv1beta1mcpexternalauthconfig): External authentication configuration
- [MCPToolConfig](./crd-api.md#apiv1beta1mcptoolconfig): Tool filtering and renaming configuration
- [Virtual MCP Server Observability](./virtualmcpserver-observability.md): Telemetry and metrics documentation
- [Virtual MCP Proposal](https://github.com/stacklok/toolhive-rfcs/blob/main/toolhive/THV-0008-virtual-mcp-server.md): Complete design proposal
