# Kubernetes Operator Architecture

The ToolHive operator manages MCP servers in Kubernetes clusters using custom resources and the operator pattern. This document explains the operator's design, components, and reconciliation logic.

## Overview

**Why two binaries?**

- **`thv-operator`**: Watches CRDs, reconciles Kubernetes resources
- **`thv-proxyrunner`**: Runs in pods, creates containers, proxies traffic

This separation provides clear responsibility boundaries and enables independent scaling.

**Implementation**: `cmd/thv-operator/`, `cmd/thv-proxyrunner/`

## Architecture

```mermaid
graph TB
    User[User] -->|kubectl apply| API[Kubernetes API]
    API -->|watch| Operator[thv-operator]

    Operator -->|create| Deploy[Deployment<br/>thv-proxyrunner]
    Operator -->|create| SVC[Service]
    Operator -->|create| CM[ConfigMap<br/>RunConfig]
    Operator -->|create placeholder| STS[StatefulSet<br/>MCP Server]

    Deploy -->|mount| CM
    Deploy -->|apply spec| STS
    Deploy -->|proxy to| STS

    Client[MCP Client] --> SVC
    SVC --> Deploy

    style Operator fill:#5c6bc0
    style Deploy fill:#90caf9
    style STS fill:#ffb74d
```

## Custom Resource Definitions

### CRD Overview

MCPServer is the fundamental building block. All other CRDs either **organize**, **aggregate**, **configure**, or help **discover** MCP servers.

```
                    ┌─────────────────────────────────────┐
                    │           DISCOVERY                 │
                    │          MCPRegistry                │
                    │  ┌───────────────────────────────┐  │
                    │  │       AGGREGATION             │  │
                    │  │    VirtualMCPServer           │  │
                    │  │    + CompositeToolDef         │  │
                    │  │  ┌─────────────────────────┐  │  │
                    │  │  │     ORGANIZATION        │  │  │
                    │  │  │       MCPGroup          │  │  │
                    │  │  │  ┌───────────────────┐  │  │  │
                    │  │  │  │      CORE         │  │  │  │
                    │  │  │  │    MCPServer      │  │  │  │
                    │  │  │  │  MCPRemoteProxy   │  │  │  │
                    │  │  │  │  MCPServerEntry   │  │  │  │
                    │  │  │  └───────────────────┘  │  │  │
                    │  │  └─────────────────────────┘  │  │
                    │  └───────────────────────────────┘  │
                    └─────────────────────────────────────┘

        ┌──────────────────────────────────────────────────┐
        │              CONFIGURATION (attaches to any)     │
        │  ToolConfig   MCPExternalAuthConfig              │
        │  MCPOIDCConfig   MCPTelemetryConfig              │
        │  MCPWebhookConfig                                │
        └──────────────────────────────────────────────────┘

        ┌──────────────────────────────────────────────────┐
        │              AUXILIARY                           │
        │  EmbeddingServer                                 │
        └──────────────────────────────────────────────────┘
```

| Layer | CRDs | Purpose |
|-------|------|---------|
| **Core** | MCPServer, MCPRemoteProxy, MCPServerEntry | Run, proxy, or declare MCP servers |
| **Organization** | MCPGroup | Group related servers together |
| **Aggregation** | VirtualMCPServer, VirtualMCPCompositeToolDefinition | Combine multiple servers into one endpoint |
| **Discovery** | MCPRegistry | Help clients find available servers |
| **Configuration** | MCPToolConfig, MCPExternalAuthConfig, MCPOIDCConfig, MCPTelemetryConfig, MCPWebhookConfig | Shared config that attaches to any layer |
| **Auxiliary** | EmbeddingServer | Supporting infrastructure (e.g., embedding inference for vMCP) |

#### Workload CRDs (Deploy Running Pods)

| CRD | Deploys | Purpose |
|-----|---------|---------|
| **MCPServer** | Deployment + StatefulSet | Container-based MCP server with proxy |
| **MCPRemoteProxy** | Deployment | Proxy to external/remote MCP servers |
| **VirtualMCPServer** | Deployment | Aggregates multiple backends into one endpoint |
| **MCPRegistry** | Deployment | Registry API server for MCP discovery |
| **EmbeddingServer** | StatefulSet | HuggingFace text-embeddings-inference server (e.g., for vMCP semantic search) |

#### Logical/Configuration CRDs (No Pods)

| CRD | Purpose |
|-----|---------|
| **MCPServerEntry** | Zero-infrastructure declaration of a remote MCP endpoint |
| **MCPGroup** | Logical grouping of workloads (status tracking only) |
| **MCPToolConfig** | Tool filtering and renaming configuration |
| **MCPExternalAuthConfig** | Reusable, consumer-specific external authentication configuration |
| **MCPOIDCConfig** | Shared OIDC provider settings referenced by workload CRDs |
| **MCPTelemetryConfig** | Shared OpenTelemetry/Prometheus settings referenced by workload CRDs |
| **MCPWebhookConfig** | Validating/mutating webhook middleware definitions referenced by MCPServer |
| **VirtualMCPCompositeToolDefinition** | Workflow definitions (webhook validation only) |

### CRD Relationships

```mermaid
graph TB
    subgraph "Deploys Workloads"
        VMCP[VirtualMCPServer<br/>Deployment: aggregator]
        Server[MCPServer<br/>Deployment + StatefulSet]
        Proxy[MCPRemoteProxy<br/>Deployment: proxy]
        Registry[MCPRegistry<br/>Deployment: API server]
    end

    subgraph "Zero-Infrastructure"
        Entry[MCPServerEntry<br/>No resources]
    end

    subgraph "Logical Grouping"
        Group[MCPGroup<br/>No resources]
    end

    subgraph "Configuration Only"
        CTD[VirtualMCPCompositeToolDefinition<br/>Webhook validation]
        ExtAuth[MCPExternalAuthConfig<br/>No resources]
        ToolCfg[MCPToolConfig<br/>No resources]
        OIDCCfg[MCPOIDCConfig<br/>No resources]
        TelCfg[MCPTelemetryConfig<br/>No resources]
        WebhookCfg[MCPWebhookConfig<br/>No resources]
    end

    VMCP -->|groupRef| Group
    VMCP -->|config.compositeToolRefs| CTD
    VMCP -.->|incomingAuth.oidcConfigRef| OIDCCfg
    VMCP -.->|telemetryConfigRef| TelCfg

    Server -->|groupRef| Group
    Server -.->|externalAuthConfigRef| ExtAuth
    Server -.->|authServerRef| ExtAuth
    Server -.->|toolConfigRef| ToolCfg
    Server -.->|oidcConfigRef| OIDCCfg
    Server -.->|telemetryConfigRef| TelCfg
    Server -.->|webhookConfigRef| WebhookCfg

    Proxy -->|groupRef| Group
    Proxy -.->|externalAuthConfigRef| ExtAuth
    Proxy -.->|authServerRef| ExtAuth
    Proxy -.->|toolConfigRef| ToolCfg
    Proxy -.->|oidcConfigRef| OIDCCfg
    Proxy -.->|telemetryConfigRef| TelCfg

    Entry -->|groupRef| Group
    Entry -.->|externalAuthConfigRef| ExtAuth
    Entry -.->|caBundleRef| ConfigMap[ConfigMap<br/>CA bundle]
```

### MCPServer

Defines an MCP server deployment, including container images, transports, middleware, and authentication configuration.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpserver_types.go`

MCPServer resources support various transport types (stdio, SSE, streamable-http), OIDC authentication, and Cedar-based authorization policies. The operator reconciles these resources into Kubernetes Deployments, Services, and StatefulSets. The legacy `permissionProfile` field is retained for API compatibility but is deprecated and ignored; Kubernetes-native workload and network controls provide enforcement in operator deployments.

MCPServer supports referencing shared configuration CRDs:
- `oidcConfigRef` — references an MCPOIDCConfig for shared OIDC settings
- `telemetryConfigRef` — references an MCPTelemetryConfig for shared telemetry settings
- `externalAuthConfigRef` — references an MCPExternalAuthConfig for outgoing auth. MCPServer supports `tokenExchange`, `unauthenticated`, and `obo`; `embeddedAuthServer` remains supported on this field for backward compatibility. `headerInjection`, `upstreamInject`, and `xaa` are accepted but not applied by the MCPServer: they take effect when a VirtualMCPServer discovers the server as a backend.
- `authServerRef` — references an MCPExternalAuthConfig of type `embeddedAuthServer` for incoming auth (the embedded OAuth 2.0/OIDC authorization server that authenticates MCP clients). This is the preferred path for configuring the embedded auth server, keeping incoming auth separate from `externalAuthConfigRef` which handles outgoing auth.

**Backward compatibility**: Existing configurations using `externalAuthConfigRef` with `type: embeddedAuthServer` continue to work. The `authServerRef` field is optional and additive.

**Status fields** include phase (Ready, Pending, Failed, Terminating), the accessible URL, and config hashes (`oidcConfigHash`, `telemetryConfigHash`, `authServerConfigHash`) for change detection on referenced CRDs.

For examples, see:
- [`examples/operator/mcp-servers/mcpserver_github.yaml`](../../examples/operator/mcp-servers/mcpserver_github.yaml) - Basic GitHub MCP server
- [`examples/operator/mcp-servers/mcpserver_with_oidcconfig_ref.yaml`](../../examples/operator/mcp-servers/mcpserver_with_oidcconfig_ref.yaml) - With shared MCPOIDCConfig reference
- [`examples/operator/mcp-servers/mcpserver_fetch_otel.yaml`](../../examples/operator/mcp-servers/mcpserver_fetch_otel.yaml) - With shared MCPTelemetryConfig reference
- [`examples/operator/mcp-servers/mcpserver_with_pod_template.yaml`](../../examples/operator/mcp-servers/mcpserver_with_pod_template.yaml) - With pod customizations

### MCPRegistry

Deploys a registry API server that serves MCP server metadata to clients. The registry server itself handles fetching, parsing, and refreshing registry data from upstream sources (Git, files, etc.) — the operator is responsible only for running the server and feeding it configuration.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpregistry_types.go`

**Key fields:**
- `configYAML` (required) — the complete `config.yaml` for the registry server. The operator stores this verbatim in a ConfigMap mounted at `/config/config.yaml` and does NOT parse, validate, or transform it.
- `volumes` / `volumeMounts` — additional volumes the registry server needs (e.g., a Secret containing Git credentials referenced by file path from `configYAML`).
- `pgpassSecretRef` — dedicated field for PostgreSQL `.pgpass` credentials (handled via an init container because libpq requires mode 0600).
- `podTemplateSpec` — pod-level customizations (resources, affinity, tolerations).
- `imagePullSecrets` — applied to both the Deployment and the operator-managed ServiceAccount.

**Security note**: `configYAML` is stored in a ConfigMap, so credentials must NOT be inlined there. Reference them by file path and mount the corresponding Secret via `volumes` / `volumeMounts`.

**Controller**: `cmd/thv-operator/controllers/mcpregistry_controller.go`

For examples, see the [`examples/operator/`](../../examples/operator/) directory.

### MCPToolConfig

Defines tool filtering and override configuration.

**Implementation**: `cmd/thv-operator/api/v1beta1/toolconfig_types.go`

MCPToolConfig allows you to filter which tools are exposed by an MCP server and customize tool metadata. See [`examples/operator/mcp-servers/mcpserver_fetch_tools_filter.yaml`](../../examples/operator/mcp-servers/mcpserver_fetch_tools_filter.yaml) for a complete example.

**Referenced by MCPServer** using `toolConfigRef`.

**Controller**: `cmd/thv-operator/controllers/toolconfig_controller.go`

### MCPExternalAuthConfig

Manages reusable external authentication configurations. Each consumer supports
a defined subset of auth types; incompatible references are reported with an
`UnsupportedAuthType` condition rather than ignored. A backend (MCPServer or
MCPRemoteProxy) also accepts the types that only a VirtualMCPServer applies,
because discovered mode reads the reference from the backend resource. Its
`ExternalAuthConfigValidated` condition stays `True` for those types but
carries the reason `AppliedByVirtualMCPServer`, so a backend that no
VirtualMCPServer discovers does not read as protected by a config its own
proxy never applies.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpexternalauthconfig_types.go`

MCPExternalAuthConfig allows you to define reusable authentication configurations referenced by MCPServer, MCPRemoteProxy, VirtualMCPServer, and MCPServerEntry resources. For an `embeddedAuthServer`, each entry in `embeddedAuthServer.upstreamProviders` can set `oidcConfig.caBundleRef` or `oauth2Config.caBundleRef`, and each entry in `embeddedAuthServer.trustedIssuers` can set `caBundleRef`, to reference a namespace-local ConfigMap containing PEM-encoded CA certificates. The ConfigMap key is required and is projected read-only for that provider or issuer, then added to the system trust pool; it does not replace public system roots. This allows different providers and issuers to use different private CAs without widening trust for other clients. An upstream provider can also set an optional `displayName` (at most 80 characters) that the consent page shows instead of the provider `name` in "You will sign in with … next."; it is display-only and never used as a key. When using the embedded auth server type, the `storage` field supports configuring Redis Sentinel as a shared storage backend for horizontal scaling. See [Auth Server Storage](11-auth-server-storage.md) for details.

When the referenced CA data changes, the operator watches the ConfigMap, computes a checksum from the selected bundle bytes, and places that checksum on the proxyrunner pod template. A changed checksum causes a Deployment rollout so new pods use the updated trust material. The operator mounts the bundle for MCPServer and MCPRemoteProxy embedded auth servers; VirtualMCPServer uses the same configuration when constructing its auth-server deployment.

For a complete example, see [`examples/operator/external-auth/mcpexternalauthconfig_private_ca.yaml`](../../examples/operator/external-auth/mcpexternalauthconfig_private_ca.yaml).

Because appending a certificate to a referenced ConfigMap makes that CA a trust anchor — for an upstream provider's login, or for a trusted issuer's subject-token validation — restrict write access to a `caBundleRef` ConfigMap with the same RBAC care as the auth server's signing-key Secret.

VirtualMCPServer records a status condition for each outgoing auth entry that
fails to convert, including references to types it does not support, which are
reported with reason `UnsupportedAuthType`. A failure discovered on a backend's
own `externalAuthConfigRef` leaves the remaining valid backends reconciling. A
failure on an entry declared in `spec.outgoingAuth` (`default` or `backends`)
is reported the same way and also stops the vMCP configuration from being
published, so no backend falls back to a different credential or to no
authentication; the previously published configuration stays in place. When
every failing declared entry references an unsupported type, the
VirtualMCPServer is set to phase `Failed` with `Ready=False / Reason=UnsupportedAuthType`
and is not requeued, because only a change to its spec or to the referenced
MCPExternalAuthConfig can fix it. Any other declared failure, such as a missing
MCPExternalAuthConfig, is retried with backoff.

MCPExternalAuthConfig resources can be referenced via two paths:
- `externalAuthConfigRef` — for outgoing auth, including Entra on-behalf-of (`obo`). The supported type subset depends on whether the consumer is MCPServer, MCPRemoteProxy, VirtualMCPServer, or MCPServerEntry.
- `authServerRef` — for the embedded auth server type (`embeddedAuthServer`) only. This dedicated reference path makes it possible to configure both incoming auth (embedded auth server) and outgoing auth (e.g., AWS STS) on the same workload resource.

**Referenced by MCPServer, MCPRemoteProxy, VirtualMCPServer, and MCPServerEntry** using `externalAuthConfigRef`. MCPServer and MCPRemoteProxy may also use `authServerRef` for `embeddedAuthServer`.

**Entra on-behalf-of (`type: obo`)**: the MCPExternalAuthConfig reconciler validates what the schema cannot (a tenant, `clientId`, `clientSecretRef`, at least one of `audience`/`scopes`, and a usable tenant/authority), re-checks the `cacheSkew` bounds that admission already enforces (non-negative, at most MaxInt32 seconds), and reports a violation as `Valid=False / Reason=InvalidConfig` without requeueing. For MCPServer and MCPRemoteProxy the operator (`cmd/thv-operator/pkg/controllerutil/obo.go`) appends an `obo` middleware config to the RunConfig and mounts the client secret into the proxyrunner pod as `TOOLHIVE_OBO_CLIENT_SECRET`; a workload that references an `obo` config without `oidcConfigRef` is rejected with `ExternalAuthConfigValidated=False / Reason=InvalidConfig`, because OBO needs an authenticated user token. VirtualMCPServer mounts each OBO backend's secret under a per-config name (`TOOLHIVE_OBO_CLIENT_SECRET_<CONFIG_NAME>_<HASH8>`, where `<HASH8>` is the first 8 hex characters of the SHA-256 of the config name, so `my-cfg` and `my.cfg` stay distinct) so several OBO backends in one pod do not collide. See [Virtual MCP outgoing authentication](10-virtual-mcp-architecture.md#outgoing-authentication) and the [OBO middleware](../middleware.md#9-on-behalf-of-obo-middleware).

**Referenced config failures on consumers**: when a referenced MCPExternalAuthConfig is `Valid=False`, MCPServer and MCPRemoteProxy copy its reason onto their `ExternalAuthConfigValidated` condition with the message `Referenced MCPExternalAuthConfig '<name>' is invalid: <source message>`, or without the `: <source message>` suffix when the source message is empty. The prefix tells a copied `InvalidConfig` from one the consumer set itself, such as the obo incoming-auth rejection, so the copied one clears when the source heals even if its `ConfigHash` is unchanged.

**Controller**: `cmd/thv-operator/controllers/mcpexternalauthconfig_controller.go`

`EmbeddedAuthServerConfig` can carry top-level SPIFFE trust-domain declarations in `spiffeTrustDomains` and canonical client associations in `inboundGrants.spiffeClientAuth` (`cmd/thv-operator/api/v1beta1/mcpexternalauthconfig_types.go`). The operator converts these CRD fields into runtime config via `buildSPIFFETrustDomainRunConfigs`/`buildSPIFFEClientAuthRunConfigs` in `cmd/thv-operator/pkg/controllerutil/authserver.go`, and projects file-source ConfigMap data read-only. `newServer` constructs the configured bundle source and passes its X.509 and JWT views to the authorization server. `RunConfig.Validate()` accepts only the `file` bundle source, so a `bundle_endpoint` or `workload_api` source passes the CRD schema but is rejected by the MCPExternalAuthConfig validation and by the VirtualMCPServer inline `authServerConfig` validation (both through `EmbeddedAuthServerConfig.ValidateSPIFFEBundleSourceTypes`, which calls `authserver.ValidateRuntimeSPIFFEBundleSourceType`), and again by `BuildAuthServerRunConfig` when a referencing workload reconciles. With a `file` source, JWT-SVID and X.509-SVID client authentication are enforced. The proxy runner and vMCP can start the auth-server TLS listener on fixed port 8443. The operator's `embeddedAuthServer.tlsListener` field, its validation and the pod rollout rules are described in the [Operator configuration](18-spiffe-association-declarations.md#operator-configuration) section of that document. When the listener is enabled, the operator adds an `https-auth` container port and Service port 8443 (with `appProtocol: https`) alongside the existing `http` port. X.509 client authentication needs TLS passed through to the listener, because a proxy or Ingress that terminates TLS drops the client certificate. See [SPIFFE Association Declarations](18-spiffe-association-declarations.md) for current scope.

### MCPOIDCConfig

Defines shared OIDC provider configuration that can be referenced by multiple workload CRDs (MCPServer, MCPRemoteProxy, VirtualMCPServer) in the same namespace.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpoidcconfig_types.go`

MCPOIDCConfig eliminates OIDC configuration duplication — define an identity provider once and reference it from any number of workloads. A single issuer URL change updates all referencing workloads automatically.

**Configuration source variants** (mutually exclusive, CEL enforced):
- `kubernetesServiceAccount` — Uses Kubernetes service account tokens with auto-discovered JWKS. Optional `serviceAccount` and `namespace` restrict which callers are accepted by checking the token's `sub` claim: `serviceAccount` requires exactly `system:serviceaccount:<namespace>:<serviceAccount>` (namespace defaults to the referencing workload's), `namespace` alone accepts any service account in that namespace, and leaving both empty applies no subject restriction. The operator resolves these into `RequiredSubject` / `RequiredSubjectPrefix` on the token validator, which rejects mismatches with `invalid_token` (`invalid subject`) and logs the rejected subject at WARN. To fetch discovery and JWKS from the API server, the workload sends its own service account token, but by default only when the URL it fetches (`jwksUrl` if set, otherwise the issuer) is an https URL on `kubernetes.default.svc` or `kubernetes.default.svc.cluster.local`. `useClusterAuth: true` sends it unconditionally (for example on a custom cluster domain), and `false` never does.
- `inline` — Explicit issuer, JWKS URL, client credentials (secrets via `clientSecretRef`)

**Issuer authentication token**: `kubernetesServiceAccount` with `useClusterAuth` (the default) sends the pod's service-account token on OIDC discovery and JWKS requests, so it works against an API server without anonymous discovery access; `inline.jwksAuthTokenPath` does the same with any token file. MCPServer, MCPRemoteProxy, and VirtualMCPServer all honor it. For a VirtualMCPServer, the operator rejects a relative path or one containing `..` with `AuthConfigured=False` (`AuthInvalid`) and does not write the ConfigMap. vMCP refuses to start if the configured file is missing, with an error naming `jwksAuthTokenPath`. A client that sends this token follows only same-host redirects and refuses HTTPS-to-HTTP downgrades, so a discovery, JWKS, or introspection endpoint that redirects to another host fails instead of receiving the token.

**Per-server overrides** live in the workload's `oidcConfigRef` field (not the shared spec):
- `audience` (required) — Must be unique per server to prevent token replay
- `scopes` (optional) — Defaults to `["openid"]`
- `resourceUrl` (optional) — Public URL for OAuth protected resource metadata (RFC 9728); defaults to internal service URL

**Status fields** include a `Ready` condition and `configHash` for change detection. Deletion is blocked while references exist (finalizer pattern): the controller recomputes the referencing workloads on demand at deletion time (a field-indexed lookup), rather than maintaining a stored list in status.

**Referenced by**: MCPServer and MCPRemoteProxy (via `spec.oidcConfigRef`); VirtualMCPServer (via `spec.incomingAuth.oidcConfigRef`)

**Controller**: `cmd/thv-operator/controllers/mcpoidcconfig_controller.go`

For examples, see [`examples/operator/mcp-servers/mcpserver_with_oidcconfig_ref.yaml`](../../examples/operator/mcp-servers/mcpserver_with_oidcconfig_ref.yaml).

### MCPTelemetryConfig

Defines shared OpenTelemetry and Prometheus configuration that can be referenced by multiple MCPServer resources in the same namespace.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcptelemetryconfig_types.go`

MCPTelemetryConfig centralises telemetry infrastructure settings (collector endpoint, sampling rate, headers) so they can be managed once for a fleet of MCP servers.

**Key features:**
- `SensitiveHeader` type with `SecretKeyRef` for credential headers (no inline secrets)
- CEL validation prevents header name overlap between `headers` and `sensitiveHeaders`
- Per-server `serviceName` override in the workload's `telemetryConfigRef` (since `service.name` must be unique per server)

**Status fields** include a `Ready` condition and `configHash` for change detection. Referencing workloads are recomputed on demand at deletion time (finalizer + field-indexed lookup), not stored in status.

**Referenced by**: MCPServer, VirtualMCPServer, MCPRemoteProxy (via `telemetryConfigRef`)

**Controller**: `cmd/thv-operator/controllers/mcptelemetryconfig_controller.go`

For examples, see [`examples/operator/mcp-servers/mcpserver_fetch_otel.yaml`](../../examples/operator/mcp-servers/mcpserver_fetch_otel.yaml).

### MCPWebhookConfig

Defines reusable validating and mutating webhook middleware configurations that can be referenced by MCPServer resources.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpwebhookconfig_types.go`

MCPWebhookConfig declares one or more `validating` and/or `mutating` webhooks (URL, timeout, failure policy, optional TLS, optional HMAC signing). At least one webhook must be defined (CEL-enforced). The MCPServer references it via `spec.webhookConfigRef`, and the proxy-runner injects the corresponding middleware into the request chain.

**Key features:**
- Per-webhook `failurePolicy` (`fail` or `ignore`) for handling webhook errors. `ignore` applies to timeouts, network errors and invalid webhook responses; a failure inside ToolHive before the call (encoding the payload, building the request, reading the HMAC secret) always denies the request
- Optional `tlsConfig` with CA bundle, mTLS client cert, or `insecureSkipVerify`
- Optional `hmacSecretRef` adds the `X-Toolhive-Signature` header to outgoing payloads

**Status fields** include a `Ready` condition and `configHash` for change detection. Referencing workloads are recomputed on demand at deletion time (finalizer + field-indexed lookup), not stored in status.

**Referenced by**: MCPServer (via `webhookConfigRef`)

**Controller**: `cmd/thv-operator/controllers/mcpwebhookconfig_controller.go`

### EmbeddingServer

Deploys a HuggingFace text-embeddings-inference container as a StatefulSet, used by VirtualMCPServer for features such as semantic tool search.

**Implementation**: `cmd/thv-operator/api/v1beta1/embeddingserver_types.go`

EmbeddingServer encapsulates the model (defaulting to `BAAI/bge-small-en-v1.5`), image, port, optional HuggingFace token, and an optional persistent model cache. The operator reconciles each EmbeddingServer into a StatefulSet plus Service.

**Controller**: `cmd/thv-operator/controllers/embeddingserver_controller.go`

### MCPRemoteProxy

Defines a proxy for remote MCP servers with authentication, authorization, audit logging, and tool filtering.

**Key fields:**
- `remoteUrl` - URL of the remote MCP server to proxy
- `oidcConfigRef` - Reference to shared MCPOIDCConfig (with per-server `audience`, `scopes`, and `resourceUrl`)
- `externalAuthConfigRef` - Outgoing auth for remote service authentication (`tokenExchange`, `bearerToken`, `unauthenticated`, `embeddedAuthServer`, `awsSts`, or `obo`). `headerInjection`, `upstreamInject`, and `xaa` are accepted but applied only by a VirtualMCPServer that discovers the proxy as a backend.
- `authServerRef` - Incoming auth via the embedded OAuth 2.0/OIDC authorization server (references an MCPExternalAuthConfig of type `embeddedAuthServer`)
- `authzConfig` - Authorization policies
- `telemetryConfigRef` - Reference to shared MCPTelemetryConfig (replaces deprecated inline `telemetry`)
- `toolConfigRef` - Tool filtering and renaming
- `resources` - CPU/memory requests and limits for the proxy container

OIDC is optional — omit `oidcConfigRef` for unauthenticated proxies.

**Default resources**: unless the user removes them, the proxy container gets default requests and limits (requests: 50m CPU / 64Mi memory; limits: 200m CPU / 256Mi memory). User values override them per field, from `resources` or from the `toolhive` container in `podTemplateSpec`, with `podTemplateSpec` taking precedence. The controller layers all three sources before it applies the `podTemplateSpec` strategic merge patch. If the user sets a limit without a request, the default request is dropped, so Kubernetes copies the limit into the request at Pod creation, as it would with no defaults. A limits-only proxy therefore keeps its QoS class and reservation. If the user sets a request without a limit and the request is above the default limit, the limit is raised to match. For example, `requests.memory: 512Mi` on its own yields a 512Mi memory limit rather than the 256Mi default. A `null` in `podTemplateSpec` removes that default instead. Proxies that predate these defaults roll once on operator upgrade to pick them up.

**Combined auth pattern**: `authServerRef` and `externalAuthConfigRef` can be used together on the same MCPRemoteProxy to enable both incoming client authentication (embedded auth server) and outgoing remote service authentication (e.g., AWS STS) simultaneously. This is the primary use case for `authServerRef` on MCPRemoteProxy. If both fields point to an `embeddedAuthServer` resource, the controller produces a validation error.

```yaml
# MCPRemoteProxy with embedded auth server (incoming) + AWS STS (outgoing)
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPRemoteProxy
metadata:
  name: bedrock-proxy
spec:
  remoteUrl: https://bedrock-mcp.example.com
  authServerRef:
    kind: MCPExternalAuthConfig
    name: my-auth-server          # type: embeddedAuthServer
  externalAuthConfigRef:
    name: bedrock-sts-config      # type: awsSts
```

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpremoteproxy_types.go`

**Controller**: `cmd/thv-operator/controllers/mcpremoteproxy_controller.go`

### MCPServerEntry

Declares a remote MCP endpoint as a zero-infrastructure catalog entry. Unlike MCPServer and MCPRemoteProxy, MCPServerEntry never creates a Deployment, Service, or Pod. vMCP connects directly to the declared remote URL.

**Key fields:**
- `remoteUrl` - URL of the remote MCP server (required)
- `groupRef` - MCPGroup membership for discovery by VirtualMCPServer
- `externalAuthConfigRef` - Outgoing auth for vMCP connections (`tokenExchange`, `headerInjection`, `unauthenticated`, `awsSts`, `upstreamInject`, `obo`, or `xaa`)
- `caBundleRef` - Reference to a ConfigMap containing CA certificate data for TLS verification

The MCPServerEntry controller is validation-only: it validates that referenced resources (groupRef, externalAuthConfigRef, caBundleRef ConfigMap) exist, verifies that the referenced external-auth type is supported, and updates status conditions accordingly. It never probes the remote URL or creates infrastructure.

MCPServerEntry backends are discovered by vMCP in both static mode (listed at startup) and dynamic mode (watched by the BackendReconciler). In dynamic mode, ConfigMap changes trigger re-reconciliation of affected MCPServerEntry backends via a field-indexed watch on `spec.caBundleRef.configMapRef.name`.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpserverentry_types.go`

**Controller**: `cmd/thv-operator/controllers/mcpserverentry_controller.go`

### MCPGroup

Logically groups MCPServer resources together for organizational purposes.

**Implementation**: `cmd/thv-operator/api/v1beta1/mcpgroup_types.go`

MCPGroup resources allow grouping related MCP servers. Servers reference their group using the `groupRef` typed struct (`MCPGroupRef`) in MCPServer spec. The group tracks member servers in its status.

**Status fields** include phase (Ready, Pending, Failed), list of server names, and server count.

**Referenced by**: MCPServer, MCPRemoteProxy, MCPServerEntry, and VirtualMCPServer using `spec.groupRef.name`.

**Controller**: `cmd/thv-operator/controllers/mcpgroup_controller.go`

### VirtualMCPServer

Aggregates multiple MCPServer resources from an MCPGroup into a single unified MCP server interface with advanced composition capabilities.

**Implementation**: `cmd/thv-operator/api/v1beta1/virtualmcpserver_types.go`

VirtualMCPServer creates a virtual MCP server that aggregates tools, resources, and prompts from multiple backend MCPServers. It provides:

**Key capabilities:**
- **Backend Discovery**: Automatically discovers MCPServers from a referenced MCPGroup
- **Tool Aggregation**: Aggregates tools from multiple backends with configurable conflict resolution (prefix, priority, manual)
- **Tool Filtering**: Selective tool exposure with allow/deny lists and rewriting rules
- **Composite Tools**: Create new tools that orchestrate calls across multiple backend tools
- **Incoming Authentication**: OIDC and authorization policies for clients connecting to the virtual server
- **Outgoing Authentication**: Automatic token exchange and authentication to backend servers
- **Token Caching**: Configurable token caching with TTL and capacity limits
- **Operational Controls**: Health check intervals, failure handling, and backend retry logic

**Architecture:**
```
┌─────────────┐
│   Clients   │
└──────┬──────┘
       │
       │ (OIDC auth)
       ▼
┌────────────────────────┐
│  VirtualMCPServer      │
│  - Tool Aggregation    │
│  - Conflict Resolution │
│  - Composite Tools     │
│  - Token Exchange      │
└────────┬───────────────┘
         │
         ├──────────┬──────────┬──────────┐
         ▼          ▼          ▼          ▼
    ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐
    │Backend1│ │Backend2│ │Backend3│ │Backend4│
    │MCPSrvr │ │MCPSrvr │ │MCPSrvr │ │MCPSrvr │
    └────────┘ └────────┘ └────────┘ └────────┘
         (Discovered from MCPGroup)
```

**Status fields** include:
- Phase (Ready, Degraded, Pending, Failed)
- URL for accessing the virtual server
- Discovered backends with individual health status
- Backend count
- Detailed conditions for validation, discovery, and readiness

For incoming OIDC authentication, `CABundleRefValidated` reports whether the CA
ConfigMap and selected key referenced through `spec.incomingAuth.oidcConfigRef`
exist. It is `True` with reason `CABundleRefValid`, or `False` with reason
`CABundleRefNotFound` for a missing ConfigMap and `CABundleRefInvalid` for an
invalid reference or missing key. The key defaults to `ca.crt`. Missing or invalid
CA references produce advisory conditions that allow reconciliation to continue;
the condition does not alter TLS configuration or add CRD spec fields. Removing
the CA reference removes the condition. Indexed ConfigMap watches follow the
shared OIDC configuration back to its vMCP consumers and refresh the condition
when the ConfigMap is created, updated, or deleted.
Transient ConfigMap read errors preserve the previous condition and return an
error for retry before resource reconciliation and the status flush. Existing
deployed resources remain in place, while pending resource and status updates
are deferred until a successful retry.

**References**: MCPGroup (via `spec.groupRef.name`)

**Controller**: `cmd/thv-operator/controllers/virtualmcpserver_controller.go`

Backend IDs are the bare object name, so an MCPServer, MCPRemoteProxy and
MCPServerEntry with the same name in one group would claim the same backend and
its per-backend configuration. `workloads.ResolveNameConflicts` keeps the first in
that kind order and skips the rest. The operator (`workloads.ListGroupWorkloads`),
vMCP startup discovery (`ListWorkloadsInGroup`) and the backend watcher
(`BackendReconciler.fetchBackendResource`) all apply it, so they agree on which
object is the backend. The operator reports skipped objects on the advisory
`BackendNameConflict` condition (reason `NameConflict`).

In static mode (`outgoingAuth.source: inline`), the operator embeds backend configuration
in a ConfigMap and uses its checksum on the Deployment pod template to trigger rollouts.
Generated static backends omit transient `workload_status` metadata, so a backend's
`Ready → Pending → Ready` transition leaves the checksum unchanged when membership,
endpoints, and other configuration remain unchanged. Runtime probes and status reporting
continue tracking backend health. Actual configuration or membership changes still update
the checksum and trigger the required rollout.

**Key features:**

1. **Conflict Resolution Strategies**:
   - `prefix`: Prefix tool names with backend identifier
   - `priority`: First backend in priority order wins conflicts
   - `manual`: Explicitly define which backend wins each conflict

2. **Composite Tools**: Define new tools that orchestrate multiple backend tool calls with parameter mapping and response aggregation

3. **Watch Optimization**: Targeted reconciliation - only reconciles VirtualMCPServers affected by backend changes, not all servers in the namespace

4. **Status Reconciliation**: Robust status updates with conflict handling following Kubernetes optimistic concurrency control patterns

5. **Backend Health Monitoring**: Periodic health checks with configurable intervals and automatic status updates

### VirtualMCPCompositeToolDefinition

Defines reusable composite tool workflows that can be shared across multiple VirtualMCPServers.

**Implementation**: `cmd/thv-operator/api/v1beta1/virtualmcpcompositetooldefinition_types.go`

Composite tools orchestrate calls to multiple backend tools in sequence or parallel, enabling complex workflows without client awareness of the underlying backends. Workflow steps form a DAG (Directed Acyclic Graph) with support for conditional execution and error handling.

**Referenced by**: VirtualMCPServer (via `spec.config.compositeToolRefs`)

**Status fields** track validation status and which VirtualMCPServers reference the definition.

For examples, see the [`examples/operator/`](../../examples/operator/) directory.

For complete examples of all CRDs, see the [`examples/operator/mcp-servers/`](../../examples/operator/mcp-servers/) directory.

## Operator Components

### Entry Point

The operator binary's `main` package delegates to `cmd/thv-operator/app/app.go`. `Run()` performs flag parsing, manager construction, and leader-election setup, then calls `setupControllersAndWebhooks`, which fans out to `setupServerControllers` (MCPServer, MCPRemoteProxy, MCPServerEntry, MCPGroup, and shared config CRDs), `setupRegistryController` (MCPRegistry), and `setupAggregationControllers` (VirtualMCPServer, VirtualMCPCompositeToolDefinition, EmbeddingServer). Webhooks are registered alongside their controllers.

### Controller

**Reconciliation loop:**

1. **Watch** MCPServer resources
2. **Get** desired state from CRD spec
3. **Get** current state from cluster
4. **Compare** desired vs current
5. **Reconcile** - Create, update, or delete resources
6. **Update status** with result

**Implementation**: `cmd/thv-operator/controllers/mcpserver_controller.go`

### Resources Created

**For each MCPServer, operator creates:**

1. **Deployment** (proxy-runner)
   - Runs `thv-proxyrunner` image
   - Mounts RunConfig as ConfigMap
   - Applies middleware configuration

2. **StatefulSet** (MCP server)
   - Created by the operator as a placeholder (zero replicas), then filled in by the proxy-runner's server-side apply
   - Runs actual MCP server image
   - Stable network identity
   - For SSE and streamable-HTTP, two backend Services (`mcp-<name>` and `mcp-<name>-headless`) are created the same way

3. **Service**
   - Exposes proxy deployment
   - Type: ClusterIP, LoadBalancer, or NodePort
   - SessionAffinity: ClientIP (ensures stateful MCP sessions reach the same pod)
   - Routes traffic to proxy

4. **ConfigMap** (RunConfig)
   - Contains serialized RunConfig
   - Mounted into proxy-runner pod

5. **ServiceAccount** (optional)
   - For RBAC permissions
   - Pod identity

### Workload creation and proxy-runner permissions

The proxy-runner builds the workload StatefulSet and backend Services from the RunConfig and server-side applies them, but it cannot create them. RBAC cannot limit `create` by object name, so a `create` grant would cover every StatefulSet and Service in the namespace. Instead:

1. Before it creates the proxy Deployment, the operator creates each missing workload object as a minimal placeholder: a StatefulSet with zero replicas, the selector and `serviceName` the runner applies, and the `mcpserver.toolhive.stacklok.dev/workload-placeholder` annotation, plus Services with the selector and MCP port. The placeholder's pod template is built by the runner's own code (`kubernetes.WorkloadPodTemplate`, the start of `DeployWorkload`) from the same `--k8s-pod-patch` the operator passes the runner, so it matches the runner's template for every field the patch sets; only the `mcp` container's command, RunConfig environment and ports are missing. Pod-template admission policies therefore see the runner's values. The operator builds the placeholder only when the object is missing. It applies them under the runner's field manager (`toolhive-container-manager`) and never changes an object that already exists. If this fails, the MCPServer goes to `Failed` with `Ready=False`.
2. The StatefulSet gets its MCPServer controller reference in a separate patch, outside the runner's field manager. The Services are owned by the StatefulSet exactly as the runner sets them, so the runner's apply normally leaves owner references unchanged. When the StatefulSet has been recreated, the Services still carry the old StatefulSet's owner reference (while the garbage collector catches up) or none (after `kubectl delete --cascade=orphan`), and the runner's apply moves them to the new one. The `OwnerReferencesPermissionEnforcement` admission plugin (on by default on OpenShift) requires `delete` on an object to change its owner references, so the Role grants `delete` on the two Services by name. The runner never deletes them.
3. The runner's apply, under the same field manager as the placeholder, replaces the placeholder fields instead of merging with them. Fields it does not set are dropped: the zero replica count (so the StatefulSet defaults to one replica unless `backendReplicas` is set) and the placeholder annotation.

While the StatefulSet still carries the placeholder annotation, the MCPServer stays `Pending`, and once the proxy Deployment is available the operator bounces it (at most every two minutes) so the runner applies again. This is also how a deleted StatefulSet is recreated.

The `<name>-proxy-runner` Role therefore grants only:

| Resource | Verbs | Limited to |
| --- | --- | --- |
| `statefulsets` | get, watch, patch | `<name>` |
| `services` | get, patch, delete | `mcp-<name>`, `mcp-<name>-headless` |
| `pods` | get, list, watch | (namespace; the runner finds its pod by label) |
| `pods/attach` (stdio only) | create, get | `<name>-0` (the runner attaches to this pod even with more than one backend replica) |

It has no access to ConfigMaps, Secrets or pod logs: the RunConfig is a mounted volume. The `<name>-remote-proxy-runner` Role that an MCPRemoteProxy gets without `spec.serviceAccount` has no rules, because the remote proxy makes no Kubernetes API calls; its RunConfig is a mounted volume and its header Secrets arrive as `secretKeyRef` environment variables. A custom `spec.serviceAccount` on an MCPRemoteProxy needs no Role. On upgrade, the operator rewrites the rules of existing Roles on the next reconcile.

The `pods` read has no `resourceNames`. The runner finds its pods by the `app=<name>` label, not by name, and the pod names `<name>-0` to `<name>-N-1` depend on `backendReplicas`. RBAC only applies `resourceNames` to `list` and `watch` when the request carries a `metadata.name` field selector, so narrowing this rule would mean changing those lookups first. Each proxy-runner can therefore read the spec of every pod in its namespace, including literal environment values. The namespace is the boundary between MCPServers, so workloads that should not see each other's pods belong in separate namespaces; see [MCPServer workloads](../operator/mcpserver-workloads.md#choosing-a-namespace).

**Ownership of child objects:** child names derive from the custom resource name, so an object with the wanted name can already exist. Every controller (MCPServer, MCPRemoteProxy, VirtualMCPServer, EmbeddingServer, MCPRegistry) creates children with a controller owner reference and updates an existing child only when the resource being reconciled is its controller (`metav1.IsControlledBy`, compared by UID). The operator does not update or adopt an object the resource doesn't own. That includes a child that lost its owner reference, for example to a backup restore or a `kubectl edit`: earlier versions re-adopted it on the next reconcile, and now it is refused until it is deleted (the operator then recreates it) or its owner reference is restored. A RoleBinding the resource controls whose `roleRef` differs from the wanted one, say after an upgrade renamed the role, is deleted and recreated with the wanted `roleRef`, since `roleRef` cannot be changed in place. The check lives in `cmd/thv-operator/pkg/kubernetes/ownership` and is used by the shared ConfigMap and RBAC upsert helpers as well as the Deployment, StatefulSet and Service paths. A refused resource reports `Phase: Failed` and `Ready=False` with reason `ResourceNotOwned`, the message naming the conflicting object, and is checked again every minute until that object is deleted or renamed. The MCPServer workload objects are the exception. A workload StatefulSet that the proxy-runner created without an owner reference, as it did before the operator created the workload objects itself, is adopted when it has no controller and carries the runner's `toolhive=true` and `toolhive-name=<name>` labels. For the `sse` and `streamable-http` transports the runner force-applies the backend Services `mcp-<name>` and `mcp-<name>-headless` with the StatefulSet as their controller, so the operator checks them too before it creates or updates the proxy Deployment: an existing Service of either name is accepted only when a StatefulSet named `<name>` controls it (the UID is not compared, since the StatefulSet is checked on its own) or it has no controller and carries the runner labels; any other is refused with `ResourceNotOwned` and the Deployment is not created. The MCPServer finalizer applies the same rule before deleting a child by name: it deletes the StatefulSet and the two Services only when the MCPServer controls them or they have no controller and carry the runner labels, leaves Services the StatefulSet controls to garbage collection, and deletes the `<name>-runconfig` ConfigMap only when the MCPServer controls it. Any other object of those names is left alone. The runner labels are the only signal for the runner's objects, and anyone who can create objects in the namespace can set them, so a StatefulSet or Service with that name and those labels is treated as the runner's; this is narrower than the earlier behaviour of deleting children by name alone.

Two expected cases report `ResourceNotOwned` for a while. After a backup restore whose children keep owner references to the earlier resource's UID, the resource is refused until the garbage collector removes those children, and the operator then recreates them. When a GitOps tool deletes and recreates a resource of the same name (an Argo CD prune and sync, for example), the new resource reports `Failed` for about a minute, until the old children are collected and the next check passes.

## Deployment Pattern

```mermaid
graph LR
    subgraph "Namespace: default"
        Deploy["Deployment (proxy)<br/>Replicas: 1<br/>thv-proxyrunner"]
        SVC["Service<br/>Type: ClusterIP<br/>SessionAffinity: ClientIP"]
        STS["StatefulSet (mcp)<br/>Replicas: 1<br/>MCP Server"]
        CM["ConfigMap<br/>RunConfig"]
    end

    Deploy -->|manages| STS
    Deploy -->|mounts| CM
    SVC -->|routes to| Deploy

    style Deploy fill:#90caf9
    style STS fill:#ffb74d
    style SVC fill:#81c784
    style CM fill:#e3f2fd
```

## Proxy-Runner Binary

**Purpose**: Runs inside Deployment pod, deploys and proxies to MCP server

**Responsibilities:**
1. Read RunConfig from mounted ConfigMap
2. Apply the MCP server spec onto the operator-created StatefulSet (and backend Services)
3. Wait for StatefulSet to be ready
4. Start transport and proxy
5. Apply middleware chain
6. Forward traffic to StatefulSet pods

**Container invocation:**

The operator sets `Container.Args` (not `Command`) on the proxy-runner Deployment. The image's default entrypoint runs the `thv-proxyrunner` binary; the operator passes `run` as the first argument, optionally followed by `--k8s-pod-patch=<json>` when the user supplied a `podTemplateSpec`, then the MCP image reference. See `deploymentForMCPServer` in `cmd/thv-operator/controllers/mcpserver_controller.go`.

**Environment:**
- `KUBERNETES_SERVICE_HOST` - Detects K8s environment
- RunConfig path from mount
- In-cluster Kubernetes client

**Implementation**: `cmd/thv-proxyrunner/app/commands.go` (cobra wiring), `cmd/thv-proxyrunner/app/run.go` (`run` command logic)

## Operator-wide Redis session storage

`operator.defaultRedis` in the Helm chart supplies an address and optional password
Secret reference for workloads using the operator's Redis session storage fallback.
Enable `operator.defaultRedis.tls.enabled` for verified TLS; an optional
`operator.defaultRedis.tls.caCertSecretRef` selects a private CA. The password and
CA Secrets must exist in each workload's namespace.
If the CA Secret or key is missing, affected pods remain in `ContainerCreating`
with a Kubernetes `FailedMount` event visible through `kubectl describe pod`.

The chart injects connection settings and Secret references into the operator's
environment. At startup, the operator reads and validates these defaults once,
then passes the same configuration to its controllers and vMCP converter. Runtime
configuration and CA projection use this startup snapshot without reading the
environment during reconciliation. Changing the defaults requires restarting the
operator; the new settings apply as workloads reconcile.

Direct Go callers of `vmcpconfig.NewConverter` must pass global defaults through
`WithDefaultRedisConfig`. Previously, conversion read those defaults from the
environment; a two-argument constructor call now uses only explicit session
storage. Load and validate the defaults once at application startup with
`controllerutil.LoadDefaultRedisConfigFromEnv`, handle its error, and pass the
result to the converter option. The operator already forwards this snapshot
through `VirtualMCPServerReconciler`, preserving its Kubernetes Redis fallback.

The operator renders the existing session TLS configuration and projects the CA
into the proxy runner or vMCP container. It does not load the CA into its own
process or transfer it between namespaces. The existing configuration checksum
and CA-volume comparisons trigger Deployment updates when the selected TLS
configuration or CA reference changes.
Changing CA contents under the same reference requires restarting workload pods.

Per-workload Redis configuration takes precedence over global address, password,
and TLS settings. Disabled global TLS preserves plaintext behavior. Provider
selection retains the existing differences between resource kinds; see
[Redis transport security](13-vmcp-scalability.md#transport-security) for the
configuration example, environment variables, and compatibility details.

## Design Principles

**From**: `cmd/thv-operator/DESIGN.md`

### CRD Attributes vs PodTemplateSpec

**Use CRD attributes for:**
- Business logic affecting reconciliation
- Validation requirements
- Cross-resource coordination
- Operator decision making

**Use PodTemplateSpec for:**
- Infrastructure concerns (node selection, resources, affinity)
- Sidecar containers
- Standard Kubernetes pod configuration
- Cluster admin configurations

**Examples:**

CRD attribute:
```yaml
spec:
  transport: sse        # Affects operator logic
  proxyPort: 8080       # Affects Service creation
```

PodTemplateSpec:
```yaml
spec:
  podTemplateSpec:
    spec:
      nodeSelector:
        disktype: ssd  # Infrastructure concern
```

### Duration and Integer Field Validation

Every Go-duration field in the CRDs (`metav1.Duration`, the vMCP config `Duration`, and string fields documented as Go durations) is validated at admission with the pattern `^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$` plus a CEL rule that calls `duration()`. The pattern admits only unsigned values that `time.ParseDuration` accepts; the CEL rule parses the value with the same Go parser, so it also rejects well-formed values beyond Go's range (about 2562047h). The fields do not use OpenAPI `format: duration`, because the apiserver checks that format with a looser parser that accepts units such as `1d`.

This matters beyond the one object: the operator decodes each kind as a list, so a single stored value it cannot parse fails the whole list and stops reconciliation of that kind in every namespace. `TestCRDDurationFieldsAreValidated` in `cmd/thv-operator/api/v1beta1` fails when a duration field lacks either check, including one reached through a recursive type.

Integer fields have the same problem. The apiserver does not enforce `format: int32`, so every int32 field carries `Minimum`/`Maximum` markers that bound it to the int32 range (fields with a tighter existing bound keep it). `corev1.Affinity` cannot take markers, so the proxy deployment's `affinity` field carries one CEL rule per affinity kind that bounds the preferred-term weights. `TestCRDInt32FieldsAreBounded` fails when an int32 node lacks either bound.

Objects stored before these checks existed are not revalidated. On Kubernetes 1.30 and later, CRD validation ratcheting admits an update that leaves an invalid field unchanged. On 1.25 to 1.29 it is off by default, so every update to such an object's spec or metadata is refused until that value is fixed, including the operator's own label and finalizer writes; status writes through the status subresource still go through. Such an object cannot be reconciled, and its deletion waits on the finalizer.

The same rule covers composite tool fields that are not durations. controller-gen cannot describe a recursive type, so the forEach inner step (`step`) uses `ForEachInnerStepConfig`, which has the step fields without the nested step and so gets a full schema; unknown fields inside `step` are now pruned. Nested output properties (`output.properties.<name>.properties`) stay without a schema below the first level. `OutputProperty` decodes them without failing and records a malformed one, which `ValidateCompositeToolConfig` reports for inline composite tools and the VirtualMCPServer reconciler reports for a referenced VirtualMCPCompositeToolDefinition (`CompositeToolRefsValidated=False`, reason `CompositeToolRefInvalid`), so it marks that one object invalid instead of stalling its kind. Decoding stops at `config.MaxOutputPropertyDepth` (10) levels, the same limit the composer enforces, and records nesting beyond it as an error, so a deeply nested object costs a bounded number of passes over its data.

### Status Management

**Pattern**: Direct status update matching MCPServer workload pattern

**Why**: Simple Phase + Ready condition + ReadyReplicas + URL, enables `kubectl wait --for=condition=Ready`

**Implementation**: `cmd/thv-operator/pkg/controllerutil/status.go` (`MutateAndPatchStatus` merge-patch helper used by all CRD controllers)

## MCPRegistry Controller

**Architecture:**

```mermaid
graph TB
    MCPReg[MCPRegistry CRD] --> Controller[Controller]
    Controller --> Manager[Registry API Manager]

    Manager --> CM[ConfigMap<br/>raw configYAML]
    Manager --> SA[ServiceAccount + Role/RoleBinding]
    Manager --> Deploy[Deployment<br/>thv-registry-api]
    Manager --> SVC[Service]

    Deploy -.mounts.-> CM

    Source[Registry source<br/>Git / file / DB] -->|fetched at runtime| Deploy

    style Controller fill:#5c6bc0
    style Manager fill:#e3f2fd
    style Deploy fill:#ba68c8
```

The operator is intentionally thin: it materialises a Deployment, Service, ServiceAccount, RBAC, and a config ConfigMap. All registry-source logic (Git cloning, file watching, database access, refresh scheduling) lives in the registry-api server and is driven entirely by the `configYAML` the user supplies.

### Registry API Manager

The MCPRegistry controller delegates workload management to a Manager that creates the ConfigMap, ServiceAccount, RBAC, Deployment, and Service for the registry-api server.

**Implementation entry point**: `cmd/thv-operator/pkg/registryapi/manager.go`

Supporting files in `cmd/thv-operator/pkg/registryapi/`:
- `deployment.go` — builds the registry-api Deployment
- `service.go` — builds the Service
- `rbac.go` — builds the ServiceAccount, Role, and RoleBinding
- `podtemplatespec.go` — merges user-supplied `podTemplateSpec` into the generated PodSpec
- `config/raw_config.go` — wraps the raw `configYAML` in a ConfigMap (no parsing)

### Config Delivery

The operator passes `spec.configYAML` verbatim into a ConfigMap (`<registry-name>-registry-server-config`) and mounts it at `/config/config.yaml`. A content-checksum annotation on the ConfigMap triggers Deployment rollouts when the YAML changes.

```yaml
data:
  config.yaml: |
    { raw user-supplied configYAML }
```

### Refresh Behavior

Refresh policy, source location, and credentials are all defined inside `configYAML` and interpreted by the registry-api server. The operator does not poll, schedule, or trigger registry syncs.

## Configuration References

### Shared Configuration CRDs (Preferred)

The preferred approach is to define OIDC and telemetry settings in dedicated configuration CRDs and reference them from workloads. This eliminates duplication and enables fleet-wide configuration changes from a single resource.

**MCPOIDCConfig reference:**
```yaml
# Define shared OIDC config once
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPOIDCConfig
metadata:
  name: corporate-idp
spec:
  type: inline
  inline:
    issuer: "https://auth.example.com"
    clientId: "my-client-id"
    clientSecretRef:
      name: oidc-secret
      key: client-secret
---
# Reference from any MCPServer, MCPRemoteProxy, or VirtualMCPServer
spec:
  oidcConfigRef:
    name: corporate-idp
    audience: my-server      # per-server, prevents token replay
    scopes: ["openid"]       # optional, defaults to ["openid"]
    resourceUrl: https://mcp.example.com  # optional, defaults to internal service URL
```

**MCPTelemetryConfig reference:**
```yaml
# Define shared telemetry config once
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPTelemetryConfig
metadata:
  name: shared-otel
spec:
  openTelemetry:
    enabled: true
    endpoint: otel-collector:4318
    insecure: true
    tracing:
      enabled: true
      samplingRate: "0.1"
    metrics:
      enabled: true
---
# Reference from MCPServer
spec:
  telemetryConfigRef:
    name: shared-otel
    serviceName: my-server   # per-server, must be unique
```

**Authz policies:**
```yaml
spec:
  authzConfig:
    type: configMap
    configMap:
      name: authz-policies
      key: authz.json  # defaults to authz.json if omitted
```

**Authz (inline):**
```yaml
spec:
  authzConfig:
    type: inline
    inline:
      policies:
      - permit(principal, action, resource);
```

## Related Documentation

- [Deployment Modes](01-deployment-modes.md) - Kubernetes mode details
- [Core Concepts](02-core-concepts.md) - Operator concepts
- [Registry System](06-registry-system.md) - MCPRegistry CRD
- [Virtual MCP Server Architecture](10-virtual-mcp-architecture.md) - VirtualMCPServer details
- [Transport Architecture](03-transport-architecture.md) - Transport and proxy setup the proxy-runner performs in-cluster
- Operator Design: `cmd/thv-operator/DESIGN.md`
