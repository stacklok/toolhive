# Deployment Modes

ToolHive supports three distinct deployment modes, each optimized for different use cases and environments. This document provides a detailed explanation of how ToolHive operates in each mode.

## Overview

```mermaid
graph LR
    subgraph LocalDeployment[Local Deployment]
        CLI[CLI Mode<br/>thv binary]
        UI[UI Mode<br/>ToolHive Studio]
    end

    subgraph KubernetesDeployment[Kubernetes Deployment]
        Operator[Operator Mode<br/>thv-operator]
    end

    CLI --> Docker[Docker/Podman<br/>Colima/Rancher/OrbStack<br/>Apple container]
    UI --> Docker
    Operator --> K8s[Kubernetes]

    Docker --> MCP1[MCP Servers]
    K8s --> MCP2[MCP Servers]

    style LocalDeployment fill:#e1f5fe
    style KubernetesDeployment fill:#fff3e0
```

## Mode Comparison

| Feature | Local CLI | Local UI | Kubernetes |
|---------|-----------|----------|------------|
| **Binary** | `thv` | `thv` (API server) | `thv-operator` + `thv-proxyrunner` |
| **Container Runtime** | Docker/Podman/Colima/Rancher/OrbStack/Apple container | Docker/Podman/Colima/Rancher/OrbStack/Apple container | Kubernetes |
| **Process Management** | Detached processes | API-managed | Operator-managed |
| **State Storage** | Local filesystem | Local filesystem | etcd (K8s API) |
| **Scaling** | Single machine | Single machine | Cluster-wide |
| **Best For** | Developers, CLI users | UI users, beginners | Production, multi-tenant |

## Local Mode: CLI

### Architecture

```mermaid
graph TB
    User[User] -->|CLI Commands| THV[thv binary]
    THV -->|spawn detached| Proxy[Proxy Process]
    Proxy -->|Runtime API / CLI| Runtime[Container Runtime<br/>Docker/Podman/Colima<br/>Rancher/OrbStack/Apple container]
    Runtime -->|creates| Container[MCP Server Container]
    Proxy -->|stdin/stdout or HTTP| Container
    Client[MCP Client] -->|HTTP/SSE/Streamable| Proxy

    style THV fill:#90caf9
    style Proxy fill:#81c784
    style Container fill:#ffb74d
```

### How It Works

1. **User executes command**: `thv run server-name`

2. **ToolHive CLI (`cmd/thv/main.go`)**:
   - Parses command-line arguments
   - Loads or creates RunConfig
   - Instantiates workloads API (`pkg/workloads/manager.go`)

3. **Workload Manager**:
   - Detects available container runtime (Docker/Podman/Colima → Apple container on macOS)
   - Creates container via Runtime API
   - Spawns detached proxy process

4. **Proxy Process**:
   - Runs as independent process (via `thv start --foreground`)
   - Attaches to container (for stdio) or forwards HTTP traffic
   - Applies middleware chain
   - Exposes local HTTP endpoint for MCP clients

5. **State Management**:
   - RunConfig saved under `$XDG_STATE_HOME/toolhive/runconfigs/`
   - PID file in `$XDG_DATA_HOME/toolhive/pids/` for process management
   - Status file in `$XDG_DATA_HOME/toolhive/statuses/` for workload state tracking
   - See the platform path table below for full XDG layout

### Container Runtime Selection

**Implementation**: `pkg/container/factory.go`, `pkg/container/docker/sdk/factory.go` (socket discovery in `pkg/container/docker/sdk/client_unix.go`), and `pkg/container/apple/`

Set `TOOLHIVE_RUNTIME` (`docker`, `apple`, or `kubernetes`) to pin a specific runtime (both container execution and image management honor `TOOLHIVE_RUNTIME` to avoid split-brain across runtimes). Otherwise, ToolHive auto-detects registered runtimes in priority order:

1. **Docker-compatible runtimes** (`Priority: 100`) — checks sockets in this order:

   - **Podman** - Checks for Podman socket at:
   - `$TOOLHIVE_PODMAN_SOCKET` (if set)
   - `container_runtime.podman_socket` in the config file (if set)
   - `/var/run/podman/podman.sock`
   - `$XDG_RUNTIME_DIR/podman/podman.sock`
   - `~/.local/share/containers/podman/machine/podman.sock` (Podman Machine on macOS)
   - `$TMPDIR/podman/*-api.sock` (Podman Machine API on macOS)

   - **Docker** (including Docker Desktop, Rancher Desktop, and OrbStack) - Checks for Docker socket at:
   - `$TOOLHIVE_DOCKER_SOCKET` (if set)
   - `container_runtime.docker_socket` in the config file (if set)
   - `/var/run/docker.sock`
   - `~/.docker/run/docker.sock` (Docker Desktop on macOS)
   - `~/.docker/desktop/docker.sock` (Docker Desktop on Linux)
   - `~/.rd/docker.sock` (Rancher Desktop on macOS)
   - `~/.orbstack/run/docker.sock` (OrbStack on macOS)

   - **Colima** - Checks for Colima socket at:
     - `$TOOLHIVE_COLIMA_SOCKET` (if set)
     - `container_runtime.colima_socket` in the config file (if set)
     - `~/.colima/default/docker.sock`

2. **Apple macOS native container** (`Priority: 150`, `darwin` builds only) — passively checks for Apple Silicon (`arm64`), `container` CLI v1.0+ in `PATH`, and a running daemon (`container system status`). Never auto-starts the daemon.
   - Uses two-phase stdio lifecycle (`container create -i` followed by `container start -a -i`); re-attaching stdio to an already-running container is not supported.
   - Environment variables (including resolved secrets) are passed via a `0600` temporary `--env-file` deleted immediately after container creation/start rather than `-e` CLI arguments. Values or keys containing NUL or any line separator recognized by `apple/container`'s Swift parser (`\n`, `\r`, `\v`, `\f`, U+0085, U+2028, U+2029) are rejected (unlike Docker's API), so multi-line secrets such as PEM keys should be mounted as files rather than passed as environment variables.
   - `--isolate-network` requires macOS 26 (Tahoe) or later for custom `--internal` vmnet networks and mounts Squid/Envoy proxy configs via temporary read-only VirtioFS directories. Direct outbound internet egress, the `default` vmnet gateway, and host loopback (`127.0.0.1`) listeners are unreachable from the isolated container, and Squid/Envoy block proxied traffic to all discovered vmnet gateway IPs and the host's own LAN/VPN interface addresses unless `--allow-docker-gateway` is set. Because `apple/container`'s `--internal` network uses macOS `vmnet` `hostOnly` mode, host services listening on any non-loopback address (wildcard `0.0.0.0` / `::`, a LAN IP or a VPN interface address) remain directly reachable from the container without going through the proxy; keep local host services bound to `127.0.0.1`.
   - `--network host` (because Apple containers run inside isolated Linux VMs) and `--privileged` are rejected.
   - Bind-mounting a host file alongside its immediate parent host directory (for example, `proj:/app` and `proj/config.json:/etc/cfg.json`) is rejected because `apple/container` drops or empties the parent directory mount; mount the directory alone or place the file outside that directory.
   - If published HTTP ports (`container run -p` or HTTP/SSE MCP workloads) fail to connect while the container itself is running, check macOS **System Settings → Privacy & Security → Local Network** for your terminal / `container` helper (macOS Local Network denials can surface as `No route to host` / errno 65 in Apple's port forwarder).
   - Workload names are limited to 63 characters, apple/container's container ID limit. Proxy sidecar and internal network names derived from longer workload names are truncated with a short hash suffix.
   - ToolHive verifies ownership before reusing, stopping, replacing, deleting, or rolling back containers and networks: primary workloads require `toolhive=true` (matching regular vs. auxiliary role on replacement), proxy sidecars require `toolhive-auxiliary-workload=true` plus matching `toolhive-owner` and `toolhive-proxy-role` labels, internal networks require matching ToolHive ownership labels and `hostOnly` mode, and deploy rollbacks additionally match the per-deployment `toolhive-deploy-id` label. Orphan cleanup runs through the optional `runtime.OrphanCleaner` interface (touching only verified sidecars and networks), and workloads persist their owning `container_runtime` so runtime auto-detection changes do not mark workloads unhealthy or remove state under the wrong runtime.
   - Live hardware integration tests are gated behind the `apple_container_integration` build tag (not executed on Linux CI) and run on Apple Silicon Macs with `container system start` via `task test-integration-apple-container` (macOS 26+ required for network-isolation specs).

An environment variable or config file entry is an explicit override: when
set, it is the only candidate for its runtime and auto-detection is skipped. A
`TOOLHIVE_*_SOCKET` variable takes precedence over the config file. A config
file entry only applies to its own runtime, so a stale `podman_socket` rules
out Podman but does not stop Docker or Colima from being detected.

The config file entries persist the overrides in
`$XDG_CONFIG_HOME/toolhive/config.yaml`, which helps when the CLI and the
desktop UI are launched with different environments:

```yaml
container_runtime:
  docker_socket: /run/user/1000/docker.sock
  podman_socket: /run/user/1000/podman/podman.sock
  colima_socket: /home/user/.colima/custom/docker.sock
```

On Windows, `docker_socket` and `podman_socket` take named pipe paths (for
example `\\.\pipe\docker_engine`) and `colima_socket` is ignored.

### Detached Process Model

When running in detached mode (`thv run` without `--foreground`):

```mermaid
sequenceDiagram
    participant User
    participant THV as thv (parent)
    participant THV2 as thv start<br/>(detached child)
    participant Container

    User->>THV: thv run server-name
    THV->>THV: Save RunConfig to state
    THV->>THV2: Fork: thv start --foreground
    Note over THV2: Detached process<br/>with new session
    THV->>User: Return (PID written)
    THV2->>Container: Attach or proxy
    Container->>THV2: MCP traffic
    THV2->>THV2: Apply middleware
    Note over THV2: Runs indefinitely
```

**Key Implementation**:
- `pkg/workloads/manager.go` - `RunWorkloadDetached` method
- Uses `exec.Command` with `SysProcAttr` (`Setsid` on Unix, equivalent flag on Windows) to detach from the parent session
- Redirects stdout/stderr to log file under `$XDG_DATA_HOME/toolhive/logs/<workload>.log`

### File Locations

| Purpose | Path (Linux) | Path (macOS) |
|---------|--------------|--------------|
| State files (RunConfig) | `~/.local/state/toolhive/` | `~/Library/Application Support/toolhive/` |
| Data files (logs, PIDs, secrets, statuses) | `~/.local/share/toolhive/` | `~/Library/Application Support/toolhive/` |
| Config files | `~/.config/toolhive/` | `~/Library/Application Support/toolhive/` |
| Cache files | `~/.cache/toolhive/` | `~/Library/Caches/toolhive/` |

**Implementation**: Uses `adrg/xdg` package for XDG Base Directory compliance.

## Local Mode: UI

### Architecture

```mermaid
graph TB
    User[User] -->|Web Browser| Studio[ToolHive Studio<br/>Web UI]
    Studio -->|REST API| APIServer[thv serve<br/>API Server]
    APIServer -->|Internal| Workloads[Workloads Manager]
    Workloads -->|Runtime API| Runtime[Container Runtime<br/>Docker/Podman/Rancher/Apple]
    Runtime -->|creates| Container[MCP Server Container]
    Container -->|managed by| Proxy[Proxy Process]
    Client[MCP Client] -->|HTTP| Proxy

    style Studio fill:#ba68c8
    style APIServer fill:#90caf9
    style Proxy fill:#81c784
    style Container fill:#ffb74d
```

### How It Works

1. **User starts UI**: ToolHive Studio application launches

2. **Studio spawns API server**: `thv serve --openapi --socket=<path>`
   - Binds a UNIX socket (a named pipe on Windows), not a TCP port, so the API
     is reachable only by local processes — no web page can reach it
   - Exposes RESTful endpoints for workload management

3. **API Server (`pkg/api/server.go`)**:
   - Handles HTTP requests from UI
   - Delegates to Workloads Manager
   - Returns JSON responses

4. **Workload Operations**:
   - Create: `POST /api/v1beta/workloads`
   - List: `GET /api/v1beta/workloads`
   - Stop: `POST /api/v1beta/workloads/{name}/stop`
   - Delete: `DELETE /api/v1beta/workloads/{name}`
   - Logs: `GET /api/v1beta/workloads/{name}/logs`

5. **Runtime Selection**:
   - Picks runtime driver based on environment
   - Docker, Podman, Colima, OrbStack, or Rancher Desktop (same set as CLI mode)
   - Uses driver API to spawn containers

### API Endpoints

Full API documentation available at:
- OpenAPI spec: `pkg/api/openapi.go`
- Interactive docs: `http://localhost:8080/api/doc` (Scalar UI)

**Key endpoints:**
- `/api/v1beta/workloads` - Workload management
- `/api/v1beta/registry` - Registry browsing
- `/api/v1beta/clients` - Client configuration
- `/api/v1beta/groups` - Group management

### Browser protections on a TCP listener

When `thv serve` listens on TCP (`--host`/`--port`) instead of a UNIX socket, a
web page in the user's browser can reach it. Before authentication and before
any handler, the API server (`pkg/api/server.go`, `pkg/api/host_guard.go`)
rejects with HTTP 403:

- **A Host header the server is not served as** (DNS-rebinding protection). A
  page on `attacker.example` that rebinds its name to the API's address is
  same-origin with the API, so its GETs carry no Origin header, but its Host
  header is still `attacker.example`. Accepted host names are `localhost`, any
  loopback IP literal (`127.0.0.0/8` or `::1`, not the IPv4-mapped form
  `::ffff:127.0.0.1`), the `--host` value, and the host of each
  `--allowed-origins` entry, compared case-insensitively with the port and one
  trailing dot ignored; IP literals are compared in canonical form. A request
  with no Host header at all (an HTTP/1.0 health check) passes, since browsers
  always send one. A client that reaches the API through another DNS name or a
  non-loopback IP address (a compose or Kubernetes service name or a LAN
  address with `--host 0.0.0.0`, or `host.docker.internal` from a container on
  Docker Desktop) is rejected with a WARN log; if the API is really served
  under that name or address, bind to it with `--host <address>` or add it
  with `--allowed-origins=http://<name-or-address>:<port>`. On a
  `--host 0.0.0.0` (or `::`) bind, only the configured unspecified address is
  admitted, so `Host: [::]:PORT` is rejected on a `0.0.0.0` bind and
  `Host: 0.0.0.0:PORT` on a `::` bind.

  The check also covers `/health`. A health checker that sends the target's IP
  address as Host gets 403 when that address is not loopback, not the `--host`
  value and not listed: a Kubernetes `httpGet` probe sends the pod IP, cloud
  load-balancer target checks and Docker peers send the container or instance
  IP. Since these addresses change, send a fixed Host instead: set the probe's
  `httpHeaders` to `Host: localhost`, use a `tcpSocket` probe, or use an
  HTTP/1.0 check that sends no Host.
- **An Origin header not on the allowlist.** A loopback bind derives
  `http://localhost:PORT`, `http://127.0.0.1:PORT` and `http://[::1]:PORT`.
  `--allowed-origins` (repeatable) replaces that list, so on a loopback bind
  re-add `http://localhost:PORT` if you still use `/api/doc`. Each entry must
  be `scheme://host[:port]` (http or https, no path, userinfo, `null` or `*`);
  `thv serve` refuses to start otherwise. A non-loopback bind
  without `--allowed-origins` rejects every request that carries an Origin,
  and logs a WARN at startup. So does `--port 0`, whose port is unknown when the
  allowlist is built: the `/api/doc` page then loads, but its requests that
  carry an Origin (POST, PUT, DELETE) are rejected.
- **A request without an Origin header whose `Sec-Fetch-Site` is `cross-site`
  or `same-site`**: a cross-site `<img>`, `<script>` or no-cors `fetch`.
  Browsers send `Sec-Fetch-Site` to loopback and HTTPS origins only, so on a
  plain-HTTP non-loopback bind this check does not fire; protect such a bind
  with authentication (`--oidc-*`).

Non-browser clients (curl, SDKs, scripts) send neither Origin nor
`Sec-Fetch-Site`, so only the Host check applies to them: they are unaffected
when they reach the API as `localhost` or a loopback IP address, but one that
uses another DNS name or a non-loopback IP address gets 403 until that name or
address is the `--host` value or is added with `--allowed-origins`.
The same Origin and `Sec-Fetch-Site` rules guard the `thv llm` localhost proxy,
which admits no browser Origin at all.

### Observability: OTEL Distributed Tracing and Sentry Error Reporting

The API server supports two complementary observability integrations:

#### OpenTelemetry (Distributed Tracing)

`thv serve` reads the global OTEL config (set via `thv config otel set-endpoint`) — the same configuration used by `thv run`. When an OTEL endpoint is configured, the API server:

- Initialises an OTEL provider with service name `thv-api`
- Adds `otelhttp` middleware to extract W3C `traceparent` headers from incoming requests, enabling **distributed tracing** with ToolHive Studio (frontend) and any OTEL-compatible backend
- Exports spans to the configured OTLP endpoint

No new CLI flags are required; all OTEL settings come from `thv config otel`.

#### Sentry (Error Reporting and Span Export)

Sentry is configured separately via CLI flags for error and panic capture. When a Sentry DSN is provided alongside an OTEL endpoint, spans are automatically exported to **both** backends via the Sentry OTEL span processor.

To enable Sentry, pass a DSN when starting the API server:

```bash
thv serve --sentry-dsn "https://...@sentry.io/..." --sentry-environment development
```

Available flags:

| Flag | Env Variable | Description |
|------|-------------|-------------|
| `--sentry-dsn` | `SENTRY_DSN` | Sentry Data Source Name (required to enable) |
| `--sentry-environment` | `SENTRY_ENVIRONMENT` | Environment name (e.g. `production`, `development`) |
| `--sentry-traces-sample-rate` | — | Trace sampling rate, 0.0–1.0 (default: `1.0`) |

When no DSN is configured, all Sentry operations are no-ops with zero overhead.

#### Distributed Tracing with ToolHive Studio

For end-to-end distributed tracing between ToolHive Studio (Electron / Sentry JS SDK) and the API server, enable `propagateTraceparent: true` in the Studio Sentry initialisation. This causes the Sentry JS SDK to send a W3C `traceparent` header alongside `sentry-trace`, which the Go `otelhttp` middleware can extract — correlating frontend and backend spans in Sentry and any configured OTEL backend.

### Differences from CLI Mode

| Aspect | CLI Mode | UI Mode |
|--------|----------|---------|
| **Process Model** | Detached child process | Managed by API server |
| **State Access** | Direct filesystem | Via API server |
| **Authentication** | None (local user) | Optional (configurable) |
| **Middleware Config** | CLI flags or config file | API requests |
| **Runtime Selection** | Automatic detection | User selectable in UI |
| **Distributed Tracing** | None | OTEL (`otelhttp`) via `thv config otel` |
| **Error Reporting** | Local logs only | Optional Sentry integration |

## Kubernetes Mode: Operator

### Architecture

```mermaid
graph TB
    User[User] -->|kubectl apply| K8s[Kubernetes API]
    K8s -->|watch| Operator[thv-operator]
    Operator -->|create| Deploy[Deployment<br/>thv-proxyrunner]
    Operator -->|create| SVC[Service]
    Deploy -->|create| STS[StatefulSet<br/>MCP Server]
    Deploy -->|proxy to| STS
    Client[MCP Client] -->|HTTP| SVC
    SVC -->|route to| Deploy

    style Operator fill:#5c6bc0
    style Deploy fill:#90caf9
    style STS fill:#ffb74d
```

### How It Works

1. **User applies CRD**: `kubectl apply -f mcpserver.yaml`

2. **Operator watches resources** (`cmd/thv-operator/controllers/mcpserver_controller.go`):
   - Watches for `MCPServer` custom resources
   - Reconciles desired state vs actual state

3. **Operator creates Deployment**:
   - Runs `thv-proxyrunner` container
   - Mounts RunConfig as ConfigMap
   - Applies middleware configuration

4. **Proxy runner creates StatefulSet**:
   - Uses Kubernetes API (in-cluster client)
   - Creates StatefulSet with MCP server container
   - Manages container lifecycle

5. **Proxy runner proxies traffic**:
   - Receives requests on exposed port
   - Applies middleware chain
   - Forwards to StatefulSet pod(s)

6. **Operator creates Service**:
   - Exposes proxy runner Deployment
   - LoadBalancer, ClusterIP, or NodePort
   - Routes external traffic to proxy

### Why Two Binaries?

**`thv-operator`** (`cmd/thv-operator/`):
- Watches Kubernetes API for CRDs
- Reconciles desired vs actual state
- Creates Kubernetes resources (Deployments, Services, ConfigMaps)
- Does NOT run the proxy or create containers directly

**`thv-proxyrunner`** (`cmd/thv-proxyrunner/`):
- Runs as a container in the Deployment
- Creates containers via Kubernetes API (StatefulSets)
- Applies middleware and proxies MCP traffic
- Handles transport-specific communication

**Why not use `thv` in Kubernetes?**
- `thv` is optimized for local Docker/Podman API usage
- Kubernetes requires different container creation logic (StatefulSets vs standalone containers)
- Separation of concerns: operator manages K8s resources, proxy-runner manages MCP traffic

### Deployment Pattern

```mermaid
graph LR
    subgraph "Namespace: default"
        Deploy[Deployment<br/>proxy-runner<br/>Replicas: 1]
        SVC[Service<br/>proxy-svc]
        STS[StatefulSet<br/>mcp-server<br/>Replicas: 1]
    end

    Deploy -->|manages| STS
    SVC -->|routes to| Deploy
    Deploy -.->|watches| STS

    style Deploy fill:#90caf9
    style STS fill:#ffb74d
    style SVC fill:#81c784
```

### Custom Resource Definitions

ToolHive provides several CRDs for managing MCP servers in Kubernetes:

- **MCPServer** - Defines an MCP server deployment with container images, transports, and middleware
- **MCPRegistry** - Manages MCP server registries from Git or ConfigMap sources

For complete examples, see the [`examples/operator/mcp-servers/`](../../examples/operator/mcp-servers/) directory, which includes:
- Basic MCP server deployments with different transports (stdio, SSE, streamable-http)
- Authentication configurations (inline OIDC, ConfigMap-based, Kubernetes-native)
- Resource and pod template customizations
- Tool filtering and middleware examples

Full CRD API documentation is available in `docs/operator/crd-api.md`.

### Operator Design Decisions

See [`cmd/thv-operator/DESIGN.md`](../../cmd/thv-operator/DESIGN.md) for detailed decision documentation.

**Key principles:**
- Use CRD attributes for business logic affecting reconciliation
- Use PodTemplateSpec for infrastructure concerns (node selection, resources)
- Separate sync decision logic from sync execution
- Batch status updates to reduce API server load

### State Management

Unlike local mode, Kubernetes mode stores state in:
- **etcd** (via Kubernetes API)
- **ConfigMaps** for RunConfig
- **Secrets** for sensitive data (OIDC client secrets, etc.)
- **Status subresources** for workload state

No local filesystem state required.

### Scaling Considerations

**Proxy runner:**
- Typically runs with 1 replica
- Multiple replicas may be possible with session affinity (not currently tested)
- Note: stdio transport requires single proxy instance due to exclusive stdin/stdout attachment

**MCP server (StatefulSet):**
- Scales independently from proxy (for SSE/Streamable HTTP transports)
- Stable network identities
- Persistent storage can be configured if needed

**Operator:**
- Single instance with leader election
- Watches cluster-wide or namespace-scoped

## Mode-Specific Implementation Details

### Workloads API Abstraction

The workloads API (`pkg/workloads/manager.go`) provides a unified interface across all modes:

```go
type Manager interface {
    RunWorkload(ctx context.Context, runConfig *runner.RunConfig) error
    RunWorkloadDetached(ctx context.Context, runConfig *runner.RunConfig) error
    StopWorkloads(ctx context.Context, names []string) (*errgroup.Group, error)
    DeleteWorkloads(ctx context.Context, names []string) (*errgroup.Group, error)
    ListWorkloads(ctx context.Context, listAll bool, labelFilters ...string) ([]core.Workload, error)
    GetWorkload(ctx context.Context, workloadName string) (core.Workload, error)
    // ... more methods
}
```

**Mode-specific behavior** is abstracted through:
- **Runtime interface** (`pkg/container/runtime/types.go`)
- **Factory pattern** for runtime selection (`pkg/container/factory.go`)

### Runtime Abstraction

```mermaid
classDiagram
    class Runtime {
        <<interface>>
        +DeployWorkload()
        +StopWorkload()
        +RemoveWorkload()
        +ListWorkloads()
        +GetWorkloadInfo()
    }

    class DockerRuntime {
        +DeployWorkload()
        +StopWorkload()
        ...
    }

    class AppleRuntime {
        +DeployWorkload()
        +StopWorkload()
        ...
    }

    class KubernetesRuntime {
        +DeployWorkload()
        +StopWorkload()
        ...
    }

    Runtime <|-- DockerRuntime
    Runtime <|-- AppleRuntime
    Runtime <|-- KubernetesRuntime
```

**Implementation files:**
- Docker: `pkg/container/docker/` (implementation details in Docker engine integration)
- Apple container: `pkg/container/apple/` (wraps `apple/container` 1.0+ CLI on macOS Apple Silicon)
- Kubernetes: Operator uses Kubernetes API directly, not the Runtime interface

### RunConfig Portability

The **RunConfig** format (`pkg/runner/config.go`) is designed to be portable across all modes:

**Local → Local**: Direct JSON export/import via:
- `thv export <workload> <output-file>` → saves RunConfig JSON
- `thv run --from-config <file>` → loads RunConfig JSON

**Local → Kubernetes**: Manual conversion:
- Export RunConfig from local workload
- Convert to MCPServer CRD YAML (tool support planned)
- Apply to cluster

**Kubernetes → Kubernetes**: Direct CRD replication

### Environment Detection

**Implementation**: `pkg/container/runtime/types.go`

ToolHive automatically detects runtime environment:

```go
func IsKubernetesRuntime() bool {
    // Check TOOLHIVE_RUNTIME env var
    if runtimeEnv := os.Getenv("TOOLHIVE_RUNTIME"); runtimeEnv == "kubernetes" {
        return true
    }
    // Check if running in K8s pod
    return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}
```

This allows the same codebase to behave appropriately in different environments.

## Choosing a Deployment Mode

### Use Local CLI Mode When:
- Developing MCP servers locally
- Quick testing and iteration
- Single-user environment
- No need for web UI

### Use Local UI Mode When:
- Non-technical users need access
- Visual management preferred
- Local development with GUI
- Multiple users on same machine (API can be shared)

### Use Kubernetes Mode When:
- Production deployments
- Multi-tenant requirements
- Need horizontal scaling
- HA and resilience required
- Integration with existing K8s infrastructure
- Centralized management of many MCP servers

## Migration Paths

### Local → Kubernetes

1. Export RunConfig: `thv export my-server runconfig.json`
2. Convert to MCPServer CRD (manual or tool-assisted)
3. Apply to cluster: `kubectl apply -f mcpserver.yaml`

### Kubernetes → Local

1. Get MCPServer spec: `kubectl get mcpserver my-server -o yaml`
2. Extract relevant fields to RunConfig format
3. Import locally: `thv run --from-config runconfig.json`

## Related Documentation

- [Core Concepts](02-core-concepts.md) - Workloads, transports, and more
- [Transport Architecture](03-transport-architecture.md) - How proxying works
- [RunConfig and Permissions](05-runconfig-and-permissions.md) - Configuration format
- [Operator Architecture](09-operator-architecture.md) - Kubernetes operator details
- [Groups](07-groups.md) - Logical grouping of servers across deployment modes
- [Virtual MCP Server Architecture](10-virtual-mcp-architecture.md) - Aggregating backends as a deployment pattern
