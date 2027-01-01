# RunConfig and Permission Profiles

This document describes ToolHive's configuration format (RunConfig) and security model (Permission Profiles). These are fundamental to understanding how workloads are configured and secured.

## RunConfig Overview

**RunConfig** is ToolHive's standard, portable configuration format for MCP servers. It is:

- **Serializable**: JSON and YAML formats
- **Versioned**: Schema evolution with migration support
- **Portable**: Export from one system, import to another
- **Complete**: Contains everything needed to run a workload
- **Part of API contract**: Format stability guaranteed

**Implementation**: `pkg/runner/config.go`

**Current schema version**: `v0.1.0` (`pkg/runner/config.go`)

## RunConfig Structure

### Core Fields

The complete `RunConfig` struct is defined in `pkg/runner/config.go`.

**Key field categories:**
- **Identity**: `name`, `containerName`, `baseName` - Workload identifiers
- **What to run**: `image` or `remoteURL` - Container image or remote endpoint
- **Transport**: `transport`, `host`, `port`, `targetPort`, `proxyMode` - Communication configuration
- **Execution**: `cmdArgs`, `envVars` - Runtime parameters
- **Security**: `permissionProfile`, `isolateNetwork` - Permission boundaries
- **Middleware**: `oidcConfig`, `authzConfig`, `auditConfig`, `middlewareConfigs` - Request processing
- **Tool filtering**: `toolsFilter`, `toolsOverride` - Tool control
- **Storage**: `volumes`, `secrets` - Data and credentials
- **Grouping**: `group` - Logical organization
- **Runtime configuration**: `runtimeConfig` - Base image and package customization for protocol schemes
- **Platform-specific**: `k8sPodTemplatePatch`, `containerLabels` - Runtime-specific options

### Field Category Details

#### Identity Fields

| Field | Purpose | Example |
|-------|---------|---------|
| `Name` | User-facing workload name | `"my-weather-server"` |
| `ContainerName` | Container/workload identifier | `"thv-my-weather-server-abc123"` |
| `BaseName` | Sanitized base name | `"my-weather-server"` |

**Name sanitization**: Special characters replaced with `-`, reserved words handled

**Implementation**: `pkg/workloads/naming/naming.go`

#### What to Run

**Container-based workload:**
```json
{
  "image": "ghcr.io/example/mcp-server:latest",
  "cmd_args": ["--verbose"]
}
```

**Remote workload:**
```json
{
  "remote_url": "https://mcp.example.com/sse",
  "remote_auth_config": {
    "client_id": "...",
    "issuer": "https://auth.example.com"
  }
}
```

**Implementation**: `pkg/runner/config.go`

#### Runtime Configuration

**Purpose**: Customize base images and build packages for protocol scheme workloads (`uvx://`, `npx://`, `go://`)

**When used**: Only applies when using protocol schemes that auto-generate container images

**Structure:**
```json
{
  "runtime_config": {
    "builder_image": "golang:1.24-alpine",
    "additional_packages": ["gcc", "musl-dev"]
  }
}
```

**Fields:**
- `builder_image`: Override the default base image for the builder stage
  - Go: Default `golang:1.27-alpine`
  - Node: Default `node:24-alpine`
  - Python: Default `python:3.14-slim`
- `additional_packages`: Extra packages to install during the build and runtime stages (e.g., build tools, libraries)

**CLI usage:**
```bash
# Override Go version
thv run go://github.com/example/server --runtime-image golang:1.23-alpine

# Add build dependencies
thv run uvx://mcp-server \
  --runtime-image python:3.11-slim \
  --runtime-add-package gcc \
  --runtime-add-package musl-dev
```

**Configuration priority** (highest to lowest):
1. Per-workload override in `RunConfig.RuntimeConfig`
2. User config file (`$XDG_CONFIG_HOME/toolhive/config.yaml` `runtimeConfigs` map)
3. Built-in defaults

**Note**: For Go workloads, only the builder image is configurable. The runtime stage always uses `alpine:3.23` for simplicity and security.

**Implementation**: `pkg/runner/config.go`, `pkg/container/templates/runtime_config.go`

#### Transport Configuration

**Stdio transport:**
```json
{
  "transport": "stdio",
  "host": "127.0.0.1",
  "port": 8080,
  "proxy_mode": "streamable-http",
  "max_request_body_size": 8388608,
  "proxy_read_timeout": "45s"
}
```

**SSE/Streamable HTTP transport:**
```json
{
  "transport": "sse",
  "host": "127.0.0.1",
  "port": 8080,
  "target_port": 3000,
  "target_host": "127.0.0.1"
}
```

**Fields:**
- `transport`: `stdio`, `sse`, or `streamable-http`
- `host`: Proxy listen address (default: `127.0.0.1`)
- `port`: Proxy listen port (host side)
- `target_port`: Container port (SSE/Streamable only)
- `target_host`: Container host (default: `127.0.0.1`)
- `proxy_mode`: For stdio: `sse` or `streamable-http`
- `max_request_body_size`: Maximum inbound MCP request body size in bytes; omitted or zero uses the 8 MiB default
- `proxy_read_timeout`: Maximum time to read a complete client request, as a Go duration string; omitted or zero uses the secure 30-second default

**Implementation**: `pkg/runner/config.go`

#### Environment Variables

**Sources:**
1. Direct specification via configuration
2. Environment files
3. Environment directories
4. Secret references

**Merge order:**
1. Environment file variables
2. Environment directory variables
3. User-provided environment variables
4. Transport-specific variables (overwrites existing) - `MCP_TRANSPORT`, `MCP_PORT`, etc.
5. Secret-derived variables (overwrites existing at runtime)

**Architecture reasoning**: Environment files and directories form the base layer, user-provided variables overwrite them for explicit control, transport variables overwrite to ensure correct MCP protocol configuration, and secrets overwrite last to guarantee sensitive values take final precedence.

**Format:**
```json
{
  "env_vars": {
    "API_KEY": "value",
    "LOG_LEVEL": "debug",
    "MCP_TRANSPORT": "sse",
    "MCP_PORT": "3000"
  }
}
```

**Implementation**: `pkg/runner/config.go`

#### Volumes

**Format**: `"host-path:container-path[:ro]"`

**Example:**
```json
{
  "volumes": [
    "/home/user/data:/data:ro",
    "/tmp:/tmp"
  ]
}
```

**Relative paths**: Resolved relative to current directory

**Implementation**: `pkg/runner/config.go`

**Hiding paths with `.thvignore`** (Docker-compatible runtimes: Docker, Podman, Colima): when a mounted
directory contains a `.thvignore` file, or a global ignore file exists at
`$XDG_CONFIG_HOME/toolhive/thvignore` and `--ignore-globally` is on (the
default), each path a pattern matches is covered in the container by an empty
file or directory bind-mounted over it. Patterns use `filepath.Match` syntax;
a trailing `/` matches directories only. Patterns that reach outside the
mount, or match the mount itself, are skipped with a warning. A mount of a
single file has no ignore file and is mounted as is.

Workloads created through the API get the same processing, with global
patterns on. An edit through the API keeps the ignore settings the workload
was saved with, and a workload saved without any gets those defaults.

The workload is not started when a listed path cannot be hidden: when an
ignore file exists but cannot be read, holds a malformed pattern (the error
names the file and line), or when the empty file or directory for an overlay
cannot be created. Matching runs as the current user, so a path below a
subdirectory that user cannot read is not found and is not hidden. In the
default detached mode `thv run` itself returns before the workload starts;
the error appears as the `error` status in `thv list` and in `thv logs
<name> --proxy`. A malformed global pattern affects every run with a mount; fix the
file or pass `--ignore-globally=false`.

**Implementation**: `pkg/ignore/processor.go`, `pkg/container/docker/client.go`

#### Secrets

**Format**: `"<secret-name>,target=<ENV_VAR>"`

**Example:**
```json
{
  "secrets": [
    "api-key,target=API_KEY",
    "db-password,target=DB_PASSWORD"
  ]
}
```

**Secret providers:**
- `encrypted`: Encrypted local storage
- `1password`: 1Password SDK integration
- `environment`: Environment variable provider

**Note**: There is no automatic default provider. Users must run `thv secret setup` to configure a provider before using secrets functionality.

**Implementation**: `pkg/runner/config.go`

### Middleware Configuration

**Structure:**
```json
{
  "middleware_configs": [
    {
      "type": "auth",
      "parameters": {
        "oidcConfig": {
          "issuer": "https://accounts.google.com",
          "audience": "my-app"
        }
      }
    },
    {
      "type": "authorization",
      "parameters": {
        "policies": "permit(...);"
      }
    }
  ]
}
```

**Middleware types** (registered in `GetSupportedMiddlewareFactories` in `pkg/runner/middleware.go`):
- `auth` - JWT authentication
- `tokenexchange` - OAuth 2.0 token exchange (RFC 8693)
- `upstreamswap` - Swap ToolHive JWTs for upstream IdP tokens (embedded auth server)
- `awssts` - AWS STS credential exchange
- `obo` - On-Behalf-Of token flow
- `mcp-parser` - Parse JSON-RPC (always present)
- `tool-filter` - Filter tool lists
- `tool-call-filter` - Filter tool calls
- `ratelimit` - Request rate limiting
- `usagemetrics` - Usage telemetry
- `telemetry` - OpenTelemetry
- `authorization` - Cedar authorization
- `audit` - Request logging
- `recovery` - Panic recovery
- `header-forward` - Forward request headers to upstream (constant: `HeaderForwardMiddlewareName`)
- `validating-webhook` - Validating admission webhook
- `mutating-webhook` - Mutating admission webhook
- `instructions` - Set the instructions of `initialize` and `server/discover` results

**Implementation**: `pkg/runner/config.go`, `pkg/transport/types/transport.go`

### Tool Filtering

**Filter specific tools:**
```json
{
  "tools_filter": ["web-search", "calculator"]
}
```

**Override tool names/descriptions:**
```json
{
  "tools_override": {
    "web-search": {
      "name": "google-search",
      "description": "Search Google for information"
    },
    "calculator": {
      "description": "Perform mathematical calculations"
    }
  }
}
```

**Implementation**: `pkg/runner/config.go`

### Instructions

**Add text to the instructions the server returns:**
```json
{
  "instructions": {
    "mode": "append",
    "value": "Label any output that includes customer data."
  }
}
```

`mode` is `replace`, `append` (the default) or `prepend`. See [Instructions Middleware](../middleware.md#13-instructions-middleware).

A RunConfig written by `thv run` holds the setting twice: as `instructions`, and as the `instructions` entry in `middleware_configs` that the proxy builds its chain from. When that entry is present it is what takes effect, so editing or removing `instructions` alone in an exported config changes nothing. `tools_filter` and the other middleware the CLI builds behave the same way.

**Implementation**: `pkg/mcp/instructions`, `pkg/mcp/instructions_middleware.go`

## RunConfig Lifecycle

### Creation

**From command line:**
```bash
thv run ghcr.io/example/mcp-server:latest \
  --transport sse \
  --port 8080 \
  --permission-profile network \
  --env API_KEY=value
```

ToolHive constructs RunConfig internally:

**Implementation**: `cmd/thv/app/run.go`, `pkg/runner/config.go`

### Serialization

**Write to file:**
```go
config.WriteJSON(writer)
```

**Read from file:**
```go
config, err := runner.ReadJSON(reader)
```

**Schema validation:**
- Version field checked
- Unknown fields ignored (forward compatibility)
- Required fields validated

**Implementation**: `pkg/runner/config.go`

### State Storage

**Location:**
- Linux: `~/.local/state/toolhive/runconfigs/<workload-name>.json`
- macOS: `~/Library/Application Support/toolhive/runconfigs/<workload-name>.json`

**Saved automatically:**
- On workload creation
- On configuration update
- Used for restart

**Implementation**: `pkg/runner/config.go`, `pkg/state/`

### Export/Import

RunConfig serialization enables portability across systems and deployment contexts.

**Export architecture:**
- Serializes complete workload configuration to JSON
- Includes all runtime parameters, permissions, middleware
- Excludes secret values (only secret references included)

**Import architecture:**
- Deserializes JSON to RunConfig struct
- Validates schema version compatibility
- Resolves secrets at import time from configured provider
- Validates ownership against any existing saved workload before modifying state (rejecting remote/local type mismatches, container-name collisions, and cross-runtime overwrites)

**Import transactions (`pkg/state/importtx`):**
`thv run --from-config` uses a per-workload write-ahead transaction journal so a failed or crashed import never corrupts an existing workload's saved configuration or leaks migrated secrets:

1. **Cross-process lock:** Writers (`--from-config`, ordinary `thv run`/API/TUI saves via `workloads.SaveRunConfigCoordinated`, and `MoveToGroup`) acquire a per-workload lock under `$XDG_STATE_HOME/toolhive/import-locks/`.
2. **Prepare:** `PrepareLocked` inspects `$XDG_STATE_HOME/toolhive/import-pending/<hash>.json`. An active import whose owner PID is alive causes concurrent writers to fail with HTTP 409 Conflict; an abandoned journal from a dead PID is rolled back via compare-and-swap before proceeding.
3. **Stage, save, seal:** `StageLocked` writes the previous config/status bytes, newly migrated secret names, and SHA-256 digest of the intended config before `SaveState`. `SealLocked` verifies the on-disk digest matches what was staged.
4. **Detached handoff:** For detached imports, the parent passes `TOOLHIVE_IMPORT_ATTEMPT_ID` and `TOOLHIVE_IMPORT_WORKLOAD` to the spawned child and updates the journal PID before releasing the lock (`UpdatePIDLocked`); if handoff fails, the parent stops the child best-effort and rolls back immediately. The child calls `Claim` before starting.
5. **Commit or CAS rollback:** Reaching `WorkloadStatusRunning` commits and removes the pending journal (`Commit`). Any startup failure before commit calls `Rollback`, which restores the prior config/status and cleans up migrated secrets only when the on-disk config still matches the transaction's SHA-256 digest (compare-and-swap), so a superseding config is never overwritten.

**Use cases:**
- Configuration sharing between environments
- Workload backup and restore
- System migration
- CI/CD automation

**Implementation**: `cmd/thv/app/export.go`, `cmd/thv/app/run.go`, `pkg/runner/config.go`, `pkg/state/importtx/`

## Permission Profiles

Permission profiles define security boundaries for MCP servers using a defense-in-depth approach:

1. **Filesystem isolation** - Control read/write access
2. **Network isolation** - Control inbound/outbound connections
3. **Privilege isolation** - Avoid privileged mode

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

### Profile Structure

```go
type Profile struct {
    Name       string              `json:"name,omitempty"`
    Read       []MountDeclaration  `json:"read,omitempty"`
    Write      []MountDeclaration  `json:"write,omitempty"`
    Network    *NetworkPermissions `json:"network,omitempty"`
    Privileged bool                `json:"privileged,omitempty"`
}
```

`NetworkPermissions` also carries a `Mode` field (`"host"`, `"bridge"`, `"none"`) that selects the container runtime network mode; when empty, the runtime default is used. Network isolation is only enforceable in bridge mode; see [Network isolation requires bridge networking](#network-isolation-requires-bridge-networking).

### Filesystem Permissions

#### Mount Declarations

Three formats supported:

1. **Single path**: Same path on host and container
   ```json
   {"read": ["/home/user/data"]}
   ```
   Mounts `/home/user/data` → `/home/user/data` (read-only)

2. **Host:Container**: Different paths
   ```json
   {"read": ["/home/user/data:/data"]}
   ```
   Mounts `/home/user/data` → `/data` (read-only)

3. **Resource URI**: Named resources
   ```json
   {"read": ["volume://my-data:/data"]}
   ```
   Mounts volume `my-data` → `/data` (read-only)

**Windows path handling:**
- Windows paths allowed as host paths (left side of colon)
- Windows paths rejected as container paths (right side of colon)
- Architectural reason: Containers run Linux internally, requiring Linux-style paths
- Example: `C:\Users\name\data:/data` (Windows host → Linux container path)

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

#### Read vs Write

**Read mounts:**
- Mounted as read-only
- Container cannot modify files
- Use for configuration, input data

**Write mounts:**
- Mounted as read-write
- Container can create/modify/delete files
- Use for output data, logs, caches

**Example:**
```json
{
  "read": ["/home/user/config:/config"],
  "write": ["/home/user/output:/output"]
}
```

#### Security Considerations

**Path traversal prevention:**
- Mount declarations validated for `..` and null bytes
- Command injection patterns rejected
- Windows paths handled specially

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

### Network Permissions

#### Outbound Connections

**Allow all (insecure):**
```json
{
  "network": {
    "outbound": {
      "insecure_allow_all": true
    }
  }
}
```

With network isolation, this allows any host, including LAN, VPN and other
private addresses, but not loopback, link-local or cloud metadata addresses, nor
the container runtime's own networks unless the workload runs with
`--allow-docker-gateway` (see
[Private and metadata destinations](#private-and-metadata-destinations)).

**Whitelist hosts:**
```json
{
  "network": {
    "outbound": {
      "allow_host": ["api.example.com", "*.google.com"]
    }
  }
}
```

Entries match the host the workload asks the egress proxy for, as text. A
request for an IP address matches only if that address is itself listed; the
proxy does not look up the address's reverse DNS name to match it against a
host-name entry. Both the Squid and Envoy backends behave this way. A
`*.example.com` entry matches the domain's subdomains on both backends; Squid's
`dstdomain` does not read `*.` as a wildcard, so ToolHive writes it there as
`.example.com`.

**Whitelist ports:**
```json
{
  "network": {
    "outbound": {
      "allow_port": [80, 443, 8080]
    }
  }
}
```

**Combined:**
```json
{
  "network": {
    "outbound": {
      "allow_host": ["api.example.com"],
      "allow_port": [443]
    }
  }
}
```

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

#### Inbound Connections

`network.inbound.allow_host` has no effect. It used to be a `Host` header
allowlist on the Squid ingress of a network-isolated workload, which let other
containers call the MCP server directly by a listed name. Both ingress proxies
now admit only the workload's own proxy runner, by its ingress token, and check
no `Host` header (see [Ingress token](#ingress-token)). Clients reach the MCP
server through the proxy runner's URL (`thv list`). Profiles that still set
`allow_host` are accepted; the field is ignored.

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

#### Network Isolation

When `isolate_network: true` in RunConfig:

1. Container runs in isolated network
2. No direct internet access by default; HTTP(S) leaves only through the egress proxy
3. Egress proxy enforces whitelist
4. Only allowed hosts/ports reachable for HTTP(S) sent through the proxy (DNS is not
   restricted, see [below](#dns-is-not-restricted-by-the-permission-profile))

**Egress proxy implementation:**
- Standard HTTP/HTTPS forward proxy (Squid)
- Configured via HTTP_PROXY/HTTPS_PROXY environment variables
- DNS served to the workload by a `<name>-dns` sidecar (dnsmasq)
- ACL-based filtering of hosts and ports

**Implementation**: `pkg/container/internal/netproxy/`, `pkg/container/docker/`, `pkg/container/apple/`, `pkg/networking/`

##### DNS is not restricted by the permission profile

On Docker and Podman, an isolated workload's only resolver is the `<name>-dns` sidecar
(`createDnsContainer` in `pkg/container/docker/client.go`). The sidecar is
attached to the workload's internal network and to `toolhive-external`, and it
is created the same way for every permission profile: only the egress proxy
reads `permissionProfile.Network`. As a result, `--permission-profile none`, a
custom profile, and a registry entry's `allow_host` list restrict HTTP(S)
egress through the proxy but not DNS. The workload can still resolve arbitrary
names, and DNS queries can carry data to an outside name server (DNS
tunnelling). Resolving a name does not let the workload connect to it:
connections still go through the egress proxy and its rules. What leaks is the
lookups themselves and anything encoded in the queried names. These queries do not pass through the egress proxy and do not
appear in its access log. See
[#7537](https://github.com/stacklok/toolhive/issues/7537).

##### Host isolation of the internal network

The egress proxy only sees traffic from clients that honor `HTTP_PROXY`. A
workload that opens raw sockets is contained by its internal network instead.
Docker's `internal` flag stops traffic from being forwarded off the bridge, but
on its own the host keeps the bridge's gateway address, so a workload could
connect directly to any host service listening on that address or on a wildcard
address such as `0.0.0.0`.

On Docker (including Colima), ToolHive therefore creates the internal network
with the bridge driver options `gateway_mode_ipv4=isolated`,
`gateway_mode_ipv6=isolated` and `inhibit_ipv4=true`, which leave the host with
no address on the bridge. Containers on the network still reach each other,
which is all the DNS, egress and ingress sidecars need.

| Docker Engine | Result |
| --- | --- |
| 28 and later | No host address on the bridge in either address family |
| 27 | Rejects gateway mode `isolated`; ToolHive retries with `inhibit_ipv4` and logs a `WARN`. No host IPv4 address; the host stays reachable over IPv6 only if the daemon enables IPv6 on new networks |
| 26 and earlier | Ignores gateway mode `isolated`; `inhibit_ipv4` removes the host IPv4 address. Networks created by ToolHive have no IPv6 on these engines |

Docker cannot change these options on an existing network, so ToolHive logs a
`WARN` naming the network each time it reuses one that leaves the host
reachable:

- A network created by an earlier ToolHive version keeps its gateway until the
  workload is removed and run again.
- A network created on Docker Engine 27 with IPv6 enabled keeps the host
  reachable over IPv6. Running the workload again on the same engine creates
  the same network; the warning says to upgrade Docker Engine to 28 or later
  and recreate the network.

Podman networks are created without these options.

Explicit host access does not use this path: `--allow-docker-gateway` permits
the host through the egress proxy, which sits on the external network.

##### Host gateway protection (Docker and Podman)

For isolated bridge workloads, both Squid and Envoy block host access by default,
including when outbound permissions allow all traffic. The shared protected set
contains all daemon bridge gateway IPs, the addresses of the host's own network
interfaces, and the names `host.docker.internal`,
`gateway.docker.internal`, and `host.containers.internal`. It also contains
every address mapped to those names in the running DNS sidecar's `/etc/hosts`;
these addresses need not be bridge gateways and are not a fixed link-local IP or
subnet. On Docker Desktop, for example, `host.docker.internal` is the VM host
address (such as `192.168.65.254`), which reaches host loopback services but is
not the gateway of any bridge network. Squid checks destination IPs before
outbound allows; Envoy applies both authority matching and resolved-address
filtering.

The host interface addresses come from the machine ToolHive runs on
(`net.InterfaceAddrs`), so a workload cannot reach host services bound to
`0.0.0.0` or to a LAN, Wi-Fi, VPN or public address of the host. Loopback,
link-local and unspecified addresses are left out because the egress proxy
refuses those ranges anyway, and multicast addresses because they are never a
TCP destination. When the container runtime runs in a VM (Docker Desktop,
Colima, Podman machine) or behind a remote `DOCKER_HOST`, or ToolHive itself
runs in a container, these are not the runtime host's addresses. A discovery
failure fails deployment.

The host interface addresses are deny-only. With `--allow-docker-gateway` the
protected set is allowed on any port ahead of the profile, so ToolHive leaves
them out of it, and the profile decides about them as about any other
address.

Host discovery reads the running DNS sidecar's `/etc/hosts` through the runtime
archive API before proxy or MCP setup. ToolHive uses `dockurr/dnsmasq:latest` in
bridge mode with the same endpoint map as its proxies, without mounts. Podman
writes `host.containers.internal` itself. On Docker, which resolves
`host.docker.internal` through its DNS rather than the hosts file, the sidecar
is created with the extra hosts entry `host.docker.internal:host-gateway`, so the
daemon writes its own host address into the file. A sidecar that lacks this
entry is recreated rather than reused. Workload mounts do not propagate to
sidecars. Runtime-generated hosts are a prerequisite: ToolHive does not configure
image-owned hosts or disable runtime hosts management. Rootless sidecars use the
same runtime host endpoint; all bridge gateways cover rootful Podman's gateway
selection. Proxy image selection and image entrypoints are unchanged.

The runtime's own alias must be present with a valid address:
`host.containers.internal` on Podman, `host.docker.internal` on Docker. The other
names are protected when present. Missing/malformed/oversized hosts data or runtime read failures
fail deployment with an error, **even with `--allow-docker-gateway`**. The archive
read is bounded in size and time, with no host DNS, process-host filesystem, or
hardcoded-address fallback. No extra discovery container is created.

`--allow-docker-gateway` explicitly allows the same hostnames and exact IPs on
**any port**, for Podman as well as Docker. Merely adding a host alias to an
outbound allowlist does not override the default host deny. Previously, Podman
host aliases resolving to non-bridge IPs could escape that protection; they now
require this explicit opt-in. Under a profile that allows any host, and for
wildcard `allow_host` matches, it also lifts the refusal of the runtime's bridge
subnets (see [Private and metadata destinations](#private-and-metadata-destinations)).

This policy is a **deployment-time snapshot**, taken after DNS startup (including
any startup network recreation), not continuous runtime discovery. Redeploy
isolated workloads after changing runtime host mappings, rootless network
configuration, bridge networks, or the host's interface addresses. Restarting
an existing container alone does not refresh policy. Docker retains its bridge-discovery path without the hosts
archive read; Kubernetes uses its separate network policy path.

##### Ingress token

The DNS, egress and ingress sidecars of every isolated workload join one bridge
network, `toolhive-external`, which gives them a route out. Workloads without
network isolation join it too when they run in bridge mode (the default; `host`,
`none` and other custom network modes do not join it), and on it they can open
connections to each other. The ingress publishes its port on `127.0.0.1` only, but that limits who
reaches it from the host, not from other containers. Other clients can also
reach the published port the way the host does:

- Containers on `toolhive-external`, directly or through their own egress
  proxy, by the ingress container's name or address.
- Containers on other bridge networks, where the runtime forwards traffic to
  published ports (observed on Docker Desktop 29.9.3; netavark on Podman),
  including containers ToolHive does not manage.
- On Docker Desktop, Podman machine and Colima/Lima, the host aliases
  (`host.docker.internal`, `host.containers.internal`) forward to the host's
  loopback, where the ingress port is published. Workloads without isolation,
  and isolated workloads run with `--allow-docker-gateway`, can use them.
- Containers in host network mode, and local processes, which reach the
  loopback port directly.

Any of them could call the MCP server without passing its proxy runner, and so
without its authentication, authorization, tool filter and audit.

Every time the runtime deploys a network-isolated HTTP workload with an ingress
proxy, it generates a random token (256 bits from `crypto/rand`, hex-encoded)
and returns it to the proxy runner in `DeployWorkloadOptions.IngressToken`. The
ingress requires it in the `X-ToolHive-Ingress-Token` header of every request
and removes the header before the request reaches
the MCP server: Squid with a `req_header` ACL and
`request_header_access ... deny all`, Envoy with an RBAC header match and
`request_headers_to_remove`. A request without the token gets `403 Forbidden`.
The proxy runner sends the token on every request to the ingress, including
health checks and session re-initialization, and overwrites any value a client
supplies. Those requests never go through an HTTP proxy from the runner's
environment (`HTTP_PROXY`), even when `--target-host` is a name, so the token
goes only to the ingress. Only the proxy runner is given the token, so this
closes every path above, whatever address the request arrives from. The
ingress checks that the token is present, not which process sent the request:
anything that reads the token (see below) gets through as the runner does.

A health check that the ingress itself refuses fails, so a stale or mismatched
token (for example after another proxy runner recreated the ingress) makes
`/health` report the workload unhealthy instead of staying green while every
MCP request fails. The runner tells the ingress's refusal from a `403` the MCP
server returns, which still counts as healthy: both ingresses add
`X-ToolHive-Ingress-Refused: true` to their own refusals (Squid with
`reply_header_add` on every reply to a request without the token, Envoy with a
`local_reply_config` mapper on its local `403`) and strip that header from the
MCP server's responses. A `403` that an MCP server's own Squid or Envoy sends,
with `X-Squid-Error` or `RBAC: access denied`, therefore still counts as
healthy.

Neither ingress checks the `Host` header, so the proxy runner is admitted
whatever `--target-host` it uses, and `inbound.allow_host` has no effect. A
`Host` check cannot keep other clients out, since a client chooses the header;
Squid's former allowlist also admitted `127.0.0.1` by resolved address, which
let a DNS-rebinding page send a `Host` such as `127.0.0.1.nip.io`. The token
refuses such requests, as it refuses every request that does not come from the
proxy runner.

The ingress also keeps the token from leaking back out:

- Squid's packaged error templates print the request, headers included, for
  some errors (`%R` in `ERR_INVALID_REQ` and `ERR_INVALID_RESP`, and `%W` with
  `email_err_data`). The proxy runner passes error bodies through to the MCP
  client, so a client of the proxy runner could read the token from an error
  page. The ingress therefore sets `email_err_data off`, points
  `error_directory` at the packaged templates' path, and mounts an empty
  read-only tmpfs there (or an empty tmpfs with default options on
  `apple/container` 1.0.x–1.2.2, which does not parse `--tmpfs` options), so
  every error gets Squid's built-in static page
  (`Internal Error: Missing Template ERR_...`) with the status code unchanged.
  Envoy's local replies (`RBAC: access denied`, `upstream connect error ...`) do
  not include request headers.
- CONNECT is refused, since header stripping does not apply inside a tunnel.
  Squid's accelerator port already rejects it (405); an explicit
  `http_access deny` rule backs that up. Envoy has no CONNECT route (404).
- TRACE is refused on Squid (`http_access deny`, before the token rule): Squid
  answers a TRACE with `Max-Forwards: 0` itself and echoes the request headers.
  The proxy runner does not forward TRACE either.

The token lives only in the proxy runner's memory and in the ingress proxy's
configuration file (Squid config or Envoy bootstrap). ToolHive writes that file
into a new directory below `$XDG_STATE_HOME/toolhive/proxy-configs` on every
deployment (`proxy-*`, mode `0700`) and bind-mounts the file into the
container. The egress Squid config and its error page are written the same
way. ToolHive refuses to use the directory unless it and its parent are owned
by the current user and not writable by others, and passes the runtime a path
with no symlinks in it. The file itself is `0644` so that the proxy user in the
container can read it through the mount, but other local users cannot reach it
through the private directory. Processes running as the same user, and
workloads whose permission profile mounts the state directory or one of its
parents, can still read the token and so reach the ingress without the proxy
runner. The new path on every deployment makes ToolHive recreate the proxy
rather than reuse one with an old token. A file is removed only when its proxy
fails to start; a leftover file holds the token of an ingress that no longer
runs, and stays in the state directory until removed by hand.

The token is not stored in the run configuration, labels or any state store,
and it is never logged. No restart path needs it back: every start of the proxy
runner deploys the workload again, which writes a new configuration and
recreates the ingress with a new token. If the ingress container restarts on
its own, it keeps its configuration and token, and the running proxy runner
keeps working. The runtime sets the token only when it creates an ingress proxy,
so the proxy runner never sends it to an MCP server directly; `DeployWorkload`
clears any token left in reused options first, and both ingress proxies refuse
to start with a token that is not 64 hex characters, since an empty one would
admit a request with an empty header.

The token protects the ingress only. The egress proxy and network-mode rules
below close the paths to the MCP container that do not pass the ingress. The
container port of a workload without network isolation, which has no ingress,
stays reachable from other containers on `toolhive-external`.

These rules apply when ToolHive deploys the workload. A workload started by an
earlier version keeps its old proxies until it is stopped and started again
(`thv stop <name>`, then `thv start <name>`); `thv restart` does nothing to a
workload that is still running.

##### Egress clients and network modes

**Clients.** The egress proxy admits only clients on the workload's internal
network, where the workload reaches it (Squid `src` ACL, Envoy RBAC on
`direct_remote_ip`, before any other rule). The egress proxy also sits on that
internal network, next to the MCP container. Without this rule, any container on
`toolhive-external` could send `GET http://<mcp-container>:<port>/` through
another workload's egress proxy and reach that MCP server directly, without its
ingress or proxy runner, or use the other workload's egress policy as its own.
ToolHive reads the internal network's subnets once the DNS sidecar is running
and fails the deployment if the network reports no subnet.

**Network modes.** ToolHive also refuses network modes that reach into its own
containers or networks: `container:<name>` naming a container ToolHive manages
(for example another workload's ingress, which sits on that workload's internal
network, or the MCP container of a workload without isolation), and a mode
naming a network ToolHive manages (by name, any name starting with `toolhive-`
even if ToolHive did not create it, label or ID). The check runs for every
Docker deployment, with or without network isolation, so a saved run
configuration with such a mode fails on its next start. Other custom modes are
allowed.

**Changes for existing workloads** (after `thv stop` and `thv start`):

- Requests to the ingress port that do not come through the workload's proxy
  runner get `403 Forbidden`.
- Containers other than the workload can no longer use its egress proxy.
- Workloads whose network mode names a ToolHive container or network fail to
  deploy, with or without network isolation.
- `inbound.allow_host` no longer lets other containers call the MCP server
  through the ingress.

##### Private and metadata destinations

The egress proxy refuses some destination addresses before any allow rule when
the permission profile allows any host: `insecure_allow_all` (as the built-in
`network` profile does, which images without registry metadata and `npx://`,
`uvx://` and `go://` builds get by default), `allow_port` without `allow_host`,
or, on the Squid backend, a profile with no `network` section. An `outbound`
section with neither hosts nor ports (the built-in `none` profile) denies
everything on both backends and is not affected. The list holds only
destinations no workload has a reason to reach:

| Addresses | Refused |
| --- | --- |
| Loopback and "this network": `0.0.0.0/8`, `127.0.0.0/8`, `::`, `::1` | Always |
| Link-local and cloud metadata: `169.254.0.0/16` (instance metadata at `169.254.169.254`, ECS task credentials, the EKS Pod Identity agent), `fe80::/10`, `100.100.100.200` (Alibaba), `168.63.129.16` (Azure WireServer), `192.0.0.192` (Oracle), `fd00:ec2::254` (AWS over IPv6) | Always |
| The container runtime's own networks: the subnets of every bridge network (`toolhive-external`, the workloads' internal networks, the default bridge), read from the runtime together with the gateways when the workload is deployed | Unless `--allow-docker-gateway` (API field `allow_docker_gateway`) |
| Docker gateways, host aliases and the host's own interface addresses | Unless `--allow-docker-gateway` (see [Host gateway protection](#host-gateway-protection-docker-and-podman)), for every profile |

Every IPv4 range is also refused in the IPv6 forms that embed it, which reach
the IPv4 address through a translator or tunnel. On Envoy these are
IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96` and 6to4 `2002::/16`, so the
result does not depend on how Envoy treats an IPv6 literal; Envoy resolves IPv4
only, so these are dormant today. Squid matches an IPv4-mapped address against
the IPv4 range itself, and its `dst` ACL lists the NAT64, 6to4 and
IPv4-compatible (`::a.b.c.d`) forms. They matter only where the host has IPv6
egress and a NAT64 or 6to4 path.

Under `--allow-docker-gateway` the gateway addresses are cut out of the refused
ranges, so a gateway inside one (Podman's `169.254.1.2`) stays reachable, and
on Squid the refusal is checked before the gateway allow. A `dst` ACL matches
a name when any of its addresses matches, so checking the gateway allow first
would also admit a name that resolves to a gateway and to a refused address.

The bridge subnets are read from every bridge network on the host, not only
ToolHive's: networks created by Docker Compose, kind's `172.18.0.0/16` and its
IPv6 subnet, and so on. A route that falls inside one of them, such as a VPN
route to `172.18.5.0/24` on native Linux, is refused too; name the host in
`allow_host`, or use `--allow-docker-gateway`, to reach it. The host's own
interface addresses are reached only with `--allow-docker-gateway`: they are
refused with the gateways, ahead of `allow_host`. On Podman,
netavark does not isolate bridge networks from each other by default, so an
allow-any-host workload may have reached containers on the `podman` network
(`10.88.0.0/16`) by address; it no longer can. The Podman behaviour has not
been verified.

`0.0.0.0/8` covers the unspecified address, which reaches the proxy's own
host. The host's addresses on its other interfaces are refused with the
gateways (see [Host gateway protection](#host-gateway-protection-docker-and-podman)),
so anything the host publishes on `0.0.0.0` is not reachable through them
either. The rest of the LAN is not refused.

Everything else stays reachable, including `10.0.0.0/8`, the rest of
`172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`: LAN hosts,
on-premises services, corporate VPNs and split-horizon names, Tailscale. A
profile that allows any host is therefore not an SSRF boundary for the LAN.
When ToolHive deploys a network-isolated workload whose profile allows any
host, it logs a `WARN` that says the workload can reach private networks and
that an `allow_host` list limits it: when the run configuration is built (shown
by `thv run`, or in the API server's log; not for remote servers, which have no
egress proxy) and at deploy time (in the proxy runner log,
`thv logs <name> --proxy`).

A profile that lists hosts in `allow_host` (without `insecure_allow_all`)
reaches the hosts it names exactly, and IP literals it lists, wherever they
resolve, including loopback and metadata addresses: no list is applied to it
at all. Naming a host is the decision to allow it, and the allowlist already
refuses every other host. So `allow_host: ["169.254.169.254"]`, or an exact name
that resolves there, reaches the metadata service. A wildcard entry
(`.example.com` or `*.example.com`) is different, since whoever controls the
domain can point a subdomain at any address (`.nip.io` names resolve to the
address they spell). Requests that a wildcard entry matches and no exact entry
does get the same refused list as an allow-any-host profile. On Envoy the list
lives in the shared DNS cache, so a profile with a wildcard entry also applies
it to its exact host names; its IP-literal entries stay exempt. A profile that
sets `insecure_allow_all` and also lists hosts is treated as allow-all.

The check applies to the address the proxy connects to, not just the name in
the request:

- **Envoy** removes refused addresses from the DNS cache's answers
  (`resolved_address_filter`) before the cluster can pick them, for host names
  and IP literals alike, including short and decimal IPv4 forms such as
  `127.1`. A name that re-resolves to a refused address (DNS rebinding) never
  becomes eligible for a connection. Envoy resolves IPv4 only (`V4_ONLY`), so
  IPv6 literals are not reachable through it at all.
- **Squid** (the default backend) uses a `dst` ACL, which resolves the
  request's host and matches if any of its addresses is refused. Squid then
  connects using the same cached DNS answer, which it keeps for at least
  `negative_dns_ttl` (one minute by default) even when the record's TTL is
  shorter. Squid has no check at connection time, so when the cached answer
  expires between the check and the connection, Squid resolves the name again
  and connects to whatever the new answer is. **This is a DNS rebinding bypass,
  not a theoretical one:** the attacker runs the name's DNS server, so they see
  when Squid looked the name up and know when the entry expires, and a stream of
  requests across that instant can land one on a refused address about once a
  minute, with the response telling them when it worked. The same applies to
  the existing gateway deny. The user guide, the `--allow-docker-gateway` help
  and the refusal page say so too. Use the Envoy backend
  (`TOOLHIVE_NETWORK_PROXY=envoy`) for workloads with a profile that allows
  any host when this matters.

A refused request gets a `403` from Squid with the `ERR_TOOLHIVE_PRIVATE_ADDRESS`
page (`X-Squid-Error: ERR_TOOLHIVE_PRIVATE_ADDRESS`), which says why, names
`--allow-docker-gateway` and the API field, and carries the rebinding caveat.
The page and the ingress refusal header need a Squid that understands
`deny_info` with a custom page and `reply_header_add`; an older image pinned
with `TOOLHIVE_EGRESS_IMAGE` may fail to parse the generated configuration.
An HTTPS client sends `CONNECT` and only sees that its `CONNECT` got `403`.
Envoy answers `503` with `DNS resolution failure`, since the refused answers
are removed from the DNS result; the reply does not name the cause.

These rules apply when ToolHive deploys the workload: a running workload keeps
its old egress proxy until it is stopped and started again (`thv stop <name>`,
then `thv start <name>`); `thv restart` does nothing to a workload that is
still running.

##### Apple container runtime isolation boundary (macOS 26+)

On macOS 26+ with the Apple native `container` runtime, `--isolate-network`
creates a per-workload `--internal` network backed by macOS `vmnet` `hostOnly`
mode and routes outbound HTTP/HTTPS traffic through Squid or Envoy sidecars
that share the same ingress-token enforcement (including
`X-ToolHive-Ingress-Refused`), internal-network egress client restriction,
private/metadata and vmnet-subnet destination blocking under allow-any-host or
wildcard profiles, static Squid error pages, `toolhive-*` network-mode refusal,
and gateway-IP denial (unless `--allow-docker-gateway` is set). Direct outbound
internet egress, the `default` vmnet gateway, and host loopback (`127.0.0.1`)
listeners are unreachable from the isolated container. However, because `vmnet`
`hostOnly` networks permit VM-to-host traffic on the network's own gateway IP,
macOS host services bound to wildcard addresses (`0.0.0.0` / `::`) remain
directly reachable on the internal network's gateway IP without traversing the
proxy. Keep local host services bound to `127.0.0.1`.

##### Network isolation requires bridge networking

Network isolation is a bridge-topology construct: it builds a per-workload
`internal=true` network plus DNS (dnsmasq) and egress/ingress (Squid) sidecars,
attaching the MCP container to the internal network only. This only works when
the network mode is bridge (`""`, `bridge`, or `default`). For non-bridge modes
the sidecars have no route out and the workload bypasses them entirely, so
isolation is dropped:

| Network mode | `--isolate-network` | Behavior |
| --- | --- | --- |
| bridge/`""`/`default` | any | Isolation enforced as designed |
| `host` (or other non-bridge) | defaulted | Isolation dropped, `WARN` logged (dropping isolation reduces confinement) |
| `host` (or other non-bridge) | explicitly `true` | Build fails with an error naming both ways out |
| `none` | any | Isolation dropped silently (`DEBUG`), since `none` is already maximally confined |

`host` and `none` are intentionally asymmetric: dropping isolation for a
host-networked workload is a real reduction in confinement (warn, or fail fast
when explicitly requested), whereas `none` already blocks all networking, so
isolation is merely redundant. This is enforced at three layers: config build
(`pkg/runner/config_builder.go`), config load (`pkg/runner/config.go` `ReadJSON`
self-heals legacy on-disk configs), and deploy (`pkg/container/docker/client.go`
as a safety net for restart paths). See issue #5775.

### Privileged Mode

**⚠️ Warning**: Privileged mode removes most security isolation!

**When set to `true`:**
- Container has access to all host devices
- Security namespaces disabled
- Equivalent to root on host

**Use cases:**
- Docker-in-Docker scenarios
- Hardware device access
- System-level debugging

**Recommendation**: Avoid unless absolutely necessary!

**Example:**
```json
{
  "privileged": true
}
```

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

### Read-Only Root Filesystem

`read_only_rootfs` in RunConfig (`thv run --read-only-rootfs`, or
`read_only_rootfs` in the workload API) mounts the MCP server container's root
filesystem read-only. It is a RunConfig field rather than a permission profile
field, so it needs no change to `toolhive-core`.

- **Opt-in**: off by default, because servers that write to their root
  filesystem today would break.
- **Scratch space**: `/tmp`, `/var/tmp` and `/run` get a tmpfs mounted
  `rw,nosuid,nodev,noexec,size=64m`. Setting these explicitly keeps Docker and
  Podman consistent: Podman's compat API otherwise adds its own executable,
  uncapped tmpfs on those paths while Docker adds none. A path already targeted
  by a volume or profile mount is skipped, since Docker rejects duplicate mount
  points. Any other writable path must come from the profile's `write` mounts.
- **Docker/Podman and Apple container**: the Docker runtime sets
  `HostConfig.ReadonlyRootfs` with the sized scratch tmpfs options above. The
  Apple container runtime passes `--read-only` and plain path-only `--tmpfs`
  scratch mounts (`/tmp`, `/var/tmp`, `/run`), matching `apple/container` 1.0+
  CLI syntax. The Kubernetes runtime ignores the field; the operator already
  sets `readOnlyRootFilesystem: true` on MCP server containers.
- **Reconciliation**: `compareHostConfig` includes the setting, so changing it
  recreates an existing container instead of reusing it.

**Example:**
```json
{
  "read_only_rootfs": true
}
```

### Built-in Profiles

#### `none` Profile

**Default profile** - No permissions:

```json
{
  "name": "none",
  "read": [],
  "write": [],
  "network": {
    "outbound": {
      "insecure_allow_all": false,
      "allow_host": [],
      "allow_port": []
    }
  },
  "privileged": false
}
```

**Use for**: Maximum security, no external access needed

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

#### `network` Profile

**Full network access**:

```json
{
  "name": "network",
  "read": [],
  "write": [],
  "network": {
    "outbound": {
      "insecure_allow_all": true
    }
  },
  "privileged": false
}
```

**Use for**: API calls, web scraping, external services

With network isolation, this profile reaches the internet and private
networks, but not loopback, link-local or cloud metadata addresses, nor the
container runtime's own networks unless `--allow-docker-gateway`. See
[Private and metadata destinations](#private-and-metadata-destinations).

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

### Custom Profiles

Custom permission profiles can be defined in JSON files for reusable security policies.

**Profile structure example:**

```json
{
  "name": "data-processor",
  "read": [
    "/home/user/input:/input"
  ],
  "write": [
    "/home/user/output:/output"
  ],
  "network": {
    "outbound": {
      "allow_host": ["api.example.com"],
      "allow_port": [443]
    }
  },
  "privileged": false
}
```

**Profile resolution**: Profiles can be referenced by name (built-in), file path (custom), or from registry metadata (server-specific defaults).

**Implementation**: `github.com/stacklok/toolhive-core/permissions`

### Profile Selection

**Priority order:**
1. Direct profile object: `WithPermissionProfile(profile)` (programmatic use)
2. Command-line flag: `--permission-profile <name|path>` (supports "none", "network", or file path)
3. Registry default: From server metadata
4. Global default: `network`

**Implementation**: `github.com/stacklok/toolhive-core/permissions`, registry metadata

## Security Best Practices

### Principle of Least Privilege

1. **Start with `none` profile**
2. **Add only required permissions**
3. **Use read-only mounts when possible**
4. **Whitelist specific hosts, not wildcards**
5. **Never use `privileged: true` without careful consideration**

### Permission Auditing

**Architecture approach:**
- RunConfig files provide declarative permission specifications
- Exported configurations can be reviewed before deployment
- Container runtime APIs expose actual applied permissions
- Gap between declared and applied permissions indicates security issues

**Verification points:**
- Permission profile contents in RunConfig
- Actual mount points in running containers
- Network policy enforcement
- Privilege escalation prevention

**Implementation**: `cmd/thv/app/export.go`, container runtime inspection APIs

### Network Isolation

**Architecture pattern:**
1. RunConfig `isolate_network` flag triggers isolated network creation
2. Container placed in custom network with no default egress
3. Egress proxy deployed to enforce permission profile rules
4. The DNS sidecar answers the workload's queries without applying the permission
   profile (see [DNS is not restricted by the permission profile](#dns-is-not-restricted-by-the-permission-profile))
5. Only whitelisted hosts/ports reachable for HTTP(S) sent through the egress proxy

**Network policy enforcement:**
```json
{
  "network": {
    "outbound": {
      "allow_host": ["api.example.com"],
      "allow_port": [443]
    }
  }
}
```

**Implementation**: `pkg/networking/`, `github.com/stacklok/toolhive-core/permissions`

### Secrets Management

**Architecture principle**: Secrets referenced by name, never embedded in configuration.

**Secret reference pattern:**
- RunConfig contains secret name and target environment variable
- Secret values resolved at runtime from provider
- No plaintext secrets in serialized RunConfig files
- Secret changes don't require RunConfig updates

**Provider architecture:**
- **encrypted**: Password-protected local storage
- **1password**: 1Password SDK integration for enterprise vaults
- **environment**: CI/CD environment variables

**Implementation**: `pkg/secrets/`, `pkg/runner/config.go`

## Platform-Specific Considerations

### Kubernetes

**Security configuration:**
- `spec.permissionProfile` is retained for API compatibility but is deprecated and ignored by the operator
- Configure pod security through `spec.podTemplateSpec` using Kubernetes `securityContext` fields
- Define Kubernetes `NetworkPolicy` resources separately for network enforcement

**Pod template patches:**
```json
{
  "k8s_pod_template_patch": "{\"spec\":{\"nodeSelector\":{\"disktype\":\"ssd\"}}}"
}
```

**Implementation**: `spec.podTemplateSpec` configures pod-level controls; Kubernetes `NetworkPolicy` resources are managed separately

### Docker/Podman

**Container security:**
- `--cap-drop ALL` by default
- Specific capabilities added per profile
- `--security-opt no-new-privileges`
- Network isolation via custom networks

**Implementation**: `pkg/container/docker/`

## Related Documentation

- [Core Concepts](02-core-concepts.md) - RunConfig and Permission Profile concepts
- [Architecture Overview](00-overview.md) - RunConfig as API contract
- [Deployment Modes](01-deployment-modes.md) - RunConfig portability
- [Transport Architecture](03-transport-architecture.md) - Transport configuration
- [Operator Architecture](09-operator-architecture.md) - K8s-specific configuration
- [Registry System](06-registry-system.md) - Registry metadata that seeds RunConfig for a server
