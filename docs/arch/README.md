# ToolHive Architecture Documentation

Welcome to the ToolHive architecture documentation. This directory contains comprehensive technical documentation about ToolHive's design, components, and implementation.

## Documentation Index

### Core Architecture Documents

1. **[Architecture Overview](00-overview.md)** - Start here
   - High-level platform overview
   - Key components and concepts
   - Five ways to run MCP servers

2. **[Deployment Modes](01-deployment-modes.md)**
   - Local Mode: CLI and UI
   - Kubernetes Mode: Operator
   - Mode comparison and migration paths
   - Runtime abstraction and detection

3. **[Transport Architecture](03-transport-architecture.md)**
   - Three MCP transport types (stdio, SSE, streamable-http)
   - Proxy architecture (transparent vs protocol-specific)
   - Remote MCP server proxying
   - Port management and sessions

### Detailed Component Documentation

1. **[Core Concepts](02-core-concepts.md)**
   - Nouns: Workloads, Transports, Proxy, Middleware, RunConfig, Permissions, Groups, Registry, Sessions, Skills, AI-tool Plugins
   - Verbs: Deploy, Proxy, Attach, Parse, Filter, Authorize, Audit, Export, Import, Monitor
   - Terminology quick reference

2. **[Secrets Management](04-secrets-management.md)**
   - Provider types (encrypted, 1password, environment)
   - OS keyring integration
   - Fallback chain
   - Security model

3. **[RunConfig and Permission Profiles](05-runconfig-and-permissions.md)**
   - RunConfig schema and versioning
   - Permission profiles (read, write, network)
   - Built-in profiles and custom profiles
   - Mount declarations and resource URIs
   - Security best practices

4. **[Registry System](06-registry-system.md)**
   - Built-in curated registry
   - Custom registries (file and remote)
   - Registry API server architecture
   - MCPRegistry CRD
   - Image and remote server metadata

5. **[Groups](07-groups.md)**
   - Group concept and use cases
   - Registry groups
   - Client configuration

6. **[Workloads Lifecycle Management](08-workloads-lifecycle.md)**
   - Workloads API interface
   - Lifecycle: deploy, stop, restart, delete, update
   - State management
   - Container vs remote workloads
   - Async operations

7. **[Kubernetes Operator Architecture](09-operator-architecture.md)**
   - CRD design (MCPServer, MCPRegistry, MCPToolConfig, MCPExternalAuthConfig, VirtualMCPServer)
   - Two-binary architecture (operator + proxy-runner)
   - Deployment pattern
   - Status management
   - Design principles

8. **[Virtual MCP Server Architecture](10-virtual-mcp-architecture.md)**
   - MCP Gateway for aggregating multiple backends
   - Backend discovery and capability aggregation
   - Conflict resolution strategies
   - Two-boundary authentication model
   - Composite tool workflows

9. **[Auth Server Storage Architecture](11-auth-server-storage.md)**
   - Storage interface design (`authelia.com/provider/oauth2` + ToolHive extensions)
   - Memory and Redis Sentinel backends
   - Multi-tenancy via key prefixes
   - Atomic operations with Lua scripts
   - Configuration and security model
   - Upstream subject identifiers (RFC 9493 `sub_id`) in access tokens
   - Access token type (`typ`: `JWT` or `at+jwt`) in JWT access tokens
   - User-keyed upstream token storage (embedder option) and the refresh guard under it

10. **[Skills System](12-skills-system.md)**
    - Agent Skills lifecycle (discover, build, publish, install)
    - SKILL.md format and validation
    - OCI-based distribution and git resolution
    - Installation scopes (user, project) and multi-client support
    - Security model (archive safety, SSRF prevention, supply chain)
    - Skills vs MCP servers design rationale

11. **[vMCP Scalability Limits and Constraints](13-vmcp-scalability.md)**
    - Per-pod session cache cap (1,000 sessions, LRU eviction)
    - Session TTL and Redis sliding-window behavior
    - File descriptor constraints and estimation
    - Redis sizing, eviction policy, and persistence guidance
    - Stateful backend data loss on pod restart

12. **[Local vMCP CLI Mode](vmcp-local.md)**
    - `thv vmcp` CLI surface (`serve`, `validate`, `init`)
    - Zero-config quick mode and config-file workflow
    - Optimizer tier table (Tier 0–3: none, FTS5, TEI semantic, external service)
    - TEI container lifecycle (naming, idempotent reuse, health polling, graceful shutdown)
    - ARM64/Apple Silicon Rosetta 2 emulation note
    - Migration guide from StacklokLabs/mcp-optimizer

13. **[vMCP Library Embedding](vmcp-library.md)**
    - Library embedding pattern and `brood-box` reference implementation
    - `pkg/vmcp/` stability table (Stable, Experimental, Internal per sub-package)
    - Stability declaration convention and how to use the table as a reviewer
    - Compatibility guarantees and semver-aligned deprecation policy
    - Guidance for downstream embedders on pinning and upgrading

14. **[Plugins System](14-plugins-system.md)**
    - AI-tool plugin lifecycle (discover, build, push, install, sync, upgrade)
    - Client materialization: Claude Code settings and Codex marketplace files
    - Project lock-file trust, including keyless and pinned public-key verification
    - Complete component inventory and boundaries with MCP workloads

15. **[Envoy Network Proxy](15-envoy-network-proxy.md)**
    - Experimental Envoy backend (`TOOLHIVE_NETWORK_PROXY=envoy`) replacing two Squid containers with one
    - Egress forward proxy and ingress reverse proxy as separate listeners in a single process
    - L7 `:authority`-based RBAC allow/deny and `dstdomain` parity (incl. Docker-gateway blocking)
    - Dynamic forward proxy with per-request DNS and native HTTPS CONNECT tunnelling
    - Squid-vs-Envoy comparison and known limitations (`AllowPort` gap, V4_ONLY DNS, deny-all on empty profile)

16. **[vMCP Multi Round-Trip Requests (MRTR)](16-vmcp-mrtr.md)**
    - MRTR (SEP-2322) design for the Modern (2026-07-28) elicitation/sampling path through vMCP
    - The four client×backend bridge cells: stateless Modern↔Modern pass-through, in-request Legacy-client bridge
    - Per-request capability mirroring and verbatim `requestState` relay
    - Composite-workflow suspend/resume as the sole durable-state trigger (RFC-0083 D5 handles, owner binding, TTL)
    - Sampling's deprecated-pass-through-only disposition (SEP-2577) and the go-sdk/mcpcompat gap list

17. **[External Subject-Token Exchange and JWT-bearer Grants](17-token-exchange-delegation.md)**
    - `trustedIssuers`: accepting subject tokens from an external OIDC issuer during RFC 8693 token exchange
    - RFC 7523 JWT-bearer assertions, audience configuration, and replay protection
    - Confused-deputy trust model and the `may_act` / allowlist consent signals
    - Accepted limitations: client-set equivalence, disjoint subject namespaces, partial provenance
    - Minting ID-JAGs from exchange grants: roles and conformance, request and error contract, target configuration, claims, redeemer guidance, known gaps
    - Operational gotchas: audience/scope binding, discovery redirects, JWKS caching, diagnostics
    - RFC 9396 `authorization_details`: Go-only type registry; validation and echo on token exchange; the signed ID-JAG claim processed at redemption, granted whole entries copied into the token and the response, the redemption parameter refused

18. **[SPIFFE Association Declarations](18-spiffe-association-declarations.md)**
    - SPIFFE client authentication is enforced for trust domains with a `file` bundle source; `bundle_endpoint` and `workload_api` fail validation, and why
    - JWT-SVID and X.509-SVID client authentication (fail closed, certificate leaf profile, no fallback) and the short JWT-SVID lifetime the issuer must use
    - Per-association `grant_types` (`grantTypes` in the CRD): `client_credentials`, token exchange, or both, with the `client_credentials` request rules (exact `resource`, no `audience`, no refresh token) and the token lifetime and revocation limits
    - RFC 8693 delegation for SPIFFE clients: `act.sub` identifies the authenticated SPIFFE caller, an optional `actor_token` can only confirm that identity, and self-exchange adds no hop
    - Supported SPIRE topology, fail-closed policy validation, durable static-client reservation, how to diagnose failed authentication, and known gaps
    - RFC 8705 `mtls_endpoint_aliases` metadata is out of scope

19. **[Auth Server TLS Listener](19-auth-server-tls-listener.md)**
    - Dedicated TLS listener on fixed port 8443 for the embedded authorization server
    - Enables SPIFFE X.509-SVID client authentication without moving MCP traffic, `/health`, or metrics to HTTPS
    - Additive: the plain MCP port keeps serving all auth server routes
    - Owned by `EmbeddedAuthServer`, used by the proxy runner and `vmcp serve`; operator ports, drift detection, and certificate rotation via projected volume
    - Alternatives considered, issuer rules, exposure options, debugging, and known limitations

### Existing Documentation

For middleware architecture, see: **[docs/middleware.md](../middleware.md)**
- Complete middleware system documentation
- Eight middleware components
- Extending the middleware system
- Error handling and performance

## Architecture Map

This visual map shows how all documentation relates to the core ToolHive architecture:

```mermaid
graph TB
    subgraph "Start Here"
        Overview[00: Architecture Overview<br/>Platform concepts & components]
    end

    subgraph "Core Understanding"
        Concepts[02: Core Concepts<br/>Nouns & Verbs]
        Deployment[01: Deployment Modes<br/>Local CLI/UI, Kubernetes]
    end

    subgraph "Communication Layer"
        Transport[03: Transport Architecture<br/>stdio, SSE, streamable-http]
        Middleware[../middleware.md<br/>8 Middleware Components]
    end

    subgraph "Configuration & Security"
        RunConfig[05: RunConfig & Permissions<br/>Configuration format & profiles]
        Secrets[04: Secrets Management<br/>Encrypted, 1Password, env]
    end

    subgraph "Distribution & Organization"
        Registry[06: Registry System<br/>Curated catalog & API]
        Groups[07: Groups<br/>Logical collections]
    end

    subgraph "Runtime Management"
        Workloads[08: Workloads Lifecycle<br/>Deploy, stop, restart, delete]
        Operator[09: Kubernetes Operator<br/>CRDs & reconciliation]
        vMCP[10: Virtual MCP<br/>Aggregation & Gateway]
        AuthStorage[11: Auth Server Storage<br/>Memory & Redis backends]
    end

    subgraph "AI Extensions"
        Skills[12: Skills System<br/>Single instruction components]
        Plugins[14: Plugins System<br/>Multi-component AI-tool bundles]
    end

    %% Navigation paths
    Overview --> Concepts
    Overview --> Deployment

    Concepts --> Transport
    Concepts --> RunConfig
    Concepts --> Registry

    Deployment --> Operator
    Deployment --> Workloads

    Transport --> Middleware

    RunConfig --> Secrets
    RunConfig --> Workloads

    Registry --> Groups
    Registry --> Workloads

    Groups --> Workloads
    Groups --> vMCP
    Groups --> Skills
    Groups --> Plugins

    Registry --> Skills
    Registry --> Plugins

    Workloads --> Operator
    vMCP --> Operator
    AuthStorage --> Operator

    %% Styling
    style Overview fill:#e1f5fe,stroke:#01579b,stroke-width:3px
    style Concepts fill:#f3e5f5,stroke:#4a148c,stroke-width:2px
    style Deployment fill:#f3e5f5,stroke:#4a148c,stroke-width:2px
    style Transport fill:#e8f5e9,stroke:#1b5e20,stroke-width:2px
    style Middleware fill:#e8f5e9,stroke:#1b5e20,stroke-width:2px
    style RunConfig fill:#fff3e0,stroke:#e65100,stroke-width:2px
    style Secrets fill:#fff3e0,stroke:#e65100,stroke-width:2px
    style Registry fill:#fce4ec,stroke:#880e4f,stroke-width:2px
    style Groups fill:#fce4ec,stroke:#880e4f,stroke-width:2px
    style Workloads fill:#e0f2f1,stroke:#004d40,stroke-width:2px
    style Operator fill:#e0f2f1,stroke:#004d40,stroke-width:2px
    style vMCP fill:#e0f2f1,stroke:#004d40,stroke-width:2px
    style AuthStorage fill:#e0f2f1,stroke:#004d40,stroke-width:2px
    style Skills fill:#e8eaf6,stroke:#283593,stroke-width:2px
    style Plugins fill:#e8eaf6,stroke:#283593,stroke-width:2px
```

**Color Legend:**
- 🔵 **Blue (Start Here)**: Entry point for all readers
- 🟣 **Purple (Core Understanding)**: Foundational concepts and deployment patterns
- 🟢 **Green (Communication Layer)**: How MCP servers communicate and process requests
- 🟠 **Orange (Configuration & Security)**: Security model and configuration management
- 🔴 **Pink (Distribution & Organization)**: How servers are cataloged and organized
- 🟦 **Teal (Runtime Management)**: Lifecycle and cluster management
- 🔷 **Indigo (AI Extensions)**: Skill and AI-tool plugin lifecycle and distribution

**Navigation Paths:**
- **For first-time readers**: Follow the arrows from Overview → Concepts → your area of interest
- **For implementers**: Focus on the green (Transport/Middleware) and teal (Workloads/Operator) sections
- **For operators**: Start with Deployment → Operator, then dive into RunConfig and Registry

## Quick Navigation

### By Role

**For Platform Developers:**
Start with [Architecture Overview](00-overview.md) → [Core Concepts](02-core-concepts.md) → [Deployment Modes](01-deployment-modes.md)

**For Middleware Developers:**
Read [Transport Architecture](03-transport-architecture.md) → [Middleware](../middleware.md)

**For Operators:**
See [Deployment Modes](01-deployment-modes.md) → [Kubernetes Operator](09-operator-architecture.md)

**For Contributors:**
Review all documents in order (00 → 01 → 02 → 03 → ...)

### By Topic

**Understanding the Platform:**
- [Architecture Overview](00-overview.md)
- [Core Concepts](02-core-concepts.md)

**Running MCP Servers:**
- [Deployment Modes](01-deployment-modes.md)
- [Transport Architecture](03-transport-architecture.md)

**Configuration:**
- [RunConfig and Permission Profiles](05-runconfig-and-permissions.md)
- [Secrets Management](04-secrets-management.md)
- [Registry System](06-registry-system.md)

**Extending ToolHive:**
- [Middleware](../middleware.md)

**Agent Skills:**
- [Skills System](12-skills-system.md)

**Advanced Features:**
- [Groups](07-groups.md)
- [Workloads Lifecycle](08-workloads-lifecycle.md)
- [Kubernetes Operator](09-operator-architecture.md)

## Architecture Principles

ToolHive follows these architectural principles:

### 1. Platform, Not Just a Runner

ToolHive is a **platform** for MCP server management, providing:
- Proxy layer with middleware
- Security and access control
- Aggregation and composition
- Registry and distribution

### 2. Abstraction and Portability

- **RunConfig**: Portable configuration format (JSON/YAML)
- **Runtime Interface**: Abstract container operations
- **Transport Interface**: Abstract communication protocols
- **Middleware Interface**: Composable request processing

### 3. Security by Default

- Network isolation by default
- Permission profiles for fine-grained control
- Authentication and authorization built-in
- Audit logging for compliance

### 4. Extensibility

- Middleware system for custom processing
- Custom registries
- Protocol builds (uvx://, npx://, go://)
- [Virtual MCP composition](10-virtual-mcp-architecture.md)

### 5. Cloud Native

- Kubernetes operator for cluster deployments
- Container-based isolation
- StatefulSets for stateful workloads
- Service discovery and load balancing

## Key Architectural Decisions

### Why Two Binaries for Kubernetes?

**`thv-operator`**: Watches CRDs, reconciles Kubernetes resources
**`thv-proxyrunner`**: Runs in pods, creates containers, proxies traffic

This separation provides:
- Clear responsibility boundaries
- Operator focuses on Kubernetes resources
- Proxy-runner focuses on MCP traffic
- Independent scaling and lifecycle

**Reference**: [Deployment Modes](01-deployment-modes.md#why-two-binaries)

### Why Transparent Proxy for SSE/Streamable HTTP?

SSE and Streamable HTTP transports use the same transparent proxy because:
- Container already speaks HTTP
- No protocol translation needed
- Middleware applies uniformly
- Simpler implementation

**Reference**: [Transport Architecture](03-transport-architecture.md#key-insight-two-proxy-types)

### Why RunConfig as API Contract?

RunConfig is part of ToolHive's API contract because:
- Export/import workflows
- Versioned schema with migrations
- Portable across deployments
- Reproducible configurations

**Reference**: [RunConfig and Permissions](05-runconfig-and-permissions.md)

## Implementation Patterns

### Factory Pattern

Used extensively for runtime-specific implementations:

```go
// Container runtime factory
runtime, err := container.NewFactory().Create(ctx)

// Transport factory
transport, err := transport.NewFactory().Create(config)
```

**Files**:
- `pkg/container/factory.go`
- `pkg/transport/factory.go`

### Interface Segregation

Clean abstractions for:
- **Runtime**: Container operations (`pkg/container/runtime/types.go`)
- **Transport**: Communication (`pkg/transport/types/transport.go`)
- **Middleware**: Request processing (`pkg/transport/types/transport.go`)
- **Workloads**: Lifecycle management (`pkg/workloads/manager.go`)

### Middleware Chain

Request processing as composable layers:

```go
// Middleware applied in reverse order
for i := len(middlewares) - 1; i >= 0; i-- {
    handler = middlewares[i](handler)
}
```

**Reference**: [Middleware](../middleware.md)

## Diagrams Legend

Throughout this documentation, we use Mermaid diagrams:

- **Blue boxes**: ToolHive components
- **Orange boxes**: MCP servers or containers
- **Green boxes**: Proxy components
- **Purple boxes**: External systems
- **Solid arrows**: Direct communication
- **Dashed arrows**: Configuration or state

## Contributing to Documentation

When adding new architecture documentation:

1. **Use consistent numbering**: `XX-topic-name.md`
2. **Start with "Why"**: Explain design decisions
3. **Include code references**: Link to `file:line` where possible
4. **Add diagrams**: Use Mermaid for visual clarity
5. **Cross-reference**: Link related documents
6. **Keep it current**: Update when implementation changes

### Documentation Template

```markdown
# Topic Name

## Overview
Brief explanation of what this covers

## Why This Exists
Design rationale and decisions

## How It Works
Technical details with code references

## Key Components
List of main pieces

## Implementation
Code pointers and examples

## Related Documentation
Links to related docs
```

## Getting Help

- **General questions**: See [CLAUDE.md](../../CLAUDE.md)
- **Operator specifics**: See [cmd/thv-operator/DESIGN.md](../../cmd/thv-operator/DESIGN.md)
- **Contributing**: See [CONTRIBUTING.md](../../CONTRIBUTING.md)
- **Middleware**: See [docs/middleware.md](../middleware.md)


---

**Version**: 0.1.0 (Initial architecture documentation)
**Last Updated**: 2026-02-13
**Maintainers**: ToolHive Core Team
