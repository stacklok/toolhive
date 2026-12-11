# ToolHive developer guide <!-- omit in toc -->

The ToolHive development documentation provides guidelines and resources for
developers working on the ToolHive project. It includes information on setting
up the development environment, contributing to the codebase, and understanding
the architecture of the project.

For user-facing documentation, please refer to the
[ToolHive docs website](https://docs.stacklok.com/toolhive/).

## Contents <!-- omit in toc -->

- [Getting started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Building ToolHive](#building-toolhive)
  - [Running tests](#running-tests)
  - [Other development tasks](#other-development-tasks)
- [Note on EXPERIMENTAL features](#note-on-experimental-features)
- [Contributing](#contributing)

Explore the contents of this directory to find more detailed information on
specific topics related to ToolHive development including
[architectural details](./arch/README.md) and [design proposals](./proposals).

For information on the ToolHive Operator, see the
[ToolHive Operator README](../cmd/thv-operator/README.md) and
[DESIGN doc](../cmd/thv-operator/DESIGN.md).

### Development Guidelines

- **[CLI Command Reference](cli/thv.md)** - Generated reference for every `thv` command and subcommand
- **[CLI Best Practices](cli-best-practices.md)** - Guidelines for adding and maintaining CLI commands with focus on usability and consistency
- **[Logging Practices](logging.md)** - Logging levels, when to use them, and how to structure log messages
- **[Error Handling](error-handling.md)** - Error construction, wrapping, and handling patterns for CLI and API
- **[Observability](observability.md)** - OpenTelemetry instrumentation and monitoring patterns
- **[Authorization](authz.md)** - Cedar policy-based authorization system
- **[Middleware](middleware.md)** - HTTP middleware patterns for auth, authz, and telemetry
- **[Network Isolation](network-isolation.md)** - What clients see from network-isolated workloads: 403s, refused network modes, upgrading
- **[Redis Session Storage](session-storage.md)** - Per-workload session key prefixes for proxies and vMCP, and the one-time session reset on upgrade
- **[Runtime Implementation Guide](runtime-implementation-guide.md)** - Guide for implementing new container runtime support
- **[Runtime Version Customization](runtime-version-customization.md)** - Customizing base images and packages for protocol-scheme builds
- **[Remote MCP Authentication](remote-mcp-authentication.md)** - How ToolHive authenticates to remote MCP servers
- **[Skill and Plugin Validation](skills-validation.md)** - Validation result format, structured findings, and rule IDs
- **[Server API Documentation](server/README.md)** - How the OpenAPI docs for the `thv serve` REST API are generated and served

### Operator Documentation

- **[VirtualMCPServer Kubernetes Guide](operator/virtualmcpserver-kubernetes-guide.md)** - Deploying and managing VirtualMCPServer on Kubernetes
- **[VirtualMCPCompositeToolDefinition Guide](operator/virtualmcpcompositetooldefinition-guide.md)** - Multi-step composite tool workflows
- **[Advanced Workflow Patterns](operator/advanced-workflow-patterns.md)** - Advanced patterns for virtual MCP composite tools
- **[Composite Tools Quick Reference](operator/composite-tools-quick-reference.md)** - Quick reference for composite tool configuration
- **[CRD API Reference](operator/crd-api.md)** - Generated API reference for all CRDs
- **[Restart Annotation](operator/restart-annotation.md)** - Restarting MCPServer instances via annotations
- **[MCPServer Workloads](operator/mcpserver-workloads.md)** - Proxy Deployment plus backend StatefulSet, and how a deleted StatefulSet is recreated
- **[MCPToolConfig Reconciliation](operator/toolconfig-reconciliation.md)** - How MCPToolConfig resources are reconciled

## Getting started

ToolHive is developed in Go. To get started with development, you need to
install Go and set up your development environment.

### Prerequisites

- **Go**: ToolHive requires Go 1.27. You can download and install Go from the
  [official Go website](https://go.dev/doc/install).

- **Task** (Recommended): Install the [Task](https://taskfile.dev/) tool to run
  automated development tasks. You can install it using Homebrew on macOS:

  ```bash
  brew install go-task
  ```

### Building ToolHive

To build the ToolHive CLI (`thv`), follow these steps:

1. **Clone the repository**: Clone the ToolHive repository to your local machine
   using Git:

   ```bash
   git clone https://github.com/stacklok/toolhive.git
   cd toolhive
   ```

2. **Build the project**: Use the `task` command to build the binary:

   ```bash
   task build
   ```

3. **Run ToolHive**: The build task creates the `thv` binary in the `./bin/`
   directory. You can run it directly from there:

   ```bash
   ./bin/thv
   ```

4. Optionally, install the `thv` binary in your `GOPATH/bin` directory:

   ```bash
   task install
   ```

### Running tests

To run the linting and unit tests for ToolHive, run:

```bash
task lint
task test
```

ToolHive also includes comprehensive end-to-end tests that can be run using:

```bash
task test-e2e
```

See the [end-to-end test guide](../test/e2e/README.md) for the test structure,
Ginkgo labels, and how to run specific suites.

### Other development tasks

To see a list of all available development tasks, run:

```bash
task --list
```

To spin up a local Keycloak instance for testing authentication flows, see the
[Keycloak development setup](../deploy/keycloak/README.md).

## Note on EXPERIMENTAL features

From time to time, ToolHive may include features marked as EXPERIMENTAL. These
features are not yet fully stable and may be subject to change or removal in
future releases. They are provided for early testing and feedback.

## Contributing

We welcome contributions to ToolHive! If you want to contribute, please review
the [contributing guide](../CONTRIBUTING.md).

Contributions to the user-facing documentation are also welcome. If you have
suggestions or improvements, please open an issue or submit a pull request in
the [docs-website repository](https://github.com/stacklok/docs-website).
