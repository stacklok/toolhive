# Network isolation

This page covers what a client or operator sees from a network-isolated
workload (`--isolate-network`, on by default) on Docker or Podman. For the design, see
[RunConfig and Permissions](arch/05-runconfig-and-permissions.md#network-isolation).

## Reaching the MCP server

Call the MCP server through its proxy URL, as `thv list` shows it. That URL is
served by the workload's proxy runner, which applies authentication,
authorization, tool filtering and audit.

The ingress proxy of an isolated HTTP workload (`<name>-ingress` with Squid,
`<name>-egress` with Envoy) admits only that workload's proxy runner, which
sends a per-deployment token. Every other request to the ingress, from a local
process, from another container, or through another workload's egress proxy,
gets `403 Forbidden`:

- Squid: a one-line static page, `Internal Error: Missing Template
  ERR_ACCESS_DENIED`.
- Envoy: `RBAC: access denied`.

`network.inbound.allow_host` in a permission profile has no effect. It used to
let other containers call the MCP server through the ingress; nothing but the
proxy runner can now.

A workload's egress proxy admits only that workload. Other containers that send
requests through it get `403 Forbidden`.

A workload without network isolation has no ingress proxy. Its container port
stays reachable from other containers on the `toolhive-external` network.

## Refused network modes

A workload fails to deploy, with or without network isolation, when its network
mode (`--network`, or `network.mode` in a permission profile) joins a container
or network that ToolHive manages:

- `container:<name>` where `<name>` is a ToolHive container, such as another
  workload's MCP container or sidecar. The error is
  `network mode "container:<name>" is not allowed: it shares the network namespace of a container managed by ToolHive`.
- A ToolHive network: `toolhive-external`, a network ToolHive labelled, or any
  network whose name starts with `toolhive-`. The error ends with
  `it names a network managed by ToolHive`.

A saved run configuration with such a mode fails the same way on its next
`thv start`. Use `bridge` (the default), or a network or container that ToolHive
does not manage.

## After upgrading

A running workload keeps the proxies it was deployed with. To apply these rules
to a workload started by an earlier version, stop it and start it again:

```bash
thv stop <name>
thv start <name>
```

`thv restart` is not enough: it does nothing to a workload that is still
running.
