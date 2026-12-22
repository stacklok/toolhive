# Network isolation

This page covers what a client or operator sees from a network-isolated
workload (`--isolate-network`, on by default) on Docker, Podman, or Apple
container (macOS 26+). For the design, see
[RunConfig and Permissions](arch/05-runconfig-and-permissions.md#network-isolation).

## Reaching the MCP server

Call the MCP server through its proxy URL, as `thv list` shows it. That URL is
served by the workload's proxy runner, which applies authentication,
authorization, tool filtering and audit.

The ingress proxy of an isolated HTTP workload (`<name>-ingress` with Squid,
`<name>-egress` with Envoy) admits only requests that carry a per-deployment
token, which ToolHive gives only to that workload's proxy runner. The ingress
checks that the token is present, not which process sent the request, so a
process that can read the token (one running as the same user, for example)
gets through too. Every other request to the ingress, from a local process,
from another container, or through another workload's egress proxy, gets
`403 Forbidden`:

- Squid: a one-line static page, `Internal Error: Missing Template
  ERR_ACCESS_DENIED`, with an `X-Squid-Error` header.
- Envoy: `RBAC: access denied`.

Both mark these refusals with an `X-ToolHive-Ingress-Refused: true` header and
strip that header from the MCP server's responses. If the ingress refuses the
proxy runner's own requests, because its token is stale or does not match (say
another proxy runner recreated the ingress), the runner's health check sees the
header, fails, and `/health` reports the workload unhealthy. A `403` from the
MCP server itself, including one from a Squid or Envoy in front of it, still
counts as healthy.

`network.inbound.allow_host` in a permission profile has no effect. It used to
let other containers call the MCP server through the ingress; nothing but the
proxy runner can now.

A workload's egress proxy admits only clients on that workload's internal
network, where its MCP container runs: both Squid and Envoy check the client's
source subnet. Anything else that sends requests through it, such as another
workload's container, gets `403 Forbidden`.

A workload without network isolation has no ingress proxy. In bridge mode (the
default) it joins the `toolhive-external` network (or the default vmnet network
on Apple container), and its container port stays reachable from other
containers on that network.

Implicit container backend port publications bind to host loopback
(`127.0.0.1`, or `::1` for IPv6 loopback) whenever `--target-host` is default,
loopback, or wildcard (`0.0.0.0`, `::`), so binding the authenticated proxy
runner to a non-loopback `--host` address (such as `0.0.0.0` or a vmnet gateway
IP) never exposes the unauthenticated backend container port on non-loopback
host interfaces. Pairing an explicit non-loopback, non-wildcard `--target-host`
(such as `host.docker.internal` from a Linux devcontainer) with a literal
`--host` IP publishes the backend on that host IP so the proxy can reach it.
When `--host` is set to a specific non-loopback address (not `0.0.0.0` or `::`),
readiness probes and registered client URLs target that configured host address
instead of `localhost`.

On Apple container (macOS 26+), `--isolate-network` uses an internal `vmnet`
(`hostOnly`) network. Direct external egress, the default vmnet gateway, and
host loopback (`127.0.0.1`) listeners are blocked, and proxied traffic refuses
gateway IPs; however, macOS host services listening on any non-loopback
address (wildcard `0.0.0.0` or `::`, a LAN address, or a VPN interface address)
remain directly reachable from the container without traversing Squid or
Envoy. Binding a service to a specific LAN IP does not avoid this. ToolHive logs a one-time warning when enabling
network isolation on Apple container. If published HTTP/SSE ports fail to connect
while the container is running (for example, `No route to host` / errno 65 in
Apple's port forwarder), check macOS **System Settings → Privacy & Security →
Local Network** permissions.

## Private and metadata destinations

A permission profile that allows any host (`insecure_allow_all`, as the
built-in `network` profile does, or `allow_port` without `allow_host`) lets the
workload reach private networks: LAN hosts, VPN and split-horizon names,
Tailscale nodes and anything else in `10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `100.64.0.0/10` or `fc00::/7`. Allow-any-host is not an SSRF
boundary for the LAN; to limit what a workload can reach, list the hosts it
needs in `allow_host`. ToolHive logs a `WARN` saying so when it deploys such a
workload: `thv run` prints it, and it is in the proxy runner log
(`thv logs <name> --proxy`).

Under such a profile, and for the hosts a wildcard `allow_host` entry
(`.example.com`, `*.example.com`) matches, the egress proxy refuses the
destinations no workload has a reason to reach:

- Loopback and "this network": `127.0.0.0/8`, `::1`, `0.0.0.0/8`, `::`.
- Link-local, which holds the cloud instance metadata and task credential
  services: `169.254.0.0/16`, `fe80::/10`.
- Cloud metadata services outside link-local: `100.100.100.200` (Alibaba),
  `168.63.129.16` (Azure WireServer), `192.0.0.192` (Oracle), `fd00:ec2::254`
  (AWS over IPv6).
- The container runtime's own networks: the subnets of every bridge network
  on the host (`toolhive-external`, the workloads' internal networks, the
  default bridge, and networks other tools created, such as Docker Compose
  networks and kind's `172.18.0.0/16`), read from the runtime when the
  workload is deployed. These hold other workloads' containers. A VPN or LAN
  route inside one of these subnets is refused too; name the host in
  `allow_host`, or use `--allow-docker-gateway`, to reach it. The host's own
  addresses (below) are different: only `--allow-docker-gateway` reaches them,
  naming them in `allow_host` does not. On Podman,
  netavark does not isolate bridge networks from each other by default, so a
  workload that reached containers on the `podman` network (`10.88.0.0/16`) by
  address can no longer; this has not been verified on Podman.

IPv4 ranges are also refused in their IPv6 forms (NAT64 `64:ff9b::/96`, 6to4
`2002::/16`, and IPv4-mapped or IPv4-compatible addresses). `0.0.0.0/8` is the
unspecified address, not the host as a whole. The host's own addresses on its
other interfaces (LAN, Wi-Fi, VPN, public) are refused with the Docker
gateways, under every profile, unless `--allow-docker-gateway`; so is anything
that publishes a port on `0.0.0.0` and is reached through them. ToolHive reads
these addresses from the machine it runs on when the workload is deployed.
When the container runtime runs in a VM (Docker Desktop, Colima, Podman
machine), the VM's own addresses are not among them; with a remote
`DOCKER_HOST` they are the client's addresses, not the daemon host's; and when
`thv` itself runs in a container they are the container's. Addresses the host
gains later are covered only after the workload is deployed again.

`--allow-docker-gateway` (API field `allow_docker_gateway`) lifts the refusal of
the runtime's networks along with the gateways and the host's own addresses;
loopback, link-local and metadata stay refused, also for a name that resolves
to a gateway and to one of them. The gateways are then allowed on any port,
but the host's own addresses are not: the profile decides about them like any
other address. A gateway inside a refused range, such as Podman's
`169.254.1.2`, stays reachable. On Envoy, a profile with a wildcard entry also applies
the list to the exact host names it lists; IP literals are exempt.

A host named exactly in `allow_host`, in a profile without `insecure_allow_all`
and (on Envoy) without wildcard entries, is not checked against this list at
all, whatever it resolves to: naming the host is the decision to allow it. So
`allow_host: ["169.254.169.254"]`, or a name that resolves there, reaches the
metadata service.

How a refusal looks:

- Squid: `403` with an `ERR_TOOLHIVE_PRIVATE_ADDRESS` page that says why and
  names `--allow-docker-gateway`. For HTTPS the client sends `CONNECT` and
  only sees that the `CONNECT` got `403`, not the page. If you pin an older
  Squid image with `TOOLHIVE_EGRESS_IMAGE`, it may not parse the page or the
  `reply_header_add` the ingress uses.
- Envoy: `503` with `DNS resolution failure`, which does not name the cause.

**Squid can be bypassed by DNS rebinding.** Squid, the default backend,
checks a host name's addresses when it resolves the name and connects with the
cached answer, so a server that controls a name's DNS can time its requests to
the cache expiry (about once a minute) and reach a refused address. Envoy
checks the address it connects to. Run workloads where this matters with
`TOOLHIVE_NETWORK_PROXY=envoy`. See
[Private and metadata destinations](arch/05-runconfig-and-permissions.md#private-and-metadata-destinations)
for the details of each backend.

## DNS is not restricted by the profile

On Docker and Podman, an isolated workload resolves names through its
`<name>-dns` sidecar, which does not read the permission profile. The profile
limits HTTP(S) egress through the proxy, not DNS lookups, so a workload can
still resolve arbitrary names and send data out in query names. Resolving a
name does not let it connect there. See
[DNS is not restricted by the permission profile](arch/05-runconfig-and-permissions.md#dns-is-not-restricted-by-the-permission-profile)
and [#7537](https://github.com/stacklok/toolhive/issues/7537).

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
- On Apple container, `host` networking and any `container:<name>` mode are
  always refused because Apple's `container` CLI does not support sharing the
  host or another container's network namespace.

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
