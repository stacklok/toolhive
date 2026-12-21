// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	lb "github.com/stacklok/toolhive/pkg/labels"
)

const defaultSquidImage = "ghcr.io/stacklok/toolhive/egress-proxy:latest"

// These Docker/Podman host aliases are blocked by default to prevent
// containers from reaching host services unintentionally.
const (
	podmanGatewayHostname    = "host.containers.internal"
	dockerGatewayHostname    = "host.docker.internal"
	dockerAltGatewayHostname = "gateway.docker.internal"
)

// squidBlockedPageName is the Squid error page returned for a refused
// destination (see writeBlockedDestinationRules). Its template,
// squidBlockedPage, is mounted where Squid looks for templates, so the
// requester learns why rather than seeing a generic access-denied page.
const (
	squidBlockedPageName = "ERR_TOOLHIVE_PRIVATE_ADDRESS"
	squidBlockedPagePath = "/usr/share/squid/errors/templates/" + squidBlockedPageName
	squidBlockedPage     = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>ERROR: Destination refused</title></head>
<body>
<h1>Destination refused</h1>
<p>The ToolHive egress proxy refused <code>%U</code>: the host resolves to a loopback, link-local,
cloud metadata or container network address, and the workload's permission profile does not
name it exactly in <code>allow_host</code>.</p>
<p>To reach the container runtime's networks and host gateway addresses, run the workload with
<code>--allow-docker-gateway</code> (API field <code>allow_docker_gateway</code>). To reach any other
refused address, use a profile without <code>insecure_allow_all</code> that names the host exactly in
<code>allow_host</code>.</p>
<p>This proxy checks the address when it resolves the name, so a host whose DNS answers change
quickly can get past this check; use the Envoy backend (<code>TOOLHIVE_NETWORK_PROXY=envoy</code>)
where that matters.</p>
</body></html>
`
)

type proxyDirection int

const (
	proxyIngress proxyDirection = iota
	proxyEgress
)

// createIngressSquidContainer creates an instance of the squid proxy for ingress traffic.
func createIngressSquidContainer(
	ctx context.Context,
	c *Client,
	containerName string,
	upstreamHost string,
	squidContainerName string,
	attachStdio bool,
	upstreamPort int,
	squidPort int,
	exposedPorts map[string]struct{},
	endpointsConfig map[string]*network.EndpointSettings,
	portBindings map[string][]runtime.PortBinding,
	ingressToken string,
) (string, error) {
	squidConfPath, err := writeProxyFile("squid.conf",
		ingressSquidConf(containerName, upstreamHost, upstreamPort, squidPort, ingressToken))
	if err != nil {
		return "", err
	}

	id, err := createSquidContainer(
		ctx,
		c,
		squidContainerName,
		attachStdio,
		exposedPorts,
		endpointsConfig,
		portBindings,
		squidConfPath,
	)
	if err != nil {
		removeProxyFile(squidConfPath)
	}
	return id, err
}

// createEgressSquidContainer creates an instance of the squid proxy for egress traffic.
func createEgressSquidContainer(
	ctx context.Context,
	c *Client,
	containerName string,
	squidContainerName string,
	attachStdio bool,
	exposedPorts map[string]struct{},
	endpointsConfig map[string]*network.EndpointSettings,
	perm *permissions.NetworkPermissions,
	allowDockerGateway bool,
	gatewayIPs []netip.Addr,
	workloadSubnets []netip.Prefix,
	blocked []netip.Prefix,
) (string, error) {
	squidConfPath, err := createTempEgressSquidConf(
		perm, containerName, allowDockerGateway, gatewayIPs, workloadSubnets, blocked)
	if err != nil {
		return "", fmt.Errorf("failed to create squid.conf: %w", err)
	}
	var extraMounts []runtime.Mount
	if len(blocked) > 0 {
		pagePath, err := writeProxyFile("squid-page.html", squidBlockedPage)
		if err != nil {
			return "", fmt.Errorf("failed to create squid error page: %w", err)
		}
		extraMounts = append(extraMounts, runtime.Mount{Source: pagePath, Target: squidBlockedPagePath, ReadOnly: true})
	}

	return createSquidContainer(
		ctx,
		c,
		squidContainerName,
		attachStdio,
		exposedPorts,
		endpointsConfig,
		nil,
		squidConfPath,
		extraMounts...,
	)
}

// createSquidContainer contains the shared logic for creating a squid container.
func createSquidContainer(
	ctx context.Context,
	c *Client, // TODO: refactor the methods we need from docker.Client into a lower level interface.
	squidContainerName string,
	attachStdio bool,
	exposedPorts map[string]struct{},
	endpointsConfig map[string]*network.EndpointSettings,
	portBindings map[string][]runtime.PortBinding, // used for ingress only
	squidConfPath string,
	extraMounts ...runtime.Mount,
) (string, error) {

	//nolint:gosec // G706: squid container name and image from config
	slog.Debug("setting up squid container", "name", squidContainerName, "image", getSquidImage())
	squidLabels := map[string]string{}
	lb.AddStandardLabels(squidLabels, squidContainerName, squidContainerName, "stdio", 80)
	squidLabels[ToolhiveAuxiliaryWorkloadLabel] = LabelValueTrue

	// pull the squid image if it is not already pulled
	squidImage := getSquidImage()
	// TODO: Move these down into an image operations layer.
	err := c.imageManager.PullImage(ctx, squidImage)
	if err != nil {
		// Check if the squid image exists locally before failing
		_, inspectErr := c.imageManager.ImageExists(ctx, squidImage)
		if inspectErr == nil {
			//nolint:gosec // G706: squid image name from config
			slog.Debug("squid image exists locally, continuing despite pull failure", "image", squidImage)
		} else {
			return "", fmt.Errorf("failed to pull squid image: %w", err)
		}
	}

	// Create container options
	config := &container.Config{
		Image:        getSquidImage(),
		Cmd:          nil,
		Env:          nil,
		Labels:       squidLabels,
		AttachStdin:  attachStdio,
		AttachStdout: attachStdio,
		AttachStderr: attachStdio,
		OpenStdin:    attachStdio,
		Tty:          false,
	}

	mounts := []runtime.Mount{}
	mounts = append(mounts, runtime.Mount{
		Source:   squidConfPath,
		Target:   "/etc/squid/squid.conf",
		ReadOnly: true,
	})
	mounts = append(mounts, extraMounts...)

	// Create squid host configuration
	squidHostConfig := &container.HostConfig{
		Mounts:      convertMounts(mounts),
		NetworkMode: container.NetworkMode("bridge"),
		CapAdd:      []string{"CAP_SETUID", "CAP_SETGID"},
		CapDrop:     nil,
		SecurityOpt: []string{"label:disable"},
		RestartPolicy: container.RestartPolicy{
			Name: "unless-stopped",
		},
	}
	if portBindings != nil {
		// Ingress only: an empty read-only directory over the packaged error
		// templates, which error_directory also names (see
		// writeIngressErrorPageConfig).
		squidHostConfig.Tmpfs = map[string]string{squidErrorTemplatesDir: "ro,size=16k"}
	}

	// Setup port bindings
	if portBindings != nil {
		if err := setupPortBindings(squidHostConfig, portBindings); err != nil {
			return "", NewContainerError(err, "", err.Error())
		}
	}

	// Setup port bindings
	if err := setupExposedPorts(config, exposedPorts); err != nil {
		return "", NewContainerError(err, "", err.Error())
	}

	// Create squid container itself
	squidContainerId, err := c.createContainer(ctx, squidContainerName, config, squidHostConfig, endpointsConfig)
	if err != nil {
		return "", fmt.Errorf("failed to create egress container: %w", err)
	}

	return squidContainerId, nil
}

// writeDockerGatewayDenyRules emits Squid ACL definitions and http_access deny
// rules that block the Docker gateway addresses. These rules MUST be written
// before any http_access allow rules: Squid evaluates access control in
// first-match-wins order, so a deny placed after an allow is never reached.
//
// gatewayIPs contains every bridge gateway, every discovered runtime host-alias
// IP and the host's own interface addresses.
// hostGatewayNames covers hostname-based access; the dst rule also covers direct
// IPs and other names resolving to a protected address.
//
// Unlike the allow-side hostname ACLs, this one omits -n: Squid's reverse-DNS
// fallback for an IP-literal target can only widen a deny, never bypass it.
func writeDockerGatewayDenyRules(sb *strings.Builder, gatewayIPs []netip.Addr) {
	sb.WriteString(
		"# Block Docker gateway addresses — opt in with --allow-docker-gateway\n" +
			"acl docker_gateway_hosts dstdomain " +
			strings.Join(hostGatewayNames[:], " ") + "\n" +
			gatewayAddrACL(gatewayDenyEntries(gatewayIPs)) +
			"http_access deny docker_gateway_hosts\n" +
			"http_access deny docker_gateway_ip\n\n",
	)
}

// writeDockerGatewayAllowRules emits Squid ACL definitions and http_access allow
// rules that grant access to the Docker gateway addresses. They are written when
// --allow-docker-gateway is set so the flag alone makes the host reachable — in
// allowlist mode, suppressing the deny is not enough, since Squid is
// first-match-wins and only a later allow can let the request through.
//
// The allow rules are emitted as standalone http_access lines that reference only
// the host/IP ACLs, NOT the port ACL. On a single http_access line Squid AND-s
// the ACLs together, so folding the gateway host into the port-restricted
// allowed_ports/allowed_dsts rule would block it on the arbitrary ports that
// host-local services use (5432, 3306, 6379, 8080, …). Gateway access is
// therefore port-independent — a deliberate relaxation, since reaching the host
// is already a separate, more-privileged opt-in.
//
// Like the deny rules, these MUST precede any later http_access allow/deny so
// they are reached under Squid's first-match-wins evaluation.
//
// The hostname ACL carries -n for the reason given on writeOutboundACLs. The
// gateway IPs are granted by the dst ACL beside it, so no IP-literal target needs
// the reverse lookup to match.
//
// See writeDockerGatewayDenyRules for the meaning of gatewayIPs and the gateway
// hostnames.
func writeDockerGatewayAllowRules(sb *strings.Builder, gatewayIPs []netip.Addr) {
	sb.WriteString(
		"# Grant Docker gateway access — enabled via --allow-docker-gateway\n" +
			"acl docker_gateway_hosts dstdomain -n " +
			strings.Join(hostGatewayNames[:], " ") + "\n" +
			gatewayAddrACL(gatewayAddrEntries(gatewayIPs)) +
			"http_access allow docker_gateway_hosts\n" +
			"http_access allow docker_gateway_ip\n\n",
	)
}

// writeIngressTokenRules emits the ingress rules that admit only requests that
// carry the deployment's ingress token, which only the proxy runner sends, and
// strip the header before the request reaches the MCP server. The published
// port is bound to 127.0.0.1 only, but that does not keep other clients out:
// containers on the shared external network reach the container port
// directly, and on Docker Desktop, Podman machine and Lima the host aliases
// forward to the host loopback. The token is hex (see validateIngressToken),
// so it needs no regex escaping. This MUST precede every http_access allow.
//
// Every reply to a request without the token is the ingress refusing it, and
// carries runtime.IngressRefusedHeader; the header is stripped from the MCP
// server's replies, so the proxy runner's health check can tell the two apart.
//
// CONNECT is refused because inside a tunnel the token header would not be
// stripped, and TRACE because Squid answers a TRACE with Max-Forwards: 0
// itself, echoing the request headers, the token among them.
func writeIngressTokenRules(sb *strings.Builder, ingressToken string) {
	sb.WriteString("# Refuse CONNECT and TRACE: a tunnel keeps the token header, a TRACE echoes it\n" +
		"acl toolhive_connect method CONNECT\n" +
		"http_access deny toolhive_connect\n" +
		"acl toolhive_trace method TRACE\n" +
		"http_access deny toolhive_trace\n" +
		"# Admit only the proxy runner, which sends the deployment's ingress token\n" +
		"acl toolhive_runner req_header " + runtime.IngressTokenHeader + " ^" + ingressToken + "$\n" +
		"http_access deny !toolhive_runner\n" +
		"request_header_access " + runtime.IngressTokenHeader + " deny all\n" +
		"# Mark the refusals: every reply to a request without the token is one.\n" +
		"# The MCP server's own replies never carry the marker.\n" +
		"reply_header_access " + runtime.IngressRefusedHeader + " deny all\n" +
		"reply_header_add " + runtime.IngressRefusedHeader + " true !toolhive_runner\n\n")
}

// writeWorkloadClientRules emits the egress rule that admits only clients on
// the workload's internal network, where the workload reaches its proxy. Any
// other client, such as another workload's container on the shared external
// network, could otherwise use this proxy to reach this workload's MCP
// container directly, skipping its ingress and proxy runner, or relay through
// this workload's policy. This MUST precede every http_access allow.
func writeWorkloadClientRules(sb *strings.Builder, workloadSubnets []netip.Prefix) {
	sb.WriteString("# Admit only the workload, on its internal network\nacl toolhive_workload src")
	for _, subnet := range workloadSubnets {
		sb.WriteString(" " + subnet.String())
	}
	sb.WriteString("\nhttp_access deny !toolhive_workload\n\n")
}

// writeBlockedDestinationRules refuses the blocked destinations (see
// proxySpec.blockedDestinations) and precedes every allow, the gateway rules
// included. dst matches a name when any of its addresses matches, so a gateway
// allow placed first would also admit a name that resolves to a gateway and to
// a refused address, and Squid may connect to either. Under
// --allow-docker-gateway the caller therefore cuts the gateway addresses out of
// blocked (excludeAddrs), so a gateway inside a refused range, such as
// Podman's 169.254.1.2, stays reachable. Otherwise the rules precede the
// gateway deny rules, whose hostname ACL makes Squid look up the name of an
// IP-literal target, so a blocked address is refused without waiting on that
// lookup. Each IPv4 range is also refused in the IPv6 forms that embed it
// (squidEmbeddedIPv4Forms). Under a profile that allows any host it covers every
// request; otherwise (blocked is then set only for wildcard allow_host
// entries) it covers requests that a wildcard entry matches and no exact entry
// does. dst resolves a host name and matches if any of its addresses is
// blocked; Squid then connects using the same cached answer, which it keeps
// for at least negative_dns_ttl, so a name that rebinds across the expiry can
// get past it. The refusal page says why (see squidBlockedPage).
func writeBlockedDestinationRules(
	sb *strings.Builder, networkPermissions *permissions.NetworkPermissions, blocked []netip.Prefix,
) {
	if len(blocked) == 0 {
		return
	}
	// Squid reads a configuration line into a fixed-size buffer, so the list
	// is written a few entries per line; repeated acl lines with one name add
	// to the same ACL.
	sb.WriteString("# Refuse loopback, link-local, cloud metadata and container network addresses\n")
	entries := append(slices.Clone(blocked), squidEmbeddedIPv4Forms(blocked)...)
	for chunk := range slices.Chunk(entries, squidACLEntriesPerLine) {
		sb.WriteString("acl toolhive_blocked_dst dst")
		for _, prefix := range chunk {
			sb.WriteString(" " + prefix.String())
		}
		sb.WriteString("\n")
	}
	sb.WriteString("deny_info " + squidBlockedPageName + " toolhive_blocked_dst\n")

	spec := proxySpec{Permissions: networkPermissions}
	if spec.allowsAnyHost(squidNilProfileAllowsAll) {
		sb.WriteString("http_access deny toolhive_blocked_dst\n\n")
		return
	}
	wildcard, exact := spec.wildcardHosts()
	rule := "http_access deny toolhive_wildcard_dsts"
	sb.WriteString("acl toolhive_wildcard_dsts dstdomain -n " + strings.Join(squidDomains(wildcard), " ") + "\n")
	if len(exact) > 0 {
		sb.WriteString("acl toolhive_exact_dsts dstdomain -n " + strings.Join(squidDomains(exact), " ") + "\n")
		rule += " !toolhive_exact_dsts"
	}
	// toolhive_blocked_dst comes last: it is the only ACL that resolves the
	// name, and deny_info applies to the last ACL on the denying line.
	sb.WriteString(rule + " toolhive_blocked_dst\n\n")
}

// squidACLEntriesPerLine is how many addresses writeBlockedDestinationRules
// and gatewayAddrACL put on one acl line.
const squidACLEntriesPerLine = 16

// squidEmbeddedIPv4Forms returns the IPv6 forms that embed the IPv4 prefixes
// (see embeddedIPv4Forms) other than IPv4-mapped, plus the deprecated
// IPv4-compatible form (::a.b.c.d). Squid already matches an IPv4-mapped
// address against the IPv4 range, but not a NAT64, 6to4 or IPv4-compatible
// one, which reaches the IPv4 address only through a translator.
func squidEmbeddedIPv4Forms(prefixes []netip.Prefix) []netip.Prefix {
	mapped := netip.MustParsePrefix("::ffff:0:0/96")
	var forms []netip.Prefix
	for _, form := range embeddedIPv4Forms(prefixes) {
		if !mapped.Contains(form.Addr()) {
			forms = append(forms, form)
		}
	}
	thisNetwork := netip.MustParsePrefix("0.0.0.0/8")
	for _, prefix := range prefixes {
		// ::/104, the form of 0.0.0.0/8, would hold :: and ::1, which are
		// listed on their own; Squid warns about overlapping entries.
		if !prefix.Addr().Is4() || thisNetwork.Overlaps(prefix) {
			continue
		}
		var compatible [16]byte
		v4 := prefix.Addr().As4()
		copy(compatible[12:], v4[:])
		forms = append(forms, netip.PrefixFrom(netip.AddrFrom16(compatible), 96+prefix.Bits()))
	}
	return forms
}

// squidDomains returns allow_host entries as dstdomain values: Squid matches a
// domain and its subdomains with a leading dot, and does not read
// "*.example.com" as a wildcard, so that form is written as ".example.com".
// Entries that become duplicates are dropped.
func squidDomains(hosts []string) []string {
	domains := make([]string, 0, len(hosts))
	for _, host := range hosts {
		if rest, ok := strings.CutPrefix(host, "*."); ok {
			host = "." + rest
		}
		if !slices.Contains(domains, host) {
			domains = append(domains, host)
		}
	}
	return domains
}

// gatewayAddrACL returns the docker_gateway_ip acl lines, a few entries per
// line for the reason given in writeBlockedDestinationRules.
func gatewayAddrACL(entries []string) string {
	var sb strings.Builder
	for chunk := range slices.Chunk(entries, squidACLEntriesPerLine) {
		sb.WriteString("acl docker_gateway_ip dst " + strings.Join(chunk, " ") + "\n")
	}
	return sb.String()
}

// gatewayAddrEntries returns the gateway addresses as acl entries.
func gatewayAddrEntries(gateways []netip.Addr) []string {
	entries := make([]string, len(gateways))
	for i, gateway := range gateways {
		entries[i] = gateway.String()
	}
	return entries
}

// gatewayDenyEntries returns the gateway addresses and the IPv6 forms that
// embed the IPv4 ones (see squidEmbeddedIPv4Forms), as Envoy refuses them.
// Only the deny side lists the embedded forms: the allow side grants the
// plain addresses and nothing that reaches them through a translator.
func gatewayDenyEntries(gateways []netip.Addr) []string {
	var v4 []netip.Prefix
	for _, gateway := range gateways {
		if gateway.Is4() {
			v4 = append(v4, netip.PrefixFrom(gateway, gateway.BitLen()))
		}
	}
	entries := gatewayAddrEntries(gateways)
	for _, form := range squidEmbeddedIPv4Forms(v4) {
		entries = append(entries, form.String())
	}
	return entries
}

func createTempEgressSquidConf(
	networkPermissions *permissions.NetworkPermissions,
	serverHostname string,
	allowDockerGateway bool,
	gatewayIPs []netip.Addr,
	workloadSubnets []netip.Prefix,
	blocked []netip.Prefix,
) (string, error) {
	var sb strings.Builder

	writeCommonConfig(&sb, serverHostname, proxyEgress)
	writeWorkloadClientRules(&sb, workloadSubnets)

	// Handle Docker gateway access. MUST precede any http_access allow — Squid
	// is first-match-wins. When --allow-docker-gateway is set, emit explicit
	// allow rules so the flag alone grants host access; otherwise block the
	// gateway addresses.
	// writeBlockedDestinationRules explains its place on each side.
	if allowDockerGateway {
		writeBlockedDestinationRules(&sb, networkPermissions, excludeAddrs(blocked, gatewayIPs))
		writeDockerGatewayAllowRules(&sb, gatewayIPs)
	} else {
		writeBlockedDestinationRules(&sb, networkPermissions, blocked)
		writeDockerGatewayDenyRules(&sb, gatewayIPs)
	}

	if networkPermissions == nil || (networkPermissions.Outbound != nil && networkPermissions.Outbound.InsecureAllowAll) {
		sb.WriteString("# Allow all traffic\nhttp_access allow all\n")
	} else {
		writeOutboundACLs(&sb, networkPermissions.Outbound)
		writeHttpAccessRules(&sb, networkPermissions.Outbound)
	}

	sb.WriteString("http_access deny all\n")

	return writeProxyFile("squid.conf", sb.String())
}

func writeCommonConfig(sb *strings.Builder, hostnameBase string, direction proxyDirection) {
	var serverHostname string

	if direction == proxyEgress {
		serverHostname = hostnameBase + "-egress"
		sb.WriteString("http_port 3128\n")
	} else {
		serverHostname = hostnameBase + "-ingress"
	}

	sb.WriteString(
		"visible_hostname " + serverHostname + "\n" +
			"access_log stdio:/dev/stdout squid\n" +
			"pid_filename none\n" +
			"# Avoid allocation errors caused by max_filedescriptors inference\n" +
			"max_filedescriptors 1024\n" +
			"# Disable memory and disk caching\n" +
			"cache deny all\n" +
			"cache_mem 0 MB\n" +
			"maximum_object_size 0 KB\n" +
			"maximum_object_size_in_memory 0 KB\n" +
			"# Don't use cache directories\n" +
			"cache_store_log none\n\n")
}

func writeOutboundACLs(sb *strings.Builder, outbound *permissions.OutboundNetworkPermissions) {
	if len(outbound.AllowPort) > 0 {
		sb.WriteString("# Define allowed ports\nacl allowed_ports port")
		for _, port := range outbound.AllowPort {
			sb.WriteString(" " + strconv.Itoa(port))
		}
		sb.WriteString("\n")
	}

	if len(outbound.AllowHost) > 0 {
		// -n disables Squid's reverse-DNS fallback. Without it, an IP-literal
		// target that is not itself listed is matched by its PTR name, which
		// whoever controls the address's reverse zone sets, so any server could
		// claim an allowed host name. With -n, an IP literal matches only when
		// the literal itself is listed, as in the Envoy backend.
		sb.WriteString("# Define allowed destinations\nacl allowed_dsts dstdomain -n")
		for _, host := range squidDomains(outbound.AllowHost) {
			sb.WriteString(" " + host)
		}
		sb.WriteString("\n")
	}
}

func writeHttpAccessRules(sb *strings.Builder, outbound *permissions.OutboundNetworkPermissions) {
	var conditions []string
	if len(outbound.AllowPort) > 0 {
		conditions = append(conditions, "allowed_ports")
	}
	if len(outbound.AllowHost) > 0 {
		conditions = append(conditions, "allowed_dsts")
	}
	if len(conditions) > 0 {
		sb.WriteString("\n# Define http_access rules\n")
		sb.WriteString("http_access allow " + strings.Join(conditions, " ") + "\n")
	}
}

func getSquidImage() string {
	if egressImage := os.Getenv("TOOLHIVE_EGRESS_IMAGE"); egressImage != "" {
		return egressImage
	}
	return defaultSquidImage
}

// squidProxy is the default networkProxy implementation. It creates egress and
// ingress Squid-based proxy containers for isolated workloads.
type squidProxy struct {
	client *Client
}

// SetupEgress creates the egress Squid container before the MCP container is
// created and returns the proxy env vars to inject into the workload.
func (s *squidProxy) SetupEgress(ctx context.Context, spec proxySpec) (egressResult, error) {
	egressContainerName := fmt.Sprintf("%s-egress", spec.WorkloadName)
	_, err := createEgressSquidContainer(
		ctx, s.client, spec.WorkloadName, egressContainerName,
		spec.AttachStdio, nil, spec.Endpoints, spec.Permissions,
		spec.AllowDockerGateway, spec.GatewayIPs, spec.InternalSubnets,
		spec.blockedDestinations(squidNilProfileAllowsAll),
	)
	if err != nil {
		return egressResult{}, fmt.Errorf("failed to create egress container: %w", err)
	}
	// ingressPort stays 0: squid creates and binds the ingress container later,
	// in SetupIngress, once the MCP container's hostname resolves.
	return egressResult{EnvVars: addEgressEnvVars(nil, egressContainerName)}, nil
}

// SetupIngress creates the ingress Squid container after the MCP container
// exists. Creating it here (rather than before the MCP container) ensures the
// cache_peer hostname resolves on first probe; a Squid ingress created against a
// not-yet-existent upstream caches the negative DNS lookup and never recovers
// within the workload's readiness window.
func (s *squidProxy) SetupIngress(ctx context.Context, spec proxySpec, _ egressResult) (int, error) {
	if spec.TransportType == "stdio" || spec.UpstreamPort == 0 {
		return 0, nil
	}
	if err := validateIngressToken(spec.IngressToken); err != nil {
		return 0, err
	}
	// Prefer the resolved upstream IP so the cache_peer has no DNS dependency;
	// fall back to the workload name when unset (see proxySpec.UpstreamHost).
	upstreamHost := spec.UpstreamHost
	if upstreamHost == "" {
		upstreamHost = spec.WorkloadName
	}
	ingressPort, err := s.client.setupIngressContainer(
		ctx, spec.WorkloadName, upstreamHost, spec.UpstreamPort, spec.AttachStdio, spec.Endpoints, spec.IngressToken,
	)
	if err != nil {
		return 0, err
	}
	return ingressPort, nil
}

// ingressSquidConf renders the ingress Squid configuration. It holds the
// ingress token, so it is only written to the ingress config directory.
//
// The ingress checks no Host header, like the Envoy ingress: the token admits
// only the proxy runner, whatever Host its --target-host gives it, and refuses
// every other client, a DNS-rebinding browser page included. A profile's
// inbound.allow_host therefore has no effect here.
func ingressSquidConf(
	serverHostname string,
	upstreamHost string,
	upstreamPort int,
	squidPort int,
	ingressToken string,
) string {
	var sb strings.Builder

	writeCommonConfig(&sb, serverHostname, proxyIngress)
	writeIngressErrorPageConfig(&sb)
	writeIngressTokenRules(&sb, ingressToken)

	writeIngressProxyConfig(&sb, serverHostname, upstreamHost, upstreamPort, squidPort)
	sb.WriteString("http_access allow toolhive_runner\nhttp_access deny all\n")

	return sb.String()
}

// squidErrorTemplatesDir is where the proxy image keeps Squid's error page
// templates, which Squid falls back to when error_directory lacks a page.
const squidErrorTemplatesDir = "/usr/share/squid/errors/templates"

// writeIngressErrorPageConfig keeps request data out of the ingress's error
// pages. The packaged templates for some errors (ERR_INVALID_REQ,
// ERR_INVALID_RESP) print the full request with %R, and with email_err_data
// most print it into a mailto link with %W, so an error page would echo the
// ingress token back to the client, which the proxy runner passes through.
// The ingress container mounts an empty read-only directory over the packaged
// templates, which error_directory points at, so every error gets Squid's
// built-in static page ("Internal Error: Missing Template ERR_...") with the
// status code unchanged.
func writeIngressErrorPageConfig(sb *strings.Builder) {
	sb.WriteString("# Static error pages: never echo the request, which carries the ingress token\n" +
		"email_err_data off\n" +
		"error_directory " + squidErrorTemplatesDir + "\n\n")
}

func writeIngressProxyConfig(
	sb *strings.Builder,
	serverHostname string,
	upstreamHost string,
	upstreamPort int,
	squidPort int,
) {
	portNum := strconv.Itoa(upstreamPort)
	squidPortNum := strconv.Itoa(squidPort)
	// cache_peer targets upstreamHost (the MCP container's IP), not its name, so
	// the peer has no DNS lookup to cache-and-latch on a cold-start miss (#6063).
	// defaultsite keeps the name for the origin Host header. standby=2 keeps warm
	// idle connections open to the upstream so the first request after a cold
	// start (notably a long-lived GET SSE stream that a server-initiated request
	// rides on) is forwarded without paying inline TCP connect latency. Without
	// it, the cold first GET races behind a later POST that reuses a warmed path,
	// reordering server->client streams.
	sb.WriteString(
		"\n# Reverse proxy setup for port " + portNum + "\n" +
			"http_port 0.0.0.0:" + squidPortNum + " accel defaultsite=" + serverHostname + "\n" +
			"cache_peer " + upstreamHost + " parent " + portNum + " 0 no-query originserver name=origin_" +
			portNum + " connect-timeout=5 connect-fail-limit=5 standby=2\n")
}
