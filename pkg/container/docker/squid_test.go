// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
	"github.com/stacklok/toolhive/pkg/container/runtime"
)

func TestCreateSquidContainer_Basics(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	var gotHost *container.HostConfig

	var createCalled bool
	var startCalled bool

	api := &fakeDockerAPI{
		createFunc: func(_ context.Context, _ *container.Config, host *container.HostConfig, _ *network.NetworkingConfig, _ *v1.Platform, _ string) (container.CreateResponse, error) {
			createCalled = true
			gotHost = host
			return container.CreateResponse{ID: "cid-new"}, nil
		},
		startFunc: func(_ context.Context, id string, _ mobyclient.ContainerStartOptions) error {
			startCalled = true
			assert.Equal(t, "cid-new", id)
			return nil
		},
	}

	c := &Client{
		api:          api,
		imageManager: &fakeImageManager{pulledImages: map[string]struct{}{defaultSquidImage: {}}},
	}

	_, err := createSquidContainer(
		ctx,
		c,
		"squid-test",
		true,
		map[string]struct{}{},
		map[string]*network.EndpointSettings{},
		map[string][]runtime.PortBinding{},
		"/tmp/squid.conf",
	)

	require.NoError(t, err)

	require.True(t, createCalled)
	require.True(t, startCalled)

	// Validate HostConfig
	require.NotNil(t, gotHost)
	assert.Equal(t, gotHost.NetworkMode, container.NetworkMode("bridge"))
	assert.ElementsMatch(t, gotHost.Mounts, []mount.Mount{
		{
			Type:     mount.TypeBind,
			Source:   "/tmp/squid.conf",
			Target:   "/etc/squid/squid.conf",
			ReadOnly: true,
		},
	})
	assert.ElementsMatch(t, gotHost.CapAdd, []string{"CAP_SETUID", "CAP_SETGID"})
	assert.Nil(t, gotHost.CapDrop)
	assert.Contains(t, gotHost.SecurityOpt, "label:disable")
	assert.Equal(t, gotHost.RestartPolicy, container.RestartPolicy{
		Name: "unless-stopped",
	})
	// TODO: Validate exposed ports & port bindings
}

func TestCreateTempEgressSquidConf_AllowAllWhenNil(t *testing.T) {
	t.Parallel()

	fp, err := createTempEgressSquidConf(nil, "server", false, testGatewayIPs, testInternalSubnets, nil)
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(fp) })

	b, err := os.ReadFile(fp)
	require.NoError(t, err)
	s := string(b)

	assert.Contains(t, s, "visible_hostname server-egress")
	assert.Contains(t, s, "http_port 3128")
	assert.Contains(t, s, "http_access allow all")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(s), "http_access deny all"))

	// Docker gateway must be blocked even with nil permissions.
	assert.Contains(t, s, "http_access deny docker_gateway_hosts")
	assert.Contains(t, s, "http_access deny docker_gateway_ip")
	// Deny must precede allow — Squid is first-match-wins.
	assert.Less(t,
		strings.Index(s, "http_access deny docker_gateway_hosts"),
		strings.Index(s, "http_access allow all"),
	)

	info, err := os.Stat(fp)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

func TestCreateTempEgressSquidConf_AllowAllWhenInsecure(t *testing.T) {
	t.Parallel()

	cfg := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{
			InsecureAllowAll: true,
		},
	}
	fp, err := createTempEgressSquidConf(cfg, "server", false, testGatewayIPs, testInternalSubnets, nil)
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(fp) })

	b, err := os.ReadFile(fp)
	require.NoError(t, err)
	s := string(b)

	assert.Contains(t, s, "visible_hostname server-egress")
	assert.Contains(t, s, "http_port 3128")
	assert.Contains(t, s, "http_access allow all")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(s), "http_access deny all"))

	// InsecureAllowAll must NOT suppress the Docker gateway block.
	assert.Contains(t, s, "http_access deny docker_gateway_hosts")
	assert.Contains(t, s, "http_access deny docker_gateway_ip")
	// Deny must precede allow — Squid is first-match-wins.
	assert.Less(t,
		strings.Index(s, "http_access deny docker_gateway_hosts"),
		strings.Index(s, "http_access allow all"),
	)

	info, err := os.Stat(fp)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

func TestCreateTempEgressSquidConf_WithACLs(t *testing.T) {
	t.Parallel()

	cfg := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{
			InsecureAllowAll: false,
			AllowPort:        []int{80, 443},
			AllowHost:        []string{"example.com", "api.github.com"},
		},
	}
	fp, err := createTempEgressSquidConf(cfg, "edge", false, testGatewayIPs, testInternalSubnets, nil)
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(fp) })

	b, err := os.ReadFile(fp)
	require.NoError(t, err)
	s := string(b)

	assert.Contains(t, s, "visible_hostname edge-egress")
	assert.Contains(t, s, "# Define allowed ports\nacl allowed_ports port 80 443")
	assert.Contains(t, s, "# Define allowed destinations\nacl allowed_dsts dstdomain -n example.com api.github.com")
	assert.Contains(t, s, "\n# Define http_access rules\n")
	assert.Contains(t, s, "http_access allow allowed_ports allowed_dsts")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(s), "http_access deny all"))

	// Docker gateway must be blocked even with an explicit ACL allowlist.
	assert.Contains(t, s, "http_access deny docker_gateway_hosts")
	assert.Contains(t, s, "http_access deny docker_gateway_ip")
	// Deny must precede the allow rule — Squid is first-match-wins.
	assert.Less(t,
		strings.Index(s, "http_access deny docker_gateway_hosts"),
		strings.Index(s, "http_access allow allowed_ports allowed_dsts"),
	)

	info, err := os.Stat(fp)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

// Every dstdomain ACL that grants egress access must carry -n. Without it Squid
// matches an IP-literal target that is not itself listed by its reverse-DNS
// name, which whoever controls the address's reverse zone sets, so any server
// could claim an allowed host name. Deny-only ACLs may keep the lookup: it can
// only widen a deny.
func TestCreateTempEgressSquidConf_AllowACLsDisableReverseLookup(t *testing.T) {
	t.Parallel()

	allowlist := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{
			AllowPort: []int{443},
			AllowHost: []string{"api.github.com", ".example.com", "192.0.2.10"},
		},
	}
	allowAll := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{InsecureAllowAll: true},
	}

	tests := []struct {
		name               string
		permissions        *permissions.NetworkPermissions
		allowDockerGateway bool
		wantAllowACLs      []string
	}{
		{
			name:          "allowlist",
			permissions:   allowlist,
			wantAllowACLs: []string{"allowed_dsts"},
		},
		{
			name:               "allowlist with allow-docker-gateway",
			permissions:        allowlist,
			allowDockerGateway: true,
			wantAllowACLs:      []string{"allowed_dsts", "docker_gateway_hosts"},
		},
		{
			name:               "allow-all with allow-docker-gateway",
			permissions:        allowAll,
			allowDockerGateway: true,
			wantAllowACLs:      []string{"docker_gateway_hosts"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fp, err := createTempEgressSquidConf(tt.permissions, "edge", tt.allowDockerGateway, testGatewayIPs, testInternalSubnets, nil)
			require.NoError(t, err)
			t.Cleanup(func() { removeProxyFile(fp) })

			b, err := os.ReadFile(fp)
			require.NoError(t, err)
			lines := strings.Split(string(b), "\n")

			// ACL names referenced by any http_access allow line.
			allowed := map[string]bool{}
			for _, line := range lines {
				if fields := strings.Fields(line); len(fields) > 2 && fields[0] == "http_access" && fields[1] == "allow" {
					for _, name := range fields[2:] {
						allowed[name] = true
					}
				}
			}

			var checked []string
			for _, line := range lines {
				fields := strings.Fields(line)
				if len(fields) < 4 || fields[0] != "acl" || !allowed[fields[1]] {
					continue
				}
				if fields[2] != "dstdomain" && fields[2] != "dstdom_regex" {
					continue
				}
				checked = append(checked, fields[1])
				assert.Equal(t, "-n", fields[3], "allow ACL %q must disable reverse lookups: %q", fields[1], line)
			}
			assert.ElementsMatch(t, tt.wantAllowACLs, checked)
		})
	}
}

func TestCreateTempIngressSquidConf_Basics(t *testing.T) {
	t.Parallel()

	s := ingressSquidConf("svc-example", "10.89.0.7", 8080, 18080, testIngressToken)

	assert.Contains(t, s, "visible_hostname svc-example-ingress")
	assert.Contains(t, s, "\n# Reverse proxy setup for port 8080\n")
	// defaultsite keeps the name; cache_peer targets the resolved upstream IP so
	// the peer has no DNS lookup to latch on (see #6063).
	assert.Contains(t, s, "http_port 0.0.0.0:18080 accel defaultsite=svc-example")
	assert.Contains(t, s, "cache_peer 10.89.0.7 parent 8080 0 no-query originserver name=origin_8080")
	// standby=2 pre-warms upstream connections so a cold first GET SSE stream is
	// not reordered behind a later POST (fixes the sampling conformance flake).
	assert.Contains(t, s, "connect-timeout=5 connect-fail-limit=5 standby=2")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(s), "http_access allow toolhive_runner\nhttp_access deny all"))
}

// TestIngressSquidConfChecksNoHost verifies that, like the Envoy ingress, the
// Squid ingress admits the proxy runner by its token alone, whatever Host its
// --target-host gives it: the only allow rule is the token ACL, and no ACL
// matches the Host name or a resolved address.
func TestIngressSquidConfChecksNoHost(t *testing.T) {
	t.Parallel()

	s := ingressSquidConf("svc", "10.89.0.7", 8080, 18080, testIngressToken)

	assert.NotRegexp(t, `(?m)^acl \S+ (dstdomain|dst|dstdom_regex) `, s)
	var allows []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "http_access allow ") {
			allows = append(allows, line)
		}
	}
	assert.Equal(t, []string{"http_access allow toolhive_runner"}, allows)
}

func TestCreateTempEgressSquidConf_DockerGatewayBlocking(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		permissions        *permissions.NetworkPermissions
		allowDockerGateway bool
		expectDenyRule     bool
		expectAllowRule    bool
		expectAllowAll     bool
		expectContains     []string // additional substrings that must appear
	}{
		{
			name:           "nil permissions blocks docker gateway",
			permissions:    nil,
			expectDenyRule: true,
			expectAllowAll: true,
		},
		{
			name: "InsecureAllowAll still blocks docker gateway",
			permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					InsecureAllowAll: true,
				},
			},
			expectDenyRule: true,
			expectAllowAll: true,
		},
		{
			name: "allow-docker-gateway opt-in emits allow rules instead of deny",
			permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					InsecureAllowAll: true,
				},
			},
			allowDockerGateway: true,
			expectDenyRule:     false,
			expectAllowRule:    true,
			expectAllowAll:     true,
		},
		{
			name: "ACL-based outbound without opt-in blocks docker gateway",
			permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"example.com"},
				},
			},
			expectDenyRule: true,
			expectAllowAll: false,
		},
		{
			name: "ACL-based outbound with allow-docker-gateway emits gateway allow rules and keeps ACL allow",
			permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"example.com"},
					AllowPort: []int{443},
				},
			},
			allowDockerGateway: true,
			expectDenyRule:     false,
			expectAllowRule:    true,
			expectAllowAll:     false,
			expectContains: []string{
				"acl allowed_ports port 443",
				"acl allowed_dsts dstdomain -n example.com",
				"http_access allow allowed_ports allowed_dsts",
			},
		},
		{
			// Listing host.docker.internal in allow_host is NOT sufficient on its
			// own: without the opt-in the gateway deny is still written, and
			// because Squid is first-match-wins the deny (asserted to precede the
			// allow below) blocks the request before the allowed_dsts allow is
			// reached. Reaching the gateway requires BOTH the flag and the host.
			name: "host.docker.internal in allow_host without opt-in is still blocked",
			permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"host.docker.internal"},
					AllowPort: []int{8080},
				},
			},
			allowDockerGateway: false,
			expectDenyRule:     true,
			expectAllowAll:     false,
			expectContains: []string{
				"acl allowed_dsts dstdomain -n host.docker.internal",
				"http_access allow allowed_ports allowed_dsts",
			},
		},
		{
			// With the opt-in the deny is dropped and the standalone gateway
			// allow rules grant access — no manual allowlist entry required.
			name: "host.docker.internal with opt-in is allowed via standalone gateway rules",
			permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"host.docker.internal"},
					AllowPort: []int{8080},
				},
			},
			allowDockerGateway: true,
			expectDenyRule:     false,
			expectAllowRule:    true,
			expectAllowAll:     false,
			expectContains: []string{
				"acl allowed_dsts dstdomain -n host.docker.internal",
				"http_access allow allowed_ports allowed_dsts",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fp, err := createTempEgressSquidConf(tt.permissions, "server", tt.allowDockerGateway, testGatewayIPs, testInternalSubnets, nil)
			require.NoError(t, err)
			t.Cleanup(func() { removeProxyFile(fp) })

			b, err := os.ReadFile(fp)
			require.NoError(t, err)
			s := string(b)

			// A given config either blocks the gateway (deny rules) or grants it
			// (allow rules), never both.
			assert.False(t, tt.expectDenyRule && tt.expectAllowRule,
				"a config cannot both deny and allow the docker gateway")

			switch {
			case tt.expectDenyRule:
				assert.Contains(t, s, "acl docker_gateway_hosts dstdomain host.docker.internal gateway.docker.internal")
				assert.Contains(t, s, "acl docker_gateway_ip dst 172.17.0.1")
				assert.Contains(t, s, "http_access deny docker_gateway_hosts")
				assert.Contains(t, s, "http_access deny docker_gateway_ip")

				// Deny must precede every allow rule — Squid is first-match-wins.
				denyIdx := strings.Index(s, "http_access deny docker_gateway_hosts")
				firstAllowIdx := strings.Index(s, "http_access allow ")
				if firstAllowIdx != -1 {
					assert.Less(t, denyIdx, firstAllowIdx,
						"docker gateway deny must appear before any http_access allow")
				}
			case tt.expectAllowRule:
				assert.Contains(t, s, "acl docker_gateway_hosts dstdomain -n host.docker.internal gateway.docker.internal")
				assert.Contains(t, s, "acl docker_gateway_ip dst 172.17.0.1")
				assert.Contains(t, s, "http_access allow docker_gateway_hosts")
				assert.Contains(t, s, "http_access allow docker_gateway_ip")
				// The gateway must never be denied when the opt-in is set.
				assert.NotContains(t, s, "http_access deny docker_gateway_hosts")
				assert.NotContains(t, s, "http_access deny docker_gateway_ip")

				// The gateway allow must precede the final catch-all deny —
				// Squid is first-match-wins.
				assert.Less(t,
					strings.Index(s, "http_access allow docker_gateway_hosts"),
					strings.LastIndex(s, "http_access deny all"),
					"docker gateway allow must appear before the catch-all deny")
			default:
				assert.NotContains(t, s, "docker_gateway_hosts")
				assert.NotContains(t, s, "docker_gateway_ip")
			}

			if tt.expectAllowAll {
				assert.Contains(t, s, "http_access allow all")
			}

			for _, sub := range tt.expectContains {
				assert.Contains(t, s, sub)
			}

			assert.True(t, strings.HasSuffix(strings.TrimSpace(s), "http_access deny all"))
		})
	}
}

func TestGetSquidImage(t *testing.T) {
	t.Parallel()

	// Save and restore env
	orig, had := os.LookupEnv("TOOLHIVE_EGRESS_IMAGE")
	if had {
		t.Cleanup(func() { _ = os.Setenv("TOOLHIVE_EGRESS_IMAGE", orig) })
	} else {
		t.Cleanup(func() { _ = os.Unsetenv("TOOLHIVE_EGRESS_IMAGE") })
	}

	// Default
	_ = os.Unsetenv("TOOLHIVE_EGRESS_IMAGE")
	assert.Equal(t, "ghcr.io/stacklok/toolhive/egress-proxy:latest", getSquidImage())

	// Override
	override := "ghcr.io/example/custom-squid:1.2.3"
	_ = os.Setenv("TOOLHIVE_EGRESS_IMAGE", override)
	assert.Equal(t, override, getSquidImage())
}

// TestEgressSquidFilesWrittenToPrivateDir verifies that the egress config and
// the error page go to new private directories below proxyFileRoot, like the
// ingress configs, rather than to the shared temp directory.
func TestEgressSquidFilesWrittenToPrivateDir(t *testing.T) {
	t.Parallel()

	conf, err := createTempEgressSquidConf(nil, "s1", false, testGatewayIPs, testInternalSubnets, nil)
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(conf) })

	root, err := filepath.EvalSymlinks(netproxy.ProxyFileRoot)
	require.NoError(t, err)
	assert.Equal(t, root, filepath.Dir(filepath.Dir(conf)))
	assert.Equal(t, "squid.conf", filepath.Base(conf))
}

func TestEgressSquidConfigRendersEveryGatewayBeforeProfileAllows(t *testing.T) {
	t.Parallel()

	gateways := []netip.Addr{
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("2001:db8::1"),
	}
	path, err := createTempEgressSquidConf(nil, "server", false, gateways, testInternalSubnets, nil)
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(path) })

	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	config := string(contents)
	assert.Contains(t, config, "acl docker_gateway_ip dst 10.0.0.1 2001:db8::1")
	assert.Less(t,
		strings.Index(config, "http_access deny docker_gateway_ip"),
		strings.Index(config, "http_access allow all"),
	)
}

// TestEgressSquidAdmitsOnlyTheWorkload verifies that the egress proxy admits
// only clients on the workload's internal network, before any other rule.
func TestEgressSquidAdmitsOnlyTheWorkload(t *testing.T) {
	t.Parallel()

	allowAll := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{InsecureAllowAll: true},
	}
	for _, allowGateway := range []bool{false, true} {
		path, err := createTempEgressSquidConf(allowAll, "server", allowGateway, testGatewayIPs, testInternalSubnets, nil)
		require.NoError(t, err)
		t.Cleanup(func() { removeProxyFile(path) })
		contents, err := os.ReadFile(path)
		require.NoError(t, err)
		config := string(contents)

		clientRule := "acl toolhive_workload src 172.30.0.0/16\nhttp_access deny !toolhive_workload\n"
		require.Contains(t, config, clientRule)
		assert.Less(t, strings.Index(config, clientRule), strings.Index(config, "http_access "),
			"the client rule must come first")
	}
}

// TestEgressSquidBlockedDestinationRules verifies that the egress proxy
// refuses the blocked destinations after the gateway rules, so that
// --allow-docker-gateway still reaches a gateway in a blocked range, and before
// every allow, for every request under a profile that allows any host and only
// for wildcard matches otherwise.
func TestEgressSquidBlockedDestinationRules(t *testing.T) {
	t.Parallel()

	outbound := func(out permissions.OutboundNetworkPermissions) *permissions.NetworkPermissions {
		return &permissions.NetworkPermissions{Outbound: &out}
	}
	allowAll := outbound(permissions.OutboundNetworkPermissions{InsecureAllowAll: true})
	portsOnly := outbound(permissions.OutboundNetworkPermissions{AllowPort: []int{443}})
	namedHosts := outbound(permissions.OutboundNetworkPermissions{AllowHost: []string{"db.lan"}})
	wildcard := outbound(permissions.OutboundNetworkPermissions{AllowHost: []string{".nip.io", "db.lan", "10.1.2.3"}})
	wildcardOnly := outbound(permissions.OutboundNetworkPermissions{AllowHost: []string{"*.ngrok.app"}})
	bridgeSubnets := []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16"), netip.MustParsePrefix("172.30.0.0/16")}
	const refused = "0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 100.100.100.200/32 168.63.129.16/32 192.0.0.192/32 " +
		"::/128 ::1/128 fe80::/10 fd00:ec2::254/128"
	const withContainers = refused + " 172.17.0.0/16 172.30.0.0/16"
	const anyRule = "http_access deny toolhive_blocked_dst\n"
	tests := []struct {
		name         string
		perm         *permissions.NetworkPermissions
		allowGateway bool
		wantBlocked  string
		wantRule     string
		wantACLs     []string
	}{
		{name: "nil profile", wantBlocked: withContainers, wantRule: anyRule},
		{name: "allow-all", perm: allowAll, wantBlocked: withContainers, wantRule: anyRule},
		{name: "port-only", perm: portsOnly, wantBlocked: withContainers, wantRule: anyRule},
		{name: "allow-docker-gateway lifts the containers", perm: allowAll, allowGateway: true, wantBlocked: refused,
			wantRule: anyRule},
		{name: "empty outbound section", perm: outbound(permissions.OutboundNetworkPermissions{})},
		{name: "named hosts", perm: namedHosts},
		{name: "wildcard and exact hosts", perm: wildcard, wantBlocked: withContainers,
			wantRule: "http_access deny toolhive_wildcard_dsts !toolhive_exact_dsts toolhive_blocked_dst\n",
			wantACLs: []string{"acl toolhive_wildcard_dsts dstdomain -n .nip.io\n",
				"acl toolhive_exact_dsts dstdomain -n db.lan 10.1.2.3\n"}},
		{name: "wildcard hosts only, with allow-docker-gateway", perm: wildcardOnly, allowGateway: true,
			wantBlocked: refused,
			wantRule:    "http_access deny toolhive_wildcard_dsts toolhive_blocked_dst\n",
			wantACLs:    []string{"acl toolhive_wildcard_dsts dstdomain -n .ngrok.app\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spec := proxySpec{Permissions: tt.perm, AllowDockerGateway: tt.allowGateway, BridgeSubnets: bridgeSubnets}
			path, err := createTempEgressSquidConf(tt.perm, "server", tt.allowGateway, testGatewayIPs,
				testInternalSubnets, spec.blockedDestinations(squidNilProfileAllowsAll))
			require.NoError(t, err)
			t.Cleanup(func() { removeProxyFile(path) })
			contents, err := os.ReadFile(path)
			require.NoError(t, err)
			config := string(contents)

			if tt.wantBlocked == "" {
				assert.NotContains(t, config, "toolhive_blocked_dst")
				return
			}
			// The IPv4 ranges follow in their NAT64, 6to4 and IPv4-compatible
			// forms, a few entries per line.
			blockedList := strings.Join(squidBlockedEntries(config), " ") + " "
			require.True(t, strings.HasPrefix(blockedList, tt.wantBlocked+" 64:ff9b::/104 "), blockedList)
			assert.Contains(t, blockedList, " 2002:a9fe::/32 ")
			assert.Contains(t, blockedList, " ::a9fe:0/112 ")
			assert.NotContains(t, config, "::ffff:", "Squid matches IPv4-mapped addresses against the IPv4 ranges")
			require.Contains(t, config, "\ndeny_info "+squidBlockedPageName+" toolhive_blocked_dst\n")
			for _, acl := range tt.wantACLs {
				assert.Contains(t, config, acl)
			}
			require.Contains(t, config, tt.wantRule)
			if tt.allowGateway {
				assert.Less(t, strings.Index(config, tt.wantRule),
					strings.Index(config, "http_access allow docker_gateway_hosts\n"),
					"a name resolving to a gateway and a refused address is refused before the gateway allow")
			} else {
				assert.Less(t, strings.Index(config, tt.wantRule),
					strings.Index(config, "http_access deny docker_gateway_hosts\n"),
					"a blocked address is refused before the gateway hostname ACL looks up its name")
			}
			for _, allow := range []string{"http_access allow all", "http_access allow allowed_"} {
				if i := strings.Index(config, allow); i >= 0 {
					assert.Less(t, strings.Index(config, tt.wantRule), i, "blocked destinations precede %q", allow)
				}
			}
		})
	}
}

// squidBlockedEntries returns the entries of the toolhive_blocked_dst ACL,
// which is split across lines.
func squidBlockedEntries(config string) []string {
	var entries []string
	for _, line := range strings.Split(config, "\n") {
		if rest, ok := strings.CutPrefix(line, "acl toolhive_blocked_dst dst "); ok {
			entries = append(entries, strings.Fields(rest)...)
		}
	}
	return entries
}

// TestEgressSquidAllowedGatewayIsCutOutOfBlocked verifies that under
// --allow-docker-gateway a gateway inside a refused range (Podman's
// 169.254.1.2) is cut out of the refused list, which still holds the rest of
// the range and the metadata address, so the refusal can come first.
func TestEgressSquidAllowedGatewayIsCutOutOfBlocked(t *testing.T) {
	t.Parallel()

	gateways := []netip.Addr{netip.MustParseAddr("169.254.1.2"), netip.MustParseAddr("172.17.0.1")}
	path, err := createTempEgressSquidConf(nil, "server", true, gateways, testInternalSubnets, refusedDestinations)
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(path) })
	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	config := string(contents)

	var blocked []netip.Prefix
	for _, entry := range squidBlockedEntries(config) {
		blocked = append(blocked, netip.MustParsePrefix(entry))
	}
	require.NotEmpty(t, blocked)
	contains := func(addr string) bool {
		return slices.ContainsFunc(blocked, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(addr)) })
	}
	assert.False(t, contains("169.254.1.2"), "the Podman gateway stays reachable")
	for _, addr := range []string{"169.254.169.254", "169.254.1.1", "169.254.1.3", "127.0.0.1", "64:ff9b::a9fe:a9fe"} {
		assert.True(t, contains(addr), "%s stays refused", addr)
	}
	assert.Less(t, strings.Index(config, "http_access deny toolhive_blocked_dst\n"),
		strings.Index(config, "http_access allow docker_gateway_hosts\n"), "the refusal precedes the gateway allow")
}

// TestEgressSquidWritesWildcardHostsAsDomains verifies that a "*.example.com"
// allow_host entry is written as the ".example.com" form Squid's dstdomain
// matches subdomains with, in the allow ACL and in the wildcard ACL that
// selects the refused list.
func TestEgressSquidWritesWildcardHostsAsDomains(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{".example.com", "exact.test", ".example.org"},
		squidDomains([]string{"*.example.com", "exact.test", ".example.com", ".example.org"}))

	perm := &permissions.NetworkPermissions{Outbound: &permissions.OutboundNetworkPermissions{
		AllowHost: []string{"*.example.com", "exact.test"},
		AllowPort: []int{443},
	}}
	spec := proxySpec{Permissions: perm}
	path, err := createTempEgressSquidConf(perm, "server", false, testGatewayIPs, testInternalSubnets,
		spec.blockedDestinations(squidNilProfileAllowsAll))
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(path) })
	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	config := string(contents)

	assert.Contains(t, config, "acl allowed_dsts dstdomain -n .example.com exact.test\n")
	assert.Contains(t, config, "acl toolhive_wildcard_dsts dstdomain -n .example.com\n")
	assert.NotContains(t, config, "*.")
}

func TestEgressSquidIPv6ConfigValidatesAgainstRealSquid(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available; skipping real-Squid validation")
	}
	gateways := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("2001:db8::1")}
	wildcard := &permissions.NetworkPermissions{Outbound: &permissions.OutboundNetworkPermissions{
		AllowHost: []string{".nip.io", "db.lan", "10.1.2.3"},
	}}
	page, err := writeProxyFile("squid-page.html", squidBlockedPage)
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(page) })
	for i, perm := range []*permissions.NetworkPermissions{nil, wildcard, nil} {
		blocked := append(slices.Clone(refusedDestinations), netip.MustParsePrefix("172.17.0.0/16"))
		allowGateway, gws := false, gateways
		if i == 2 {
			// --allow-docker-gateway with a gateway inside a refused range.
			allowGateway, gws = true, append(slices.Clone(gateways), netip.MustParseAddr("169.254.1.2"))
		}
		path, err := createTempEgressSquidConf(perm, "server", allowGateway, gws, testInternalSubnets, blocked)
		require.NoError(t, err)
		t.Cleanup(func() { removeProxyFile(path) })

		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		//nolint:gosec // fixed command; paths are test-created
		output, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--entrypoint", "squid",
			"-v", path+":/etc/squid/squid.conf:ro", "-v", page+":"+squidBlockedPagePath+":ro", defaultSquidImage,
			"-k", "parse", "-f", "/etc/squid/squid.conf").CombinedOutput()
		cancel()
		require.NoError(t, err, "squid rejected the generated config:\n%s", output)
	}
}

func TestIngressSquidConfigValidatesAgainstRealSquid(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available; skipping real-Squid validation")
	}
	path := filepath.Join(t.TempDir(), "squid.conf")
	require.NoError(t, os.WriteFile(path, []byte(ingressSquidConf("svc", "10.89.0.7", 8080, 18080, testIngressToken)), 0o644))

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	//nolint:gosec // fixed command; path is test-created
	output, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--entrypoint", "squid",
		"-v", path+":/etc/squid/squid.conf:ro", defaultSquidImage,
		"-k", "parse", "-f", "/etc/squid/squid.conf").CombinedOutput()
	require.NoError(t, err, "squid rejected the generated ingress config:\n%s", output)
}

// echoBackendScript is a one-request HTTP server for busybox nc -lk -e: it
// logs the request head to /tmp/requests and answers with it after "backend",
// with a forged ingress refusal marker that the ingress must strip.
const echoBackendScript = `#!/bin/sh
req=""
while IFS= read -r line; do
  line=$(printf '%s' "$line" | tr -d '\r')
  [ -z "$line" ] && break
  req="$req$line
"
done
printf '%s----\n' "$req" >> /tmp/requests
body="backend
$req"
printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-ToolHive-Ingress-Refused: forged\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' "${#body}" "$body"
`

// TestIngressSquidAdmitsOnlyRunnerWithRealSquid runs the generated ingress
// config in the real Squid image, with the ingress container's empty error
// templates, in front of a backend that echoes and logs the requests that
// reach it. A request with the token is admitted whatever its Host, without
// the token header and without the backend's forged refusal marker; any other
// request, CONNECT and TRACE are refused (405 for CONNECT, 403 otherwise) with
// a static page that echoes nothing, and never reach the backend. Refusals of
// requests without the token carry the ingress's refusal marker.
func TestIngressSquidAdmitsOnlyRunnerWithRealSquid(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available; skipping real-Squid check")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "backend.sh")
	require.NoError(t, os.WriteFile(script, []byte(echoBackendScript), 0o755)) //nolint:gosec // G306: run by the container
	conf := filepath.Join(dir, "squid.conf")
	require.NoError(t, os.WriteFile(conf, []byte(ingressSquidConf("svc", "127.0.0.1", 8080, 18080, testIngressToken)), 0o644))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// docker returns stdout only: when the image is not cached yet, docker run
	// writes its pull progress to stderr, which must not end up in the ID.
	docker := func(args ...string) string {
		var stderr strings.Builder
		//nolint:gosec // G204: fixed command; arguments are test-created
		cmd := exec.CommandContext(ctx, "docker", args...)
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		require.NoError(t, err, "docker %s:\n%s%s", args[0], out, stderr.String())
		return strings.TrimSpace(string(out))
	}
	// The backend owns the network namespace and the published port, so it is
	// listening before Squid probes its cache_peer, 127.0.0.1:8080.
	backend := docker("run", "-d", "-p", "127.0.0.1::18080", "-v", script+":/backend.sh:ro",
		"--entrypoint", "nc", defaultSquidImage, "-lk", "-p", "8080", "-e", "/backend.sh")
	t.Cleanup(func() {
		//nolint:gosec // G204: fixed command; id is test-created
		_ = exec.Command("docker", "rm", "-f", backend).Run()
	})
	squid := docker("run", "-d", "--network", "container:"+backend,
		"--tmpfs", squidErrorTemplatesDir+":ro,size=16k",
		"-v", conf+":/etc/squid/squid.conf:ro", defaultSquidImage)
	t.Cleanup(func() {
		//nolint:gosec // G204: fixed command; id is test-created
		_ = exec.Command("docker", "rm", "-f", squid).Run()
	})
	addr := strings.Split(docker("port", backend, "18080/tcp"), "\n")[0]

	// send makes a request as the proxy runner does, with Host set to the
	// published address (--target-host 127.0.0.1), unless host is given.
	send := func(method, path, host string, header http.Header) (int, string, http.Header) {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+path, nil)
		require.NoError(t, err)
		if host != "" {
			req.Host = host
		}
		for name, values := range header {
			req.Header[name] = values
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", nil
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), resp.Header
	}
	withToken := http.Header{runtime.IngressTokenHeader: {testIngressToken}}
	require.Eventually(t, func() bool {
		code, _, _ := send(http.MethodGet, "/ready", "", withToken)
		return code == http.StatusOK
	}, time.Minute, 500*time.Millisecond, "squid did not start or did not reach the backend")

	// The runner is admitted whatever Host it sends, and the backend never
	// sees the token.
	for _, host := range []string{"", "localhost", "svc", "127.0.0.1.nip.io"} {
		code, body, header := send(http.MethodGet, "/admitted", host, withToken)
		assert.Equal(t, http.StatusOK, code, host)
		assert.Empty(t, header.Values(runtime.IngressRefusedHeader), "%s: the backend's marker must be stripped", host)
		assert.True(t, strings.HasPrefix(body, "backend\nGET /admitted "), "%s: %q", host, body)
		assert.NotContains(t, strings.ToLower(body), strings.ToLower(runtime.IngressTokenHeader), host)
	}

	otherToken := strings.Repeat("ab", 32)
	refused := []struct {
		name   string
		method string
		host   string
		header http.Header
		marked bool
	}{
		{name: "no token", method: http.MethodGet, marked: true},
		{name: "no token, rebinding Host", method: http.MethodGet, host: "127.0.0.1.nip.io", marked: true},
		{name: "empty token", method: http.MethodGet, header: http.Header{runtime.IngressTokenHeader: {""}}, marked: true},
		{name: "wrong token", method: http.MethodPost, header: http.Header{runtime.IngressTokenHeader: {otherToken}},
			marked: true},
		{name: "CONNECT", method: http.MethodConnect, host: "svc:443", header: withToken},
		{name: "TRACE", method: http.MethodTrace,
			header: http.Header{runtime.IngressTokenHeader: {testIngressToken}, "Max-Forwards": {"0"}}},
	}
	for _, tt := range refused {
		path := "/refused"
		if tt.method == http.MethodConnect {
			path = "" // the request target is the Host
		}
		code, body, header := send(tt.method, path, tt.host, tt.header)
		if tt.marked {
			assert.Equal(t, "true", header.Get(runtime.IngressRefusedHeader), "%s: the refusal must be marked", tt.name)
		}
		if tt.method == http.MethodConnect {
			// The accelerator port rejects CONNECT before http_access does.
			assert.Equal(t, http.StatusMethodNotAllowed, code, tt.name)
		} else {
			assert.Equal(t, http.StatusForbidden, code, tt.name)
		}
		assert.Contains(t, body, "Internal Error: Missing Template ERR_", "%s: the error page must be the static one", tt.name)
		assert.NotContains(t, body, testIngressToken, tt.name)
		assert.NotContains(t, body, otherToken, tt.name)
	}
	reached := docker("exec", backend, "cat", "/tmp/requests")
	assert.NotContains(t, reached, "/refused", "no refused request may reach the backend")
	assert.NotContains(t, reached, "CONNECT", "no refused request may reach the backend")
	assert.NotContains(t, strings.ToLower(reached), strings.ToLower(runtime.IngressTokenHeader))
}

// TestIngressSquidConfigRequiresRunnerToken verifies that the ingress admits
// only requests carrying the deployment's ingress token, before any allow, and
// strips the header before the MCP server.
func TestIngressSquidConfigRequiresRunnerToken(t *testing.T) {
	t.Parallel()

	config := ingressSquidConf("svc", "10.89.0.7", 8080, 18080, testIngressToken)

	assert.Contains(t, config, "acl toolhive_runner req_header X-ToolHive-Ingress-Token ^"+testIngressToken+"$\n")
	assert.Contains(t, config, "request_header_access X-ToolHive-Ingress-Token deny all\n")
	assert.Contains(t, config, "reply_header_access X-ToolHive-Ingress-Refused deny all\n"+
		"reply_header_add X-ToolHive-Ingress-Refused true !toolhive_runner\n")
	denyAt := strings.Index(config, "http_access deny !toolhive_runner\n")
	require.GreaterOrEqual(t, denyAt, 0)
	assert.Less(t, denyAt, strings.Index(config, "http_access allow"), "the token rule must precede every allow")

	// CONNECT tunnels would carry the token past request_header_access, and
	// Squid answers a TRACE itself, echoing the request headers.
	for _, method := range []string{"connect", "trace"} {
		assert.Contains(t, config, "acl toolhive_"+method+" method "+strings.ToUpper(method)+"\n")
		at := strings.Index(config, "http_access deny toolhive_"+method+"\n")
		require.GreaterOrEqual(t, at, 0, method)
		assert.Less(t, at, denyAt, "%s must be refused before the token rule", method)
	}

	// Error pages must not echo the request, which carries the token.
	assert.Contains(t, config, "email_err_data off\n")
	assert.Contains(t, config, "error_directory "+squidErrorTemplatesDir+"\n")
	assert.NotContains(t, config, "%R")
}

// TestIngressSquidContainerUsesStaticErrorPages verifies that only the
// ingress mounts an empty read-only directory over Squid's packaged error
// templates, which hold request-echoing placeholders.
func TestIngressSquidContainerUsesStaticErrorPages(t *testing.T) {
	t.Parallel()

	for _, ingress := range []bool{true, false} {
		var gotHost *container.HostConfig
		c := &Client{
			imageManager: &fakeImageManager{pulledImages: map[string]struct{}{defaultSquidImage: {}}},
			api: &fakeDockerAPI{
				createFunc: func(_ context.Context, _ *container.Config, host *container.HostConfig,
					_ *network.NetworkingConfig, _ *v1.Platform, _ string,
				) (container.CreateResponse, error) {
					gotHost = host
					return container.CreateResponse{ID: "id"}, nil
				},
				startFunc: func(context.Context, string, mobyclient.ContainerStartOptions) error { return nil },
			},
		}
		var portBindings map[string][]runtime.PortBinding
		if ingress {
			portBindings = map[string][]runtime.PortBinding{}
		}
		_, err := createSquidContainer(t.Context(), c, "squid", false, nil, nil, portBindings, "/tmp/squid.conf")
		require.NoError(t, err)
		if ingress {
			assert.Equal(t, map[string]string{squidErrorTemplatesDir: "ro,size=16k"}, gotHost.Tmpfs)
		} else {
			assert.Empty(t, gotHost.Tmpfs)
		}
	}
}
