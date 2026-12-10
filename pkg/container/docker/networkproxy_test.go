// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
)

func TestNewNetworkProxy(t *testing.T) {
	// t.Setenv is used in subtests so the outer test must NOT call t.Parallel().
	// The subtests run sequentially to avoid concurrent environment mutation.

	tests := []struct {
		name        string
		envValue    string
		wantSquid   bool
		wantEnvoy   bool
		wantErr     bool
		errContains []string
	}{
		{
			name:      "empty env returns squidProxy",
			envValue:  "",
			wantSquid: true,
			wantErr:   false,
		},
		{
			name:      "squid returns squidProxy",
			envValue:  "squid",
			wantSquid: true,
			wantErr:   false,
		},
		{
			// After Stage 1 this case becomes a success path — envoy returns
			// *envoyProxy, no error. Flip wantErr to false and add wantEnvoy
			// assertion once envoy.go exists.
			name:      "envoy returns envoyProxy",
			envValue:  "envoy",
			wantSquid: false,
			wantEnvoy: true,
			wantErr:   false,
		},
		{
			name:        "bogus value returns error",
			envValue:    "bogus",
			wantSquid:   false,
			wantErr:     true,
			errContains: []string{"bogus"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// t.Setenv is incompatible with t.Parallel() — env mutations are
			// global state; subtests run sequentially within this parent test.
			t.Setenv("TOOLHIVE_NETWORK_PROXY", tt.envValue)

			c := &Client{}
			proxy, err := newNetworkProxy(c)

			if tt.wantErr {
				require.Error(t, err)
				for _, substr := range tt.errContains {
					assert.Contains(t, err.Error(), substr)
				}
				return
			}

			require.NoError(t, err)
			require.NotNil(t, proxy)

			if tt.wantSquid {
				_, ok := proxy.(*squidProxy)
				assert.True(t, ok, "expected proxy to be *squidProxy, got %T", proxy)
			}

			if tt.wantEnvoy {
				_, ok := proxy.(*envoyProxy)
				assert.True(t, ok, "expected proxy to be *envoyProxy, got %T", proxy)
			}
		})
	}
}

// TestProxySpecAllowsAnyHost pins which profiles count as allowing any host on
// each backend: a nil profile only on Squid, an empty outbound section on
// neither, since both backends deny everything for it.
func TestProxySpecAllowsAnyHost(t *testing.T) {
	t.Parallel()

	outbound := func(out permissions.OutboundNetworkPermissions) *permissions.NetworkPermissions {
		return &permissions.NetworkPermissions{Outbound: &out}
	}
	tests := []struct {
		name      string
		perm      *permissions.NetworkPermissions
		wantSquid bool
		wantEnvoy bool
	}{
		{name: "nil profile", wantSquid: true},
		{name: "empty outbound section (built-in none)", perm: outbound(permissions.OutboundNetworkPermissions{})},
		{name: "insecure_allow_all", perm: outbound(permissions.OutboundNetworkPermissions{InsecureAllowAll: true}),
			wantSquid: true, wantEnvoy: true},
		{name: "ports without hosts", perm: outbound(permissions.OutboundNetworkPermissions{AllowPort: []int{443}}),
			wantSquid: true, wantEnvoy: true},
		{name: "named hosts", perm: outbound(permissions.OutboundNetworkPermissions{AllowHost: []string{"example.com"}})},
		{name: "wildcard hosts", perm: outbound(permissions.OutboundNetworkPermissions{AllowHost: []string{".example.com"}})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spec := proxySpec{Permissions: tt.perm}
			assert.Equal(t, tt.wantSquid, spec.allowsAnyHost(squidNilProfileAllowsAll), "squid")
			assert.Equal(t, tt.wantEnvoy, spec.allowsAnyHost(envoyNilProfileAllowsAll), "envoy")
		})
	}
}

// TestBlockedDestinations pins what the egress proxy refuses under a profile
// that allows any host: loopback, link-local and metadata always, the runtime's
// bridge subnets unless --allow-docker-gateway, and never a LAN, VPN or other
// private range outside them.
func TestBlockedDestinations(t *testing.T) {
	t.Parallel()

	allowAll := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{InsecureAllowAll: true},
	}
	bridges := []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}
	spec := proxySpec{Permissions: allowAll, BridgeSubnets: bridges}
	assert.Equal(t, append(slices.Clone(refusedDestinations), bridges...),
		spec.blockedDestinations(squidNilProfileAllowsAll))
	spec.AllowDockerGateway = true
	assert.Equal(t, refusedDestinations, spec.blockedDestinations(squidNilProfileAllowsAll))

	named := proxySpec{BridgeSubnets: bridges, Permissions: &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{AllowHost: []string{"db.lan"}},
	}}
	assert.Nil(t, named.blockedDestinations(squidNilProfileAllowsAll), "named hosts are not affected")

	for _, addr := range []string{"10.1.2.3", "100.64.0.1", "172.16.0.1", "192.168.1.1", "fd12::1"} {
		assert.False(t, slices.ContainsFunc(refusedDestinations, func(p netip.Prefix) bool {
			return p.Contains(netip.MustParseAddr(addr))
		}), "private address %s must stay reachable", addr)
	}
}
