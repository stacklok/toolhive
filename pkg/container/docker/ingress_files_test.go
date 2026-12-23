// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
)

func TestNewIngressTokenIsRandomHex(t *testing.T) {
	t.Parallel()

	first, second := newIngressToken(), newIngressToken()
	assert.Regexp(t, "^[0-9a-f]{64}$", first)
	assert.NotEqual(t, first, second)
}

// TestWriteProxyFileIsPrivate verifies that a config holding an ingress
// token goes to a new 0700 directory below proxyFileRoot on every call, as a
// file the proxy user can read, and that removeProxyFile removes the
// directory.
func TestWriteProxyFileIsPrivate(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}

	first, err := writeProxyFile("squid.conf", "token")
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(first) })
	second, err := writeProxyFile("squid.conf", "token")
	require.NoError(t, err)
	t.Cleanup(func() { removeProxyFile(second) })

	assert.NotEqual(t, filepath.Dir(first), filepath.Dir(second),
		"a new path on every deployment makes the proxy container be recreated")
	root, err := filepath.EvalSymlinks(netproxy.ProxyFileRoot)
	require.NoError(t, err)
	assert.Equal(t, root, filepath.Dir(filepath.Dir(first)))
	info, err := os.Stat(filepath.Dir(first))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	info, err = os.Stat(first)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	content, err := os.ReadFile(first)
	require.NoError(t, err)
	assert.Equal(t, "token", string(content))

	removeProxyFile(first)
	assert.NoDirExists(t, filepath.Dir(first))
}

// TestEnvoySetupIngressRemovesTokenFileOnFailure verifies that the bootstrap,
// which holds the ingress token, is removed when the container cannot start.
func TestEnvoySetupIngressRemovesTokenFileOnFailure(t *testing.T) {
	t.Parallel()

	var mounted string
	c := &Client{
		imageManager: &fakeImageManager{availableImages: map[string]struct{}{defaultEnvoyImage: {}}},
		api: &fakeDockerAPI{
			createFunc: func(_ context.Context, _ *container.Config, host *container.HostConfig,
				_ *network.NetworkingConfig, _ *v1.Platform, _ string,
			) (container.CreateResponse, error) {
				mounted = host.Mounts[0].Source
				return container.CreateResponse{}, assert.AnError
			},
			startFunc: func(context.Context, string, mobyclient.ContainerStartOptions) error { return nil },
		},
	}
	spec := proxySpec{WorkloadName: "app", TransportType: "sse", UpstreamPort: 8080,
		IngressToken: testIngressToken, Endpoints: map[string]*network.EndpointSettings{},
		InternalSubnets: testInternalSubnets}

	_, err := (&envoyProxy{client: c}).SetupIngress(t.Context(), spec, egressResult{})
	require.Error(t, err)
	require.NotEmpty(t, mounted)
	assert.NoDirExists(t, filepath.Dir(mounted))
}

// TestSetupIngressRefusesInvalidToken verifies that both ingress backends
// refuse to create an ingress without a 64-hex token, since the ingress rules
// match the header exactly and an empty token would admit an empty header.
func TestSetupIngressRefusesInvalidToken(t *testing.T) {
	t.Parallel()

	for _, token := range []string{"", "not-hex", testIngressToken[:62], testIngressToken + "00", testIngressToken[:63] + "g"} {
		for _, backend := range []string{"squid", "envoy"} {
			created := false
			c := &Client{api: &fakeDockerAPI{createFunc: func(context.Context, *container.Config, *container.HostConfig,
				*network.NetworkingConfig, *v1.Platform, string,
			) (container.CreateResponse, error) {
				created = true
				return container.CreateResponse{ID: "id"}, nil
			}}}
			spec := proxySpec{WorkloadName: "app", TransportType: "sse", UpstreamPort: 8080,
				IngressToken: token, Endpoints: map[string]*network.EndpointSettings{},
				InternalSubnets: testInternalSubnets}

			var err error
			if backend == "squid" {
				_, err = (&squidProxy{client: c}).SetupIngress(t.Context(), spec, egressResult{})
			} else {
				_, err = (&envoyProxy{client: c}).SetupIngress(t.Context(), spec, egressResult{})
			}
			require.ErrorContains(t, err, "invalid ingress token", "%s %q", backend, token)
			assert.False(t, created, "%s %q", backend, token)
		}
	}
	require.NoError(t, validateIngressToken(newIngressToken()))
}
