// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/permissions"
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// TestSetup_ForwardsContainerFlags verifies that Setup copies its boolean
// container settings into the DeployWorkloadOptions handed to the deployer.
func TestSetup_ForwardsContainerFlags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		allowDockerGateway bool
		readOnlyRootfs     bool
	}{
		{name: "defaults off"},
		{name: "allow docker gateway", allowDockerGateway: true},
		{name: "read-only rootfs", readOnlyRootfs: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			deployer := mocks.NewMockDeployer(ctrl)

			var gotOpts *rt.DeployWorkloadOptions
			deployer.EXPECT().
				DeployWorkload(gomock.Any(), "img", "name", gomock.Any(), gomock.Any(), gomock.Any(),
					gomock.Any(), "stdio", gomock.Any(), false).
				DoAndReturn(func(_, _, _, _, _, _, _, _ any, opts *rt.DeployWorkloadOptions, _ bool) (int, error) {
					gotOpts = opts
					return 0, nil
				})

			_, err := Setup(
				t.Context(),
				types.TransportTypeStdio,
				deployer,
				"name",
				"img",
				nil,
				map[string]string{},
				map[string]string{},
				&permissions.Profile{},
				"",
				false,
				tt.allowDockerGateway,
				tt.readOnlyRootfs,
				nil,
				"127.0.0.1",
				0,
				"127.0.0.1",
				nil,
				nil,
				0,
			)
			require.NoError(t, err)

			require.NotNil(t, gotOpts)
			assert.Equal(t, tt.allowDockerGateway, gotOpts.AllowDockerGateway)
			assert.Equal(t, tt.readOnlyRootfs, gotOpts.ReadOnlyRootfs)
		})
	}
}

// TestSetup_ReturnsIngressToken verifies that Setup hands the proxy runner the
// ingress token the deployer set while creating the ingress proxy.
func TestSetup_ReturnsIngressToken(t *testing.T) {
	t.Parallel()

	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ctrl := gomock.NewController(t)
	deployer := mocks.NewMockDeployer(ctrl)
	deployer.EXPECT().
		DeployWorkload(gomock.Any(), "img", "name", gomock.Any(), gomock.Any(), gomock.Any(),
			gomock.Any(), "streamable-http", gomock.Any(), true).
		DoAndReturn(func(_, _, _, _, _, _, _, _ any, opts *rt.DeployWorkloadOptions, _ bool) (int, error) {
			opts.IngressToken = token
			return 18080, nil
		})

	result, err := Setup(t.Context(), types.TransportTypeStreamableHTTP, deployer, "name", "img", nil,
		map[string]string{}, map[string]string{}, &permissions.Profile{}, "", true, false, false, nil,
		"127.0.0.1", 8080, "127.0.0.1", nil, nil, 0)
	require.NoError(t, err)
	assert.Equal(t, token, result.IngressToken)
	assert.Equal(t, "http://127.0.0.1:18080", result.TargetURI)
}

func TestSetup_SetsTargetPortExplicitlyWithPublishedPorts(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	deployer := mocks.NewMockDeployer(ctrl)

	var gotOpts *rt.DeployWorkloadOptions
	deployer.EXPECT().
		DeployWorkload(gomock.Any(), "img", "name", gomock.Any(), gomock.Any(), gomock.Any(),
			gomock.Any(), "streamable-http", gomock.Any(), false).
		DoAndReturn(func(_, _, _, _, _, _, _, _ any, opts *rt.DeployWorkloadOptions, _ bool) (int, error) {
			gotOpts = opts
			return 8080, nil
		})

	_, err := Setup(t.Context(), types.TransportTypeStreamableHTTP, deployer, "name", "img", nil,
		map[string]string{}, map[string]string{}, &permissions.Profile{}, "", false, false, false, nil,
		"127.0.0.1", 8080, "127.0.0.1", []string{"19000:3000"}, nil, 0)
	require.NoError(t, err)
	require.NotNil(t, gotOpts)
	assert.Equal(t, 8080, gotOpts.TargetPort)
	assert.Contains(t, gotOpts.ExposedPorts, "3000/tcp")
	assert.Contains(t, gotOpts.ExposedPorts, "8080/tcp")
}

func TestSetup_BindsBackendOnLoopbackIndependentOfProxyAndTargetHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		proxyHost      string
		targetHost     string
		networkMode    string
		isolateNetwork bool
		exposedPort    int
		wantBindHostIP string
		wantMCPHost    string
		wantTargetURI  string
	}{
		{
			name:           "vmnet gateway proxy host keeps backend on 127.0.0.1",
			proxyHost:      "192.168.64.1",
			targetHost:     "127.0.0.1",
			exposedPort:    8080,
			wantBindHostIP: "127.0.0.1",
			wantMCPHost:    "127.0.0.1",
			wantTargetURI:  "http://127.0.0.1:8080",
		},
		{
			name:           "public proxy host with default loopback target host keeps backend on 127.0.0.1",
			proxyHost:      "0.0.0.0",
			targetHost:     "127.0.0.1",
			exposedPort:    8080,
			wantBindHostIP: "127.0.0.1",
			wantMCPHost:    "127.0.0.1",
			wantTargetURI:  "http://127.0.0.1:8080",
		},
		{
			name:           "wildcard target host never exposes backend externally even with public proxy host",
			proxyHost:      "0.0.0.0",
			targetHost:     "0.0.0.0",
			exposedPort:    8080,
			wantBindHostIP: "127.0.0.1",
			wantMCPHost:    "0.0.0.0",
			wantTargetURI:  "http://127.0.0.1:8080",
		},
		{
			name:           "non-IP target hostname with loopback proxy host publishes on IPv4 loopback and honors dial host",
			proxyHost:      "127.0.0.1",
			targetHost:     "host.docker.internal",
			exposedPort:    8080,
			wantBindHostIP: "127.0.0.1",
			wantMCPHost:    "host.docker.internal",
			wantTargetURI:  "http://host.docker.internal:8080",
		},
		{
			name:           "Linux devcontainer pairing non-loopback target host with explicit proxy host IP binds proxy host",
			proxyHost:      "0.0.0.0",
			targetHost:     "host.docker.internal",
			exposedPort:    8080,
			wantBindHostIP: "0.0.0.0",
			wantMCPHost:    "host.docker.internal",
			wantTargetURI:  "http://host.docker.internal:8080",
		},
		{
			name:           "Linux devcontainer pairing non-loopback target host with docker0 gateway IP binds gateway IP",
			proxyHost:      "172.17.0.1",
			targetHost:     "host.docker.internal",
			exposedPort:    8080,
			wantBindHostIP: "172.17.0.1",
			wantMCPHost:    "host.docker.internal",
			wantTargetURI:  "http://host.docker.internal:8080",
		},
		{
			name:           "isolated HTTP with explicit non-wildcard target host honors dial host",
			proxyHost:      "127.0.0.1",
			targetHost:     "host.docker.internal",
			isolateNetwork: true,
			exposedPort:    18080,
			wantBindHostIP: "127.0.0.1",
			wantMCPHost:    "host.docker.internal",
			wantTargetURI:  "http://host.docker.internal:18080",
		},
		{
			name:           "IPv6 loopback target host binds and dials IPv6 loopback in direct bridge mode",
			proxyHost:      "127.0.0.1",
			targetHost:     "::1",
			exposedPort:    8080,
			wantBindHostIP: "::1",
			wantMCPHost:    "::1",
			wantTargetURI:  "http://[::1]:8080",
		},
		{
			name:           "isolated HTTP with IPv6 loopback target host dials 127.0.0.1 ingress",
			proxyHost:      "127.0.0.1",
			targetHost:     "::1",
			isolateNetwork: true,
			exposedPort:    18080,
			wantBindHostIP: "::1",
			wantMCPHost:    "::1",
			wantTargetURI:  "http://127.0.0.1:18080",
		},
		{
			name:           "host networking preserves explicit target host 127.0.0.2",
			proxyHost:      "127.0.0.1",
			targetHost:     "127.0.0.2",
			networkMode:    "host",
			exposedPort:    8080,
			wantBindHostIP: "127.0.0.1",
			wantMCPHost:    "127.0.0.2",
			wantTargetURI:  "http://127.0.0.2:8080",
		},
		{
			name:           "host networking with wildcard target host dials 127.0.0.1",
			proxyHost:      "127.0.0.1",
			targetHost:     "0.0.0.0",
			networkMode:    "host",
			exposedPort:    8080,
			wantBindHostIP: "127.0.0.1",
			wantMCPHost:    "0.0.0.0",
			wantTargetURI:  "http://127.0.0.1:8080",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			deployer := mocks.NewMockDeployer(ctrl)

			var gotOpts *rt.DeployWorkloadOptions
			var gotEnv map[string]string
			deployer.EXPECT().
				DeployWorkload(gomock.Any(), "img", "name", gomock.Any(), gomock.Any(), gomock.Any(),
					gomock.Any(), "streamable-http", gomock.Any(), tt.isolateNetwork).
				DoAndReturn(func(_, _, _, _ any, envVars map[string]string, _, _, _ any, opts *rt.DeployWorkloadOptions, _ bool) (int, error) {
					gotEnv = envVars
					gotOpts = opts
					return tt.exposedPort, nil
				})

			profile := &permissions.Profile{}
			if tt.networkMode != "" {
				profile.Network = &permissions.NetworkPermissions{Mode: tt.networkMode}
			}

			result, err := Setup(t.Context(), types.TransportTypeStreamableHTTP, deployer, "name", "img", nil,
				map[string]string{}, map[string]string{}, profile, "", tt.isolateNetwork, false, false, nil,
				tt.proxyHost, 8080, tt.targetHost, nil, nil, 0)
			require.NoError(t, err)
			require.NotNil(t, gotOpts)
			require.Len(t, gotOpts.PortBindings["8080/tcp"], 1)
			assert.Equal(t, tt.wantBindHostIP, gotOpts.PortBindings["8080/tcp"][0].HostIP)
			assert.Equal(t, tt.wantMCPHost, gotEnv["MCP_HOST"])
			assert.Equal(t, tt.wantTargetURI, result.TargetURI)
		})
	}
}

func TestSetup_RejectsReservedAuxiliaryLabel(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	deployer := mocks.NewMockDeployer(ctrl)

	_, err := Setup(t.Context(), types.TransportTypeStdio, deployer, "name", "img", nil,
		map[string]string{}, map[string]string{"toolhive-auxiliary": "true"}, &permissions.Profile{}, "",
		false, false, false, nil, "127.0.0.1", 0, "127.0.0.1", nil, nil, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "toolhive-auxiliary")
}
