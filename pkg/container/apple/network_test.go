// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/container/apple"
	"github.com/stacklok/toolhive/pkg/container/apple/mocks"
	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
)

func TestDiscoverGatewayIPsAndResolveHostGateway(t *testing.T) {
	t.Parallel()

	t.Run("discovers sorted unique gateways and prefers default network", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		payload := `[
			{"id":"custom","status":{"ipv4Gateway":"192.168.65.1/24"}},
			{"id":"default","status":{"ipv4Gateway":"192.168.64.1"}},
			{"id":"dup","status":{"ipv4Gateway":"192.168.64.1/24"}},
			{"id":"broken","status":{"ipv4Gateway":"not-an-ip"}}
		]`
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
			Return([]byte(payload), nil).Times(2)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))

		gateways, err := apple.DiscoverGatewayIPs(context.Background(), client)
		require.NoError(t, err)
		assert.Equal(t, []netip.Addr{
			netip.MustParseAddr("192.168.64.1"),
			netip.MustParseAddr("192.168.65.1"),
		}, gateways)

		hostGW, err := client.HostGateway(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "192.168.64.1", hostGW)
	})

	t.Run("falls back to non-default network when default missing", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
			Return([]byte(`[{"id":"custom","status":{"ipv4Gateway":"10.0.0.1/24"}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		hostGW, err := apple.ResolveHostGateway(context.Background(), client)
		require.NoError(t, err)
		assert.Equal(t, "10.0.0.1", hostGW)
	})

	t.Run("returns error when no gateway is present", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
			Return([]byte(`[]`), nil).Times(2)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := apple.ResolveHostGateway(context.Background(), client)
		require.Error(t, err)

		_, err = apple.DiscoverGatewayIPs(context.Background(), client)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not discover any Apple container network gateway IPs")
	})

	t.Run("fails closed when required network gateway is missing", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
			Return([]byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := apple.DiscoverGatewayIPs(context.Background(), client, "toolhive-app-internal")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "toolhive-app-internal")
	})
}

func TestInternalNetworkLifecycle(t *testing.T) {
	t.Parallel()

	ownedHostOnlyJSON := `[{"id":"toolhive-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-app-internal","toolhive-owner":"app"}}}]`

	t.Run("createInternalNetwork reuses verified owned hostOnly network", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-app-internal").
			Return([]byte(ownedHostOnlyJSON), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		require.NoError(t, apple.CreateInternalNetwork(context.Background(), client, "app", "toolhive-app-internal"))
	})

	t.Run("createInternalNetwork rejects existing NAT, unowned, foreign, or unverifiable networks", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			inspectJSON string
			wantErr     string
		}{
			{
				name:        "id-only unverifiable network",
				inspectJSON: `[{"id":"toolhive-app-internal"}]`,
				wantErr:     "not managed by ToolHive",
			},
			{
				name:        "pre-existing NAT network with ToolHive labels",
				inspectJSON: `[{"id":"toolhive-app-internal","config":{"mode":"nat","labels":{"toolhive":"true","toolhive-name":"toolhive-app-internal","toolhive-owner":"app"}}}]`,
				wantErr:     "expected hostOnly",
			},
			{
				name:        "pre-existing hostOnly network missing ownership labels",
				inspectJSON: `[{"id":"toolhive-app-internal","config":{"mode":"hostOnly"}}]`,
				wantErr:     "not managed by ToolHive",
			},
			{
				name:        "pre-existing hostOnly network owned by another workload",
				inspectJSON: `[{"id":"toolhive-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-app-internal","toolhive-owner":"other"}}}]`,
				wantErr:     "not managed by ToolHive",
			},
			{
				name:        "pre-existing owned network with missing mode",
				inspectJSON: `[{"id":"toolhive-app-internal","config":{"labels":{"toolhive":"true","toolhive-name":"toolhive-app-internal","toolhive-owner":"app"}}}]`,
				wantErr:     "expected hostOnly",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				ctrl := gomock.NewController(t)
				runner := mocks.NewMockCommandRunner(ctrl)
				runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-app-internal").
					Return([]byte(tc.inspectJSON), nil)

				client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
				err := apple.CreateInternalNetwork(context.Background(), client, "app", "toolhive-app-internal")
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}
	})

	t.Run("createInternalNetwork creates internal network with ownership labels when absent", func(t *testing.T) {
		t.Parallel()
		for _, absent := range []string{`[]`, `null`, ``} {
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-app-internal").
				Return([]byte(absent), nil)
			runner.EXPECT().Run(
				gomock.Any(),
				apple.ContainerBinary,
				"network", "create", "--internal",
				"--label", "toolhive=true",
				"--label", "toolhive-name=toolhive-app-internal",
				"--label", "toolhive-owner=app",
				"--", "toolhive-app-internal",
			).Return(nil, nil)

			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
			require.NoError(t, apple.CreateInternalNetwork(context.Background(), client, "app", "toolhive-app-internal"), "inspect output %q", absent)
		}
	})

	t.Run("deleteInternalNetwork ignores not found", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-app-internal").
			Return(nil, &apple.CommandError{Command: apple.ContainerBinary, Stderr: "Error: network not found: toolhive-app-internal", Err: errors.New("exit 1")})

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		require.NoError(t, apple.DeleteInternalNetwork(context.Background(), client, "app", "toolhive-app-internal"))
	})

	t.Run("deleteInternalNetwork refuses to delete unowned or foreign network", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-app-internal").
			Return([]byte(`[{"id":"toolhive-app-internal","config":{"mode":"nat","labels":{"user":"custom"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		err := apple.DeleteInternalNetwork(context.Background(), client, "app", "toolhive-app-internal")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not managed by ToolHive")
	})

	t.Run("deleteInternalNetwork ignores missing network reported generically", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-app-internal").
				Return([]byte(ownedHostOnlyJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "delete", "--", "toolhive-app-internal").
				Return(nil, &apple.CommandError{
					Command: apple.ContainerBinary,
					Stderr:  `Error: failed to delete one or more networks: ["toolhive-app-internal"]`,
					Err:     errors.New("exit 1"),
				}),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-app-internal").
				Return(nil, &apple.CommandError{
					Command: apple.ContainerBinary,
					Stderr:  "Error: network not found: toolhive-app-internal",
					Err:     errors.New("exit 1"),
				}),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		require.NoError(t, apple.DeleteInternalNetwork(context.Background(), client, "app", "toolhive-app-internal"))
	})
}

func TestGetContainerNetworkIP(t *testing.T) {
	t.Parallel()

	t.Run("polls until IPv4 address appears", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-egress").
				Return([]byte(`[{"status":"booting","configuration":{"id":"mcp-egress"},"networks":[]}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-egress").
				Return([]byte(`[{"status":"running","configuration":{"id":"mcp-egress"},"networks":[{"network":"toolhive-mcp-internal","ipv4Address":"192.168.70.4/24"}]}]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

		ipAddr, err := apple.GetContainerNetworkIP(context.Background(), client, "mcp-egress", "toolhive-mcp-internal")
		require.NoError(t, err)
		assert.Equal(t, "192.168.70.4", ipAddr)
	})

	t.Run("times out when IP never assigned", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-egress").
			Return([]byte(`[{"status":"running","configuration":{"id":"mcp-egress"},"networks":[]}]`), nil).
			AnyTimes()

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetPollConfigForTest(client, 5*time.Millisecond, 25*time.Millisecond)

		_, err := apple.GetContainerNetworkIP(context.Background(), client, "mcp-egress", "toolhive-mcp-internal")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out")
	})

	t.Run("fails fast when container enters stopped or error state", func(t *testing.T) {
		t.Parallel()

		for _, rawStatus := range []string{"stopped", "error"} {
			t.Run(rawStatus, func(t *testing.T) {
				t.Parallel()
				ctrl := gomock.NewController(t)
				runner := mocks.NewMockCommandRunner(ctrl)
				runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-egress").
					Return([]byte(`[{"status":"`+rawStatus+`","configuration":{"id":"mcp-egress"},"networks":[]}]`), nil).
					Times(1)

				client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
				apple.SetPollConfigForTest(client, 5*time.Millisecond, 5*time.Second)

				startTime := time.Now()
				_, err := apple.GetContainerNetworkIP(context.Background(), client, "mcp-egress", "toolhive-mcp-internal")
				require.Error(t, err)
				assert.Contains(t, err.Error(), rawStatus)
				assert.Less(t, time.Since(startTime), time.Second)
			})
		}
	})
}

func TestProxyConfigDirLifecycleAndSafety(t *testing.T) {
	t.Parallel()

	dir, err := apple.WriteProxyConfigDir(apple.SquidDirPrefix, apple.SquidConfigFileName, []byte("http_port 3128\n"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	assert.True(t, apple.IsSafeProxyConfigDir(dir))
	dirInfo, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(), "outer config dir must be 0700")

	subDir := filepath.Join(dir, apple.ProxyConfigSubdir)
	subInfo, err := os.Stat(subDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), subInfo.Mode().Perm(), "mounted config subdir must be 0755")

	filePath := filepath.Join(subDir, apple.SquidConfigFileName)
	fileInfo, err := os.Stat(filePath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), fileInfo.Mode().Perm(), "config file must be 0644")

	content, err := os.ReadFile(filePath)
	require.NoError(t, err)
	assert.Equal(t, "http_port 3128\n", string(content))

	// Extra files (e.g. Squid's ERR_TOOLHIVE_PRIVATE_ADDRESS refusal page) must
	// live in a sibling directory outside ProxyConfigSubdir so apple/container
	// does not drop the directory bind mount when a single file is mounted via --volume.
	extraPath, err := apple.WriteProxyConfigExtraFile(dir, netproxy.SquidBlockedPageName, []byte("blocked\n"))
	require.NoError(t, err)
	extraDir := filepath.Join(dir, apple.ProxyExtraSubdir)
	assert.Equal(t, filepath.Join(extraDir, netproxy.SquidBlockedPageName), extraPath)
	assert.NotEqual(t, subDir, filepath.Dir(extraPath))

	extraDirInfo, err := os.Stat(extraDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), extraDirInfo.Mode().Perm(), "extra subdir must be 0755 for VirtioFS traversal")

	extraFileInfo, err := os.Stat(extraPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), extraFileInfo.Mode().Perm(), "extra file must be 0644")

	extraContent, err := os.ReadFile(extraPath)
	require.NoError(t, err)
	assert.Equal(t, "blocked\n", string(extraContent))

	apple.CleanupProxyConfigDir(dir)
	_, statErr := os.Stat(dir)
	assert.True(t, os.IsNotExist(statErr))

	// Unsafe paths must never be accepted for deletion.
	unsafePaths := []string{
		"",
		"relative/toolhive-apple-squid-123",
		"/etc/toolhive-apple-squid-123",
		filepath.Join(os.TempDir(), "unrelated-dir"),
		filepath.Join(os.TempDir(), "toolhive-apple-squid-123", "..", "other"),
	}
	for _, candidate := range unsafePaths {
		assert.False(t, apple.IsSafeProxyConfigDir(candidate), "path %q must not be considered safe", candidate)
	}
}

//nolint:paralleltest // mutates package-level netproxy.ProxyFileRoot
func TestWriteProxyConfigDir_RejectsCommaInRootDir(t *testing.T) {
	commaDir := filepath.Join(t.TempDir(), "tmp,dir")
	require.NoError(t, os.MkdirAll(commaDir, 0o700))

	prevRoot := netproxy.ProxyFileRoot
	netproxy.ProxyFileRoot = commaDir
	t.Cleanup(func() { netproxy.ProxyFileRoot = prevRoot })

	dir, err := apple.WriteProxyConfigDir(apple.SquidDirPrefix, apple.SquidConfigFileName, []byte("http_port 3128\n"))
	require.Error(t, err)
	assert.Empty(t, dir)
	assert.Contains(t, err.Error(), "comma")
}

func TestWriteProxyConfigDir_UsesPrivateProxyFileRootAndCleansUp(t *testing.T) {
	t.Parallel()

	dir, err := apple.WriteProxyConfigDir(apple.SquidDirPrefix, apple.SquidConfigFileName, []byte("http_port 3128\n"))
	require.NoError(t, err)
	t.Cleanup(func() { apple.CleanupProxyConfigDir(dir) })

	root, err := filepath.EvalSymlinks(netproxy.ProxyFileRoot)
	require.NoError(t, err)
	assert.Equal(t, root, filepath.Dir(dir), "outer proxy config dir must be created directly below netproxy.ProxyFileRoot")

	outerInfo, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), outerInfo.Mode().Perm())

	subDir := filepath.Join(dir, "config")
	subInfo, err := os.Stat(subDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), subInfo.Mode().Perm())

	fileInfo, err := os.Stat(filepath.Join(subDir, apple.SquidConfigFileName))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), fileInfo.Mode().Perm())

	assert.True(t, apple.IsSafeProxyConfigDir(dir))
	apple.CleanupProxyConfigDir(dir)
	assert.NoDirExists(t, dir)
}

func TestInternalNetworkName(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "toolhive-my-app-internal", apple.InternalNetworkName("my-app"))

	longA := "thv-apple-int-2535-1795527141790529000-isolated-a"
	longB := "thv-apple-int-2535-1795527141790529000-isolated-b"
	nameA := apple.InternalNetworkName(longA)
	nameB := apple.InternalNetworkName(longB)

	assert.LessOrEqual(t, len(nameA), 63)
	assert.LessOrEqual(t, len(nameB), 63)
	assert.Equal(t, nameA, apple.InternalNetworkName(longA))
	assert.NotEqual(t, nameA, nameB)
	assert.True(t, strings.HasPrefix(nameA, "toolhive-"))
	assert.True(t, strings.HasSuffix(nameA, "-internal"))
}

func TestProxyContainerNames(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "my-app-egress", apple.EgressContainerName("my-app"))
	assert.Equal(t, "my-app-ingress", apple.IngressContainerName("my-app"))

	// apple/container rejects IDs over 63 characters, so a workload name that
	// fits must still yield valid, distinct, deterministic sidecar names.
	longA := strings.Repeat("a", 60) + "-x"
	longB := strings.Repeat("a", 60) + "-y"
	for _, nameFn := range []func(string) string{apple.EgressContainerName, apple.IngressContainerName} {
		nameA, nameB := nameFn(longA), nameFn(longB)
		assert.LessOrEqual(t, len(nameA), 63)
		assert.LessOrEqual(t, len(nameB), 63)
		assert.NotEqual(t, nameA, nameB)
		assert.Equal(t, nameA, nameFn(longA))
	}
	assert.True(t, strings.HasSuffix(apple.EgressContainerName(longA), "-egress"))
	assert.True(t, strings.HasSuffix(apple.IngressContainerName(longA), "-ingress"))
}

func TestValidateNetworkMode(t *testing.T) {
	t.Parallel()

	assert.NoError(t, apple.ValidateNetworkMode(""))
	assert.NoError(t, apple.ValidateNetworkMode("bridge"))
	assert.NoError(t, apple.ValidateNetworkMode("none"))
	assert.ErrorContains(t, apple.ValidateNetworkMode("host"), "host networking is not supported")
	assert.ErrorContains(t, apple.ValidateNetworkMode("toolhive-foo-internal"), "managed by ToolHive")
	assert.ErrorContains(t, apple.ValidateNetworkMode("container:other"), "not supported")
}
