// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/apple"
	"github.com/stacklok/toolhive/pkg/container/apple/mocks"
	"github.com/stacklok/toolhive/pkg/container/runtime"
)

type stubWriteCloser struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
}

func (wc *stubWriteCloser) Write(data []byte) (int, error) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	return wc.buf.Write(data)
}

func (wc *stubWriteCloser) Close() error {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	wc.closed = true
	return nil
}

func TestClient_RuntimeTypeAndIsRunning(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "system", "status").Return([]byte("running"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "system", "status").Return(nil, errors.New("stopped"))

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	assert.Equal(t, runtime.TypeApple, client.RuntimeType())
	require.NoError(t, client.IsRunning(context.Background()))
	require.Error(t, client.IsRunning(context.Background()))
}

func extractFlagValue(args []string, flag string) string {
	for idx, arg := range args {
		if arg == flag && idx+1 < len(args) {
			return args[idx+1]
		}
	}
	return ""
}

func TestClient_DeployWorkload_StdioAndImmutability(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var (
		capturedArgs    []string
		capturedEnvPath string
		capturedEnvData string
		capturedEnvMode os.FileMode
	)
	gomock.InOrder(
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-stdio").
			Return([]byte(`[]`), nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
			DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
				capturedArgs = slices.Clone(args)
				capturedEnvPath = extractFlagValue(args, "--env-file")
				if capturedEnvPath != "" {
					info, statErr := os.Stat(capturedEnvPath)
					if statErr == nil {
						capturedEnvMode = info.Mode().Perm()
					}
					data, readErr := os.ReadFile(capturedEnvPath)
					if readErr == nil {
						capturedEnvData = string(data)
					}
				}
				return []byte("mcp-stdio\n"), nil
			}),
	)

	secretValue := "ghp_secretTokenValue"
	callerEnv := map[string]string{"FOO": "bar", "GITHUB_TOKEN": secretValue}
	callerLabels := map[string]string{"toolhive": "true"}

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	port, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"mcp-stdio",
		[]string{"--verbose"},
		callerEnv,
		callerLabels,
		&permissions.Profile{},
		"stdio",
		&runtime.DeployWorkloadOptions{AttachStdio: true, ReadOnlyRootfs: true},
		false,
	)

	require.NoError(t, err)
	assert.Equal(t, 0, port)

	// Caller maps must remain unmodified.
	assert.Equal(t, map[string]string{"FOO": "bar", "GITHUB_TOKEN": secretValue}, callerEnv)
	assert.Equal(t, map[string]string{"toolhive": "true"}, callerLabels)

	// Two-phase stdio uses `create -i`, drops caps, enables read-only rootfs, passes env via 0600 --env-file, and places `--` before image.
	assert.Equal(t, []string{"create", "-i", "--name", "mcp-stdio"}, capturedArgs[:4])
	assert.Contains(t, capturedArgs, "--cap-drop")
	assert.Contains(t, capturedArgs, "--read-only")
	assert.NotContains(t, capturedArgs, "-e")
	assert.NotContains(t, strings.Join(capturedArgs, " "), secretValue)
	require.NotEmpty(t, capturedEnvPath)
	assert.Equal(t, os.FileMode(0o600), capturedEnvMode)
	assert.Equal(t, "FOO=bar\nGITHUB_TOKEN="+secretValue+"\n", capturedEnvData)
	_, statErr := os.Stat(capturedEnvPath)
	assert.True(t, os.IsNotExist(statErr), "temporary env file must be deleted right after container create")
	assert.Equal(t, []string{"--", "ghcr.io/example/mcp:latest", "--verbose"}, capturedArgs[len(capturedArgs)-3:])
}

func TestClient_DeployWorkload_EnvFileSecurityAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("deletes env file on failure and omits secrets from error", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		secretValue := "sk-super-secret-value-9876"
		var capturedEnvPath string
		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-fail").
				Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
				DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
					capturedEnvPath = extractFlagValue(args, "--env-file")
					return nil, &apple.CommandError{
						Command: apple.ContainerBinary,
						Args:    args,
						Stderr:  "Error: image pull failed",
						Err:     errors.New("exit status 1"),
					}
				}),
			// Rollback checks for a container a failed create may have left behind.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-fail").
				Return([]byte(`[]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(),
			"ghcr.io/example/mcp:latest",
			"mcp-fail",
			nil,
			map[string]string{"API_KEY": secretValue},
			nil,
			&permissions.Profile{},
			"stdio",
			&runtime.DeployWorkloadOptions{AttachStdio: true},
			false,
		)

		require.Error(t, err)
		assert.NotContains(t, err.Error(), secretValue)
		require.NotEmpty(t, capturedEnvPath)
		_, statErr := os.Stat(capturedEnvPath)
		assert.True(t, os.IsNotExist(statErr), "temporary env file must be deleted when deploy fails")
	})

	t.Run("rejects multiline value without leaking secret", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		secretValue := "line1\nsecret-line2"
		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(),
			"ghcr.io/example/mcp:latest",
			"mcp-ml",
			nil,
			map[string]string{"PRIVATE_KEY": secretValue},
			nil,
			&permissions.Profile{},
			"stdio",
			&runtime.DeployWorkloadOptions{AttachStdio: true},
			false,
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "PRIVATE_KEY")
		assert.NotContains(t, err.Error(), "secret-line2")
	})

	t.Run("rejects invalid key names", func(t *testing.T) {
		t.Parallel()
		for _, badKey := range []string{"", "#COMMENT", "BAD=KEY", " HAS_SPACE"} {
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)
			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
			_, err := client.DeployWorkload(
				context.Background(),
				"ghcr.io/example/mcp:latest",
				"mcp-badkey",
				nil,
				map[string]string{badKey: "secret-val"},
				nil,
				&permissions.Profile{},
				"stdio",
				&runtime.DeployWorkloadOptions{AttachStdio: true},
				false,
			)

			require.Error(t, err)
			assert.NotContains(t, err.Error(), "secret-val")
		}
	})
}

func TestClient_DeployWorkload_StreamableHTTP(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var capturedArgs []string
	gomock.InOrder(
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "mcp-http").
			Return([]byte(`[]`), nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
			DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
				capturedArgs = slices.Clone(args)
				return []byte("mcp-http\n"), nil
			}),
	)

	callerBindings := map[string][]runtime.PortBinding{
		"8080/tcp": {{HostIP: "127.0.0.1", HostPort: "0"}},
	}

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	port, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/http:latest",
		"mcp-http",
		nil,
		nil,
		map[string]string{"toolhive": "true"},
		&permissions.Profile{},
		"streamable-http",
		&runtime.DeployWorkloadOptions{
			AttachStdio:  false,
			ExposedPorts: map[string]struct{}{"8080/tcp": {}},
			PortBindings: callerBindings,
		},
		false,
	)

	require.NoError(t, err)
	assert.Greater(t, port, 0)
	// Caller's PortBinding slice must not be mutated.
	assert.Equal(t, "0", callerBindings["8080/tcp"][0].HostPort)
	assert.Equal(t, []string{"run", "-d", "--name", "mcp-http"}, capturedArgs[:4])
	assert.Contains(t, capturedArgs, "-p")
}

func TestClient_DeployWorkload_IsolatedNetwork_Squid(t *testing.T) {
	t.Setenv("TOOLHIVE_NETWORK_PROXY", "squid")

	var warnBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&warnBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var (
		egressArgs  []string
		mcpArgs     []string
		mcpEnvPath  string
		mcpEnvData  string
		ingressArgs []string
		createdDirs []string
		egressRun   bool
		ingressRun  bool
	)

	extractConfigDir := extractProxyConfigDirLabel

	t.Cleanup(func() {
		for _, dir := range createdDirs {
			_ = os.RemoveAll(dir)
		}
	})

	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-iso-app-internal").Return([]byte(`[]`), nil)
	runner.EXPECT().Run(
		gomock.Any(), apple.ContainerBinary,
		"network", "create", "--internal",
		"--label", "toolhive=true",
		"--label", gomock.Any(),
		"--label", "toolhive-name=toolhive-iso-app-internal",
		"--label", "toolhive-owner=iso-app",
		"--", "toolhive-iso-app-internal",
	).Return(nil, nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
		Return([]byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-iso-app-internal","status":{"ipv4Gateway":"192.168.70.1/24"}}]`), nil)

	// Egress proxy image pull + cleanup check + run + IP inspect
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "image", "pull", "--", gomock.Any()).Return(nil, nil).Times(2)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "iso-app-egress").Return([]byte(`[]`), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			switch {
			case !egressRun && len(args) > 3 && args[0] == "run" && args[3] == "iso-app-egress":
				egressRun = true
				egressArgs = slices.Clone(args)
				if dir := extractConfigDir(args); dir != "" {
					createdDirs = append(createdDirs, dir)
				}
				return nil, nil
			case len(args) == 3 && args[0] == "inspect" && args[1] == "--" && args[2] == "iso-app-egress":
				return []byte(`[{"status":"running","configuration":{"id":"iso-app-egress"},"networks":[{"network":"toolhive-iso-app-internal","ipv4Address":"192.168.70.2/24"}]}]`), nil
			case len(args) == 3 && args[0] == "inspect" && args[1] == "--" && args[2] == "iso-app":
				if len(mcpArgs) == 0 {
					return []byte(`[]`), nil
				}
				return []byte(`[{"status":"running","configuration":{"id":"iso-app"},"networks":[{"network":"toolhive-iso-app-internal","ipv4Address":"192.168.70.3/24"}]}]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "iso-app":
				mcpArgs = slices.Clone(args)
				mcpEnvPath = extractFlagValue(args, "--env-file")
				if mcpEnvPath != "" {
					if data, readErr := os.ReadFile(mcpEnvPath); readErr == nil {
						mcpEnvData = string(data)
					}
				}
				return nil, nil
			case len(args) == 3 && args[0] == "inspect" && args[1] == "--" && args[2] == "iso-app-ingress":
				return []byte(`[]`), nil
			case len(args) == 4 && args[0] == "delete" && args[1] == "--force" && args[2] == "--" && args[3] == "iso-app-ingress":
				return nil, &apple.CommandError{Stderr: "Error: container not found: iso-app-ingress"}
			case !ingressRun && len(args) > 3 && args[0] == "run" && args[3] == "iso-app-ingress":
				ingressRun = true
				ingressArgs = slices.Clone(args)
				if dir := extractConfigDir(args); dir != "" {
					createdDirs = append(createdDirs, dir)
				}
				return nil, nil
			default:
				return nil, errors.New("unexpected command: " + strings.Join(args, " "))
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

	opts := &runtime.DeployWorkloadOptions{
		AttachStdio:  false,
		ExposedPorts: map[string]struct{}{"8080/tcp": {}},
		IngressToken: "stale-token-must-be-replaced",
	}
	hostPort, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"iso-app",
		nil,
		nil,
		map[string]string{"toolhive": "true"},
		&permissions.Profile{
			Network: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"api.example.com"},
				},
			},
		},
		"streamable-http",
		opts,
		true,
	)

	require.NoError(t, err)
	assert.Greater(t, hostPort, 0)
	assert.Len(t, opts.IngressToken, 64, "isolated HTTP deploy must populate a 64-hex ingress token")
	assert.NotEqual(t, "stale-token-must-be-replaced", opts.IngressToken)
	assert.Contains(t, egressArgs, "CAP_SETUID")
	assert.Contains(t, egressArgs, "CAP_SETGID")
	assert.Contains(t, egressArgs, "/etc/toolhive-squid/squid.conf")
	assert.NotContains(t, mcpArgs, "-e")
	require.NotEmpty(t, mcpEnvPath)
	assert.Contains(t, mcpEnvData, "HTTP_PROXY=http://192.168.70.2:3128")
	_, envStatErr := os.Stat(mcpEnvPath)
	assert.True(t, os.IsNotExist(envStatErr), "isolated MCP temp env file must be deleted right after container run")
	assert.Contains(t, egressArgs, "default")
	assert.Contains(t, egressArgs, "toolhive-iso-app-internal")
	assert.Contains(t, mcpArgs, "toolhive-iso-app-internal")
	assert.Contains(t, ingressArgs, "toolhive-iso-app-internal")
	assert.NotContains(t, ingressArgs, "default", "ingress proxy must attach only to the internal network")
	assert.Contains(t, ingressArgs, "-p")
	// On apple/container 1.0.x-1.2.2 (and default unprobed test clients),
	// --tmpfs is emitted as a bare destination path with no ":options" suffix.
	tmpfsIdx := slices.Index(ingressArgs, "--tmpfs")
	require.GreaterOrEqual(t, tmpfsIdx, 0, "ingress proxy must mount a tmpfs over the error templates")
	require.Less(t, tmpfsIdx+1, len(ingressArgs))
	assert.Equal(t, "/usr/share/squid/errors/templates", ingressArgs[tmpfsIdx+1])
	assert.Contains(t, warnBuf.String(), "vmnet hostOnly")
	assert.Contains(t, warnBuf.String(), "0.0.0.0")

	require.Len(t, createdDirs, 2)
	egressConf, readErr := os.ReadFile(filepath.Join(createdDirs[0], apple.ProxyConfigSubdir, apple.SquidConfigFileName))
	require.NoError(t, readErr)
	assert.Contains(t, string(egressConf), "acl toolhive_workload src 192.168.70.0/24")

	ingressConf, readErr := os.ReadFile(filepath.Join(createdDirs[1], apple.ProxyConfigSubdir, apple.SquidConfigFileName))
	require.NoError(t, readErr)
	assert.Contains(t, string(ingressConf), opts.IngressToken)
}

func TestClient_DeployWorkload_IsolatedNetwork_EnvoyAndRollback(t *testing.T) {
	t.Setenv("TOOLHIVE_NETWORK_PROXY", "envoy")

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var (
		egressConfigDir string
		egressArgs      []string
		deletedNames    []string
		deletedNetwork  string
	)

	netCreated := false
	deployID := ""
	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.0\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "network inspect -- toolhive-rb-app-internal":
				if !netCreated {
					return []byte(`[]`), nil
				}
				return []byte(`[{"id":"toolhive-rb-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-deploy-id":"` + deployID + `","toolhive-name":"toolhive-rb-app-internal","toolhive-owner":"rb-app"}}}]`), nil
			case strings.HasPrefix(joined, "network create --internal"):
				netCreated = true
				deployID = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			case joined == "network list --format json":
				return []byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-rb-app-internal","status":{"ipv4Gateway":"192.168.71.1/24"}}]`), nil
			case strings.HasPrefix(joined, "image pull -- "):
				return nil, nil
			case joined == "inspect -- rb-app-egress" && len(egressArgs) == 0:
				return []byte(`[]`), nil
			case joined == "delete --force -- rb-app-egress" && len(egressArgs) == 0:
				return nil, &apple.CommandError{Stderr: "Error: container not found: rb-app-egress"}
			case len(args) > 3 && args[0] == "run" && args[3] == "rb-app-egress":
				egressArgs = slices.Clone(args)
				egressConfigDir = extractLabelValue(args, apple.ProxyConfigDirLabel)
				return nil, nil
			case joined == "inspect -- rb-app-egress":
				return []byte(`[{"status":"running","configuration":{"id":"rb-app-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-deploy-id":"` + deployID + `","toolhive-owner":"rb-app","toolhive-proxy-role":"egress"}},"networks":[{"network":"toolhive-rb-app-internal","ipv4Address":"192.168.71.2/24"}]}]`), nil
			case joined == "inspect -- rb-app":
				return []byte(`[]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "rb-app":
				// Simulate MCP container deployment failure to trigger full rollback.
				return nil, errors.New("image architecture mismatch")
			case len(args) == 4 && args[0] == "delete" && args[1] == "--force" && args[2] == "--":
				deletedNames = append(deletedNames, args[3])
				return nil, nil
			case len(args) == 4 && args[0] == "network" && args[1] == "delete" && args[2] == "--":
				deletedNetwork = args[3]
				return nil, nil
			default:
				return nil, errors.New("unexpected command: " + joined)
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

	_, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"rb-app",
		nil,
		nil,
		nil,
		&permissions.Profile{},
		"streamable-http",
		&runtime.DeployWorkloadOptions{
			AttachStdio:  false,
			ExposedPorts: map[string]struct{}{"8080/tcp": {}},
		},
		true,
	)

	require.Error(t, err)
	assert.Contains(t, egressArgs, "--cap-drop")
	assert.Contains(t, egressArgs, "ALL")
	assert.Contains(t, egressArgs, "/etc/toolhive-envoy/envoy.json")
	assert.Contains(t, deletedNames, "rb-app-egress")
	assert.Equal(t, "toolhive-rb-app-internal", deletedNetwork)

	require.NotEmpty(t, egressConfigDir)
	_, statErr := os.Stat(egressConfigDir)
	assert.True(t, os.IsNotExist(statErr), "rollback must remove egress temp config dir")
}

func TestClient_DeployWorkload_IsolatedRedeployDeletesMCPBeforeMutatingNetwork(t *testing.T) {
	t.Setenv("TOOLHIVE_NETWORK_PROXY", "squid")

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var commandSequence []string
	netInspectCount := 0
	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			commandSequence = append(commandSequence, joined)
			switch joined {
			case "inspect -- redeploy-app":
				return []byte(`[{"status":"running","configuration":{"id":"redeploy-app","labels":{"toolhive":"true","toolhive-network-isolation":"true"}}}]`), nil
			case "delete --force -- redeploy-app":
				return nil, nil
			case "inspect -- redeploy-app-egress", "inspect -- redeploy-app-ingress":
				return []byte(`[]`), nil
			case "delete --force -- redeploy-app-egress", "delete --force -- redeploy-app-ingress",
				"network delete -- toolhive-redeploy-app-internal":
				return nil, nil
			case "network inspect -- toolhive-redeploy-app-internal":
				netInspectCount++
				if netInspectCount == 1 {
					return []byte(`[{"id":"toolhive-redeploy-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-redeploy-app-internal","toolhive-owner":"redeploy-app"}}}]`), nil
				}
				return nil, errors.New("stop after verifying order")
			default:
				return nil, errors.New("unexpected command: " + joined)
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	_, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"redeploy-app",
		nil,
		nil,
		nil,
		&permissions.Profile{},
		"stdio",
		&runtime.DeployWorkloadOptions{AttachStdio: true},
		true,
	)

	require.Error(t, err)
	assert.Equal(t, []string{
		"inspect -- redeploy-app",
		"delete --force -- redeploy-app",
		"inspect -- redeploy-app-egress",
		"inspect -- redeploy-app-ingress",
		"network inspect -- toolhive-redeploy-app-internal",
		"network delete -- toolhive-redeploy-app-internal",
		"network inspect -- toolhive-redeploy-app-internal",
	}, commandSequence)
}

func TestClient_DeployWorkload_ToggleIsolationOffCleansUpPriorSidecars(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var (
		deletedContainers []string
		deletedNetwork    string
		deployedArgs      []string
	)

	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "inspect -- toggle-app":
				return []byte(`[{"status":"running","configuration":{"id":"toggle-app","labels":{"toolhive":"true","toolhive-network-isolation":"true"}}}]`), nil
			case joined == "inspect -- toggle-app-egress":
				return []byte(`[{"status":"running","configuration":{"id":"toggle-app-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-owner":"toggle-app","toolhive-proxy-role":"egress"}}}]`), nil
			case joined == "inspect -- toggle-app-ingress":
				return []byte(`[]`), nil
			case joined == "network inspect -- toolhive-toggle-app-internal":
				return []byte(`[{"id":"toolhive-toggle-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-toggle-app-internal","toolhive-owner":"toggle-app"}}}]`), nil
			case len(args) == 4 && args[0] == "delete" && args[1] == "--force" && args[2] == "--":
				deletedContainers = append(deletedContainers, args[3])
				return nil, nil
			case joined == "network delete -- toolhive-toggle-app-internal":
				deletedNetwork = "toolhive-toggle-app-internal"
				return nil, nil
			case len(args) > 3 && args[0] == "create" && args[3] == "toggle-app":
				deployedArgs = slices.Clone(args)
				return nil, nil
			default:
				return nil, errors.New("unexpected command: " + joined)
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	_, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"toggle-app",
		nil,
		nil,
		nil,
		&permissions.Profile{},
		"stdio",
		&runtime.DeployWorkloadOptions{AttachStdio: true},
		false,
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"toggle-app", "toggle-app-egress"}, deletedContainers)
	assert.Equal(t, "toolhive-toggle-app-internal", deletedNetwork)
	assert.Contains(t, deployedArgs, "toolhive-network-isolation=false")
}

func TestClient_DeployWorkload_EgressIPPollFailureCleansUpWithNonCanceledContext(t *testing.T) {
	t.Setenv("TOOLHIVE_NETWORK_PROXY", "squid")

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		egressDeleteCtxErr error
		egressDeleteCalled bool
		egressConfigDir    string
	)

	canceledOnce := false
	netCreated := false
	deployID := ""
	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(callCtx context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "inspect -- cancel-app":
				return []byte(`[]`), nil
			case joined == "network inspect -- toolhive-cancel-app-internal":
				if !netCreated {
					return []byte(`[]`), nil
				}
				return []byte(`[{"id":"toolhive-cancel-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-deploy-id":"` + deployID + `","toolhive-name":"toolhive-cancel-app-internal","toolhive-owner":"cancel-app"}}}]`), nil
			case strings.HasPrefix(joined, "network create --internal"):
				netCreated = true
				deployID = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			case joined == "network list --format json":
				return []byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-cancel-app-internal","status":{"ipv4Gateway":"192.168.72.1/24"}}]`), nil
			case strings.HasPrefix(joined, "image pull -- "):
				return nil, nil
			case joined == "inspect -- cancel-app-egress" && egressConfigDir == "":
				return []byte(`[]`), nil
			case joined == "delete --force -- cancel-app-egress" && egressConfigDir == "":
				return nil, &apple.CommandError{Stderr: "Error: container not found: cancel-app-egress"}
			case len(args) > 3 && args[0] == "run" && args[3] == "cancel-app-egress":
				egressConfigDir = extractLabelValue(args, apple.ProxyConfigDirLabel)
				return nil, nil
			case joined == "inspect -- cancel-app-egress" && !canceledOnce:
				// Cancel caller context during IP polling.
				canceledOnce = true
				cancel()
				return nil, context.Canceled
			case joined == "inspect -- cancel-app-egress":
				if egressDeleteCalled {
					return []byte(`[]`), nil
				}
				return []byte(`[{"status":"running","configuration":{"id":"cancel-app-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-deploy-id":"` + deployID + `","toolhive-owner":"cancel-app","toolhive-proxy-role":"egress"}}}]`), nil
			case joined == "delete --force -- cancel-app-egress":
				egressDeleteCalled = true
				egressDeleteCtxErr = callCtx.Err()
				return nil, nil
			case joined == "network delete -- toolhive-cancel-app-internal":
				return nil, nil
			default:
				return nil, errors.New("unexpected command: " + joined)
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

	_, err := client.DeployWorkload(
		ctx,
		"ghcr.io/example/mcp:latest",
		"cancel-app",
		nil,
		nil,
		nil,
		&permissions.Profile{},
		"stdio",
		&runtime.DeployWorkloadOptions{AttachStdio: false},
		true,
	)
	require.Error(t, err)
	assert.True(t, egressDeleteCalled, "egress proxy must be deleted on IP poll failure")
	assert.NoError(t, egressDeleteCtxErr, "cleanup delete must not inherit canceled caller context")
	require.NotEmpty(t, egressConfigDir)
	_, statErr := os.Stat(egressConfigDir)
	assert.True(t, os.IsNotExist(statErr))
}

func TestClient_DeployWorkload_MultiplePortBindingsAndIPv6(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var runArgs []string
	gomock.InOrder(
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "multi-port").
			Return([]byte(`[]`), nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
			DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
				runArgs = slices.Clone(args)
				return nil, nil
			}),
	)

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	hostPort, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"multi-port",
		nil,
		nil,
		nil,
		&permissions.Profile{},
		"streamable-http",
		&runtime.DeployWorkloadOptions{
			AttachStdio: false,
			PortBindings: map[string][]runtime.PortBinding{
				"8080/tcp": {{HostIP: "::1", HostPort: "18080"}},
				"9090/tcp": {{HostIP: "127.0.0.1", HostPort: ""}},
			},
		},
		false,
	)
	require.NoError(t, err)
	assert.Equal(t, 18080, hostPort)

	var portSpecs []string
	for idx, arg := range runArgs {
		if arg == "-p" && idx+1 < len(runArgs) {
			portSpecs = append(portSpecs, runArgs[idx+1])
		}
	}
	require.Len(t, portSpecs, 2)
	assert.Equal(t, "[::1]:18080:8080/tcp", portSpecs[0])
	assert.True(t, strings.HasPrefix(portSpecs[1], "127.0.0.1:"))
	assert.True(t, strings.HasSuffix(portSpecs[1], ":9090/tcp"))
	assert.NotContains(t, portSpecs[1], "127.0.0.1::", "secondary empty host port must be allocated")
}

func TestClient_AttachToWorkload(t *testing.T) {
	t.Parallel()

	t.Run("returns ErrWorkloadNotFound when container is missing", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
			Return([]byte(`[]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, _, err := client.AttachToWorkload(context.Background(), "missing")
		require.Error(t, err)
		assert.ErrorIs(t, err, runtime.ErrWorkloadNotFound)
	})

	t.Run("rejects already-running container with ErrReattachNotSupported", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
			Return([]byte(`[{"status":"running","configuration":{"id":"stdio-running","labels":{"toolhive":"true"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, _, err := client.AttachToWorkload(context.Background(), "stdio-running")
		require.Error(t, err)
		assert.ErrorIs(t, err, runtime.ErrReattachNotSupported)
	})

	t.Run("starts created container attached, streams stdout, and reaps on Close", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		proc := mocks.NewMockAttachedProcess(ctrl)

		stdinStub := &stubWriteCloser{}
		stdoutReader := io.NopCloser(strings.NewReader("hello-mcp\n"))
		stderrReader := io.NopCloser(strings.NewReader("debug stderr line\n"))

		waitCalled := make(chan struct{})
		proc.EXPECT().Stdin().Return(stdinStub).AnyTimes()
		proc.EXPECT().Stdout().Return(stdoutReader).AnyTimes()
		proc.EXPECT().Stderr().Return(stderrReader).Times(1)
		proc.EXPECT().Wait().DoAndReturn(func() error {
			close(waitCalled)
			return nil
		}).Times(1)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"thv-stdio-app-123","labels":{"toolhive":"true","toolhive-basename":"stdio-app"}}}]`), nil),
			runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "thv-stdio-app-123").
				Return(proc, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-stdio-app-123").
				Return([]byte(`[{"status":"running","configuration":{"id":"thv-stdio-app-123"}}]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

		stdin, stdout, err := client.AttachToWorkload(context.Background(), "stdio-app")
		require.NoError(t, err)
		assert.Same(t, stdinStub, stdin)

		data, readErr := io.ReadAll(stdout)
		require.NoError(t, readErr)
		assert.Equal(t, "hello-mcp\n", string(data))

		require.NoError(t, stdout.Close())

		select {
		case <-waitCalled:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for attached process to be reaped")
		}
	})

	t.Run("kills and cleans up process if container enters error state during startup", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		proc := mocks.NewMockAttachedProcess(ctrl)

		stdinStub := &stubWriteCloser{}
		stdoutReader := io.NopCloser(strings.NewReader(""))
		stderrReader := io.NopCloser(strings.NewReader(""))

		proc.EXPECT().Stdin().Return(stdinStub).AnyTimes()
		proc.EXPECT().Stdout().Return(stdoutReader).AnyTimes()
		proc.EXPECT().Stderr().Return(stderrReader).Times(1)
		proc.EXPECT().Kill().Return(nil).Times(1)
		proc.EXPECT().Wait().Return(nil).Times(1)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"created","configuration":{"id":"stdio-err","labels":{"toolhive":"true"}}}]`), nil),
			runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "stdio-err").
				Return(proc, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "stdio-err").
				Return([]byte(`[{"status":"error","configuration":{"id":"stdio-err"}}]`), nil),
			// Killing the CLI does not stop a VM that booted late, so the container is stopped too.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "5", "--", "stdio-err").Return(nil, nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

		_, _, err := client.AttachToWorkload(context.Background(), "stdio-err")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "error state")
	})

	t.Run("waits through initial stopped status from create -i until container starts running", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		proc := mocks.NewMockAttachedProcess(ctrl)

		stdinStub := &stubWriteCloser{}
		stdoutReader := io.NopCloser(strings.NewReader("ok"))
		stderrReader := io.NopCloser(strings.NewReader(""))

		proc.EXPECT().Stdin().Return(stdinStub).AnyTimes()
		proc.EXPECT().Stdout().Return(stdoutReader).AnyTimes()
		proc.EXPECT().Stderr().Return(stderrReader).Times(1)
		proc.EXPECT().Wait().Return(nil).Times(1)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"stdio-init","labels":{"toolhive":"true"}}}]`), nil),
			runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "stdio-init").
				Return(proc, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "stdio-init").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"stdio-init"}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "stdio-init").
				Return([]byte(`[{"status":"booting","configuration":{"id":"stdio-init"}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "stdio-init").
				Return([]byte(`[{"status":"running","configuration":{"id":"stdio-init"}}]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetPollConfigForTest(client, 5*time.Millisecond, 5*time.Second)

		_, stdout, err := client.AttachToWorkload(context.Background(), "stdio-init")
		require.NoError(t, err)
		require.NoError(t, stdout.Close())
	})

	t.Run("fails fast when container exits after starting or after startedDate advances", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name            string
			inspectPayloads []string
		}{
			{
				name: "exited after starting transition",
				inspectPayloads: []string{
					`[{"status":"starting","configuration":{"id":"stdio-exit"}}]`,
					`[{"status":"stopped","configuration":{"id":"stdio-exit"}}]`,
				},
			},
			{
				name: "stopped with updated startedDate",
				inspectPayloads: []string{
					`[{"status":{"state":"stopped","startedDate":"2026-11-24T12:00:00Z"},"configuration":{"id":"stdio-exit"}}]`,
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				ctrl := gomock.NewController(t)
				runner := mocks.NewMockCommandRunner(ctrl)
				proc := mocks.NewMockAttachedProcess(ctrl)

				proc.EXPECT().Stdin().Return(&stubWriteCloser{}).AnyTimes()
				proc.EXPECT().Stdout().Return(io.NopCloser(strings.NewReader(""))).AnyTimes()
				proc.EXPECT().Stderr().Return(io.NopCloser(strings.NewReader(""))).Times(1)
				proc.EXPECT().Kill().Return(nil).Times(1)
				proc.EXPECT().Wait().Return(nil).Times(1)

				orderedCalls := []any{
					runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
						Return([]byte(`[{"status":"stopped","configuration":{"id":"stdio-exit","labels":{"toolhive":"true"}}}]`), nil),
					runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "stdio-exit").
						Return(proc, nil),
				}
				for _, payload := range tc.inspectPayloads {
					orderedCalls = append(orderedCalls,
						runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "stdio-exit").
							Return([]byte(payload), nil),
					)
				}
				orderedCalls = append(orderedCalls,
					runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "5", "--", "stdio-exit").Return(nil, nil),
				)
				gomock.InOrder(orderedCalls...)

				client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
				apple.SetPollConfigForTest(client, 5*time.Millisecond, 5*time.Second)

				startTime := time.Now()
				_, _, err := client.AttachToWorkload(context.Background(), "stdio-exit")
				require.Error(t, err)
				assert.Contains(t, err.Error(), "exited during startup")
				assert.Less(t, time.Since(startTime), time.Second)
			})
		}
	})

	t.Run("decouples StartAttached context from caller timeout and kills hung process on Close", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		proc := mocks.NewMockAttachedProcess(ctrl)

		stderrReader, stderrWriter := io.Pipe()
		killed := make(chan struct{})
		var startCtx context.Context

		proc.EXPECT().Stdin().Return(&stubWriteCloser{}).AnyTimes()
		proc.EXPECT().Stdout().Return(io.NopCloser(strings.NewReader(""))).AnyTimes()
		proc.EXPECT().Stderr().Return(stderrReader).Times(1)
		proc.EXPECT().Kill().DoAndReturn(func() error {
			_ = stderrWriter.Close()
			close(killed)
			return nil
		}).Times(1)
		proc.EXPECT().Wait().DoAndReturn(func() error {
			<-killed
			return errors.New("signal: killed")
		}).Times(1)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"created","configuration":{"id":"stdio-hung","labels":{"toolhive":"true"}}}]`), nil),
			runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "stdio-hung").
				DoAndReturn(func(ctx context.Context, _ string, _ ...string) (apple.AttachedProcess, error) {
					startCtx = ctx
					return proc, nil
				}),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "stdio-hung").
				Return([]byte(`[{"status":"running","configuration":{"id":"stdio-hung"}}]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

		attachCtx, cancel := context.WithCancel(context.Background())
		_, stdout, err := client.AttachToWorkload(attachCtx, "stdio-hung")
		require.NoError(t, err)

		// Canceling the attach handshake context must not cancel StartAttached's context.
		cancel()
		require.NotNil(t, startCtx)
		assert.NoError(t, startCtx.Err())

		startTime := time.Now()
		closeErr := stdout.Close()
		assert.Error(t, closeErr)
		assert.Less(t, time.Since(startTime), 2*time.Second, "Close must kill hung process after grace period instead of deadlocking")
	})
}

func TestClient_ListStopRemoveAndLogs(t *testing.T) {
	t.Parallel()

	t.Run("ListWorkloads excludes non-toolhive and auxiliary containers", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		listJSON := `[
			{"status":"running","configuration":{"id":"mcp-1","image":{"reference":"img:1"},"labels":{"toolhive":"true"}}},
			{"status":"running","configuration":{"id":"mcp-1-egress","image":{"reference":"squid:1"},"labels":{"toolhive":"true","toolhive-auxiliary-workload":"true"}}},
			{"status":"running","configuration":{"id":"other","image":{"reference":"nginx:1"},"labels":{"app":"other"}}}
		]`
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
			Return([]byte(listJSON), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		workloads, err := client.ListWorkloads(context.Background())
		require.NoError(t, err)
		require.Len(t, workloads, 1)
		assert.Equal(t, "mcp-1", workloads[0].Name)
	})

	t.Run("StopWorkload resolves basename, stops container and proxies, and is idempotent on missing", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"running","configuration":{"id":"thv-iso-w-999","labels":{"toolhive":"true","toolhive-basename":"iso-w","toolhive-network-isolation":"true"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-iso-w-999").
				Return([]byte(`[{"status":"running","configuration":{"id":"thv-iso-w-999","labels":{"toolhive":"true","toolhive-basename":"iso-w","toolhive-network-isolation":"true"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "30", "--", "thv-iso-w-999").Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-iso-w-999-egress").
				Return([]byte(`[{"status":"running","configuration":{"id":"thv-iso-w-999-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-owner":"thv-iso-w-999","toolhive-proxy-role":"egress"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "5", "--", "thv-iso-w-999-egress").Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-iso-w-999-ingress").Return([]byte(`[]`), nil),
			// Stopping a container in starting state also invokes container stop.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"booting","configuration":{"id":"thv-boot-1","labels":{"toolhive":"true","toolhive-basename":"boot","toolhive-network-isolation":"false"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-boot-1").
				Return([]byte(`[{"status":"booting","configuration":{"id":"thv-boot-1","labels":{"toolhive":"true","toolhive-basename":"boot","toolhive-network-isolation":"false"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "30", "--", "thv-boot-1").Return(nil, nil),
			// Second stop on missing container succeeds idempotently.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").Return([]byte(`[]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.StopWorkload(context.Background(), "iso-w"))
		require.NoError(t, client.StopWorkload(context.Background(), "boot"))
		require.NoError(t, client.StopWorkload(context.Background(), "missing"))
	})

	t.Run("RemoveWorkload resolves basename and deletes container, proxies, config dirs, and internal network", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		egressDir, err := apple.WriteProxyConfigDir(apple.SquidDirPrefix, apple.SquidConfigFileName, []byte("test"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(egressDir) })

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"thv-iso-w-999","labels":{"toolhive":"true","toolhive-basename":"iso-w","toolhive-network-isolation":"true"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-iso-w-999").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"thv-iso-w-999","labels":{"toolhive":"true","toolhive-basename":"iso-w","toolhive-network-isolation":"true"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "thv-iso-w-999").Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-iso-w-999-egress").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"thv-iso-w-999-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-owner":"thv-iso-w-999","toolhive-proxy-role":"egress","toolhive-config-dir":"`+filepath.ToSlash(egressDir)+`"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "thv-iso-w-999-egress").Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "thv-iso-w-999-ingress").Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-thv-iso-w-999-internal").
				Return([]byte(`[{"id":"toolhive-thv-iso-w-999-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-thv-iso-w-999-internal","toolhive-owner":"thv-iso-w-999"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "delete", "--", "toolhive-thv-iso-w-999-internal").Return(nil, nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.RemoveWorkload(context.Background(), "iso-w"))

		_, statErr := os.Stat(egressDir)
		assert.True(t, os.IsNotExist(statErr), "proxy config dir should be removed")
	})

	t.Run("GetWorkloadLogs supports basename lookup, lines, follow, conflict, and ErrWorkloadNotFound", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"running","configuration":{"id":"thv-log-app-1","labels":{"toolhive":"true","toolhive-basename":"log-app"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "logs", "-n", "50", "--", "thv-log-app-1").
				Return([]byte("line1\nline2\n"), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"running","configuration":{"id":"thv-log-app-1","labels":{"toolhive":"true","toolhive-basename":"log-app"}}}]`), nil),
			runner.EXPECT().RunStreaming(gomock.Any(), gomock.Any(), gomock.Any(), apple.ContainerBinary, "logs", "--follow", "--", "thv-log-app-1").
				Return(nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))

		_, err := client.GetWorkloadLogs(context.Background(), "log-app", true, 10)
		require.Error(t, err)

		logs, err := client.GetWorkloadLogs(context.Background(), "log-app", false, 50)
		require.NoError(t, err)
		assert.Equal(t, "line1\nline2\n", logs)

		logs, err = client.GetWorkloadLogs(context.Background(), "log-app", true, 0)
		require.NoError(t, err)
		assert.Empty(t, logs)

		_, err = client.GetWorkloadLogs(context.Background(), "missing", false, 0)
		require.Error(t, err)
		assert.ErrorIs(t, err, runtime.ErrWorkloadNotFound)
	})

	t.Run("IsWorkloadRunning and GetWorkloadInfo prefer running basename match, fall back to exact name, and ignore non-toolhive", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		multiJSON := `[
			{"status":"stopped","configuration":{"id":"thv-app-old","image":{"reference":"alpine:2"},"labels":{"toolhive":"true","toolhive-basename":"app"}}},
			{"status":"running","configuration":{"id":"thv-app-new","image":{"reference":"alpine:3"},"labels":{"toolhive":"true","toolhive-basename":"app"}}},
			{"status":"stopped","configuration":{"id":"exact-only","image":{"reference":"alpine:4"},"labels":{"toolhive":"true"}}},
			{"status":"running","configuration":{"id":"foreign","image":{"reference":"nginx:1"},"labels":{"app":"other"}}},
			{"status":"running","configuration":{"id":"aux-egress","image":{"reference":"squid:1"},"labels":{"toolhive":"true","toolhive-auxiliary-workload":"true"}}}
		]`

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(multiJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(multiJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(multiJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(multiJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(multiJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(multiJSON), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))

		running, err := client.IsWorkloadRunning(context.Background(), "app")
		require.NoError(t, err)
		assert.True(t, running)

		info, err := client.GetWorkloadInfo(context.Background(), "app")
		require.NoError(t, err)
		assert.Equal(t, "thv-app-new", info.Name)
		assert.Equal(t, runtime.WorkloadStatusRunning, info.State)
		assert.Equal(t, "alpine:3", info.Image)

		// Exact container ID fallback works even without toolhive-basename label.
		info, err = client.GetWorkloadInfo(context.Background(), "exact-only")
		require.NoError(t, err)
		assert.Equal(t, "exact-only", info.Name)
		assert.Equal(t, runtime.WorkloadStatusStopped, info.State)

		// Non-ToolHive containers are never returned.
		_, err = client.GetWorkloadInfo(context.Background(), "foreign")
		require.Error(t, err)
		assert.ErrorIs(t, err, runtime.ErrWorkloadNotFound)

		// Auxiliary containers are never returned as workloads.
		_, err = client.GetWorkloadInfo(context.Background(), "aux-egress")
		require.Error(t, err)
		assert.ErrorIs(t, err, runtime.ErrWorkloadNotFound)

		// Missing workload returns ErrWorkloadNotFound from IsWorkloadRunning as well.
		_, err = client.IsWorkloadRunning(context.Background(), "does-not-exist")
		require.Error(t, err)
		assert.ErrorIs(t, err, runtime.ErrWorkloadNotFound)
	})
}

func TestClient_OnlyDeletesToolHiveContainers(t *testing.T) {
	t.Parallel()

	t.Run("RemoveWorkload leaves a same-named non-ToolHive container untouched", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"running","configuration":{"id":"postgres","labels":{"app":"db"}}}]`), nil),
			// Orphaned sidecars are only removed when owned by this workload and role.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "postgres-egress").
				Return([]byte(`[{"status":"running","configuration":{"id":"postgres-egress","labels":{"app":"db"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "postgres-ingress").Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-postgres-internal").
				Return(nil, &apple.CommandError{Stderr: "Error: network not found: toolhive-postgres-internal"}),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		require.NoError(t, client.RemoveWorkload(context.Background(), "postgres"))
	})

	t.Run("RemoveWorkload fails without deleting when the workload lookup fails", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
			Return(nil, errors.New("daemon unavailable"))

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		require.Error(t, client.RemoveWorkload(context.Background(), "postgres"))
	})

	t.Run("RemoveWorkload keeps a proxy config dir when its container fails to delete", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		egressDir, err := apple.WriteProxyConfigDir(apple.SquidDirPrefix, apple.SquidConfigFileName, []byte("test"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(egressDir) })

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"keep","labels":{"toolhive":"true","toolhive-network-isolation":"true"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "keep").Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "keep-egress").
				Return([]byte(`[{"status":"running","configuration":{"id":"keep-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-owner":"keep","toolhive-proxy-role":"egress","toolhive-config-dir":"`+filepath.ToSlash(egressDir)+`"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "keep-egress").
				Return(nil, &apple.CommandError{Stderr: "Error: internal error", Err: errors.New("exit 1")}),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "keep-ingress").Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-keep-internal").
				Return([]byte(`[{"id":"toolhive-keep-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-keep-internal","toolhive-owner":"keep"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "delete", "--", "toolhive-keep-internal").Return(nil, nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		require.Error(t, client.RemoveWorkload(context.Background(), "keep"))

		_, statErr := os.Stat(egressDir)
		assert.NoError(t, statErr, "config dir must survive while its container still exists")
	})

	t.Run("DeployWorkload refuses to replace a same-named non-ToolHive container", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "postgres").
			Return([]byte(`[{"status":"running","configuration":{"id":"postgres","labels":{"app":"db"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "postgres", nil, nil, nil,
			&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, false,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not managed by ToolHive")
	})

	t.Run("DeployWorkload rollback leaves a colliding non-ToolHive sidecar untouched", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		var deletedNames []string
		netCreated := false
		runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.0\n"), nil)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
			DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
				joined := strings.Join(args, " ")
				switch {
				case joined == "inspect -- clash":
					return []byte(`[]`), nil
				case joined == "network inspect -- toolhive-clash-internal":
					if !netCreated {
						return []byte(`[]`), nil
					}
					return []byte(`[{"id":"toolhive-clash-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-clash-internal","toolhive-owner":"clash"}}}]`), nil
				case strings.HasPrefix(joined, "network create --internal"):
					netCreated = true
					return nil, nil
				case joined == "network list --format json":
					return []byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-clash-internal","status":{"ipv4Gateway":"192.168.71.1/24"}}]`), nil
				case strings.HasPrefix(joined, "image pull -- "):
					return nil, nil
				case joined == "inspect -- clash-egress":
					return []byte(`[{"status":"running","configuration":{"id":"clash-egress","labels":{"app":"db"}}}]`), nil
				case len(args) == 4 && args[0] == "delete":
					deletedNames = append(deletedNames, args[3])
					return nil, nil
				case len(args) == 4 && args[0] == "network" && args[1] == "delete":
					return nil, nil
				default:
					return nil, errors.New("unexpected command: " + joined)
				}
			}).AnyTimes()

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "clash", nil, nil, nil,
			&permissions.Profile{}, "streamable-http",
			&runtime.DeployWorkloadOptions{ExposedPorts: map[string]struct{}{"8080/tcp": {}}}, true,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not the egress proxy sidecar")
		assert.NotContains(t, deletedNames, "clash-egress")
	})

	t.Run("StopWorkload and RemoveWorkload leave unrelated ToolHive workloads named foo-egress and foo-ingress untouched", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		// Separate legitimate ToolHive workloads (not auxiliary sidecars for "foo").
		fooIngressWorkload := `[{"status":"running","configuration":{"id":"foo-ingress","labels":{"toolhive":"true","toolhive-basename":"foo-ingress"}}}]`
		fooEgressWorkload := `[{"status":"running","configuration":{"id":"foo-egress","labels":{"toolhive":"true","toolhive-basename":"foo-egress"}}}]`
		fooWorkload := `[{"status":"running","configuration":{"id":"foo","labels":{"toolhive":"true","toolhive-basename":"foo","toolhive-network-isolation":"true"}}}]`

		gomock.InOrder(
			// StopWorkload("foo") must stop only "foo", never "foo-egress" or "foo-ingress".
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").Return([]byte(fooWorkload), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "30", "--", "foo").Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-egress").Return([]byte(fooEgressWorkload), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-ingress").Return([]byte(fooIngressWorkload), nil),
			// RemoveWorkload("foo") must delete only "foo", never "foo-egress" or "foo-ingress".
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").Return([]byte(fooWorkload), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "foo").Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-egress").Return([]byte(fooEgressWorkload), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-ingress").Return([]byte(fooIngressWorkload), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-foo-internal").Return([]byte(`[]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		require.NoError(t, client.StopWorkload(context.Background(), "foo"))
		require.NoError(t, client.RemoveWorkload(context.Background(), "foo"))
	})

	t.Run("DeployWorkload refuses to replace a separate ToolHive workload sharing a sidecar name", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		var deletedNames []string
		netCreated := false
		runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.0\n"), nil)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
			DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
				joined := strings.Join(args, " ")
				switch {
				case joined == "inspect -- foo":
					return []byte(`[]`), nil
				case joined == "network inspect -- toolhive-foo-internal":
					if !netCreated {
						return []byte(`[]`), nil
					}
					return []byte(`[{"id":"toolhive-foo-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-foo-internal","toolhive-owner":"foo"}}}]`), nil
				case strings.HasPrefix(joined, "network create --internal"):
					netCreated = true
					return nil, nil
				case joined == "network list --format json":
					return []byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-foo-internal","status":{"ipv4Gateway":"192.168.71.1/24"}}]`), nil
				case strings.HasPrefix(joined, "image pull -- "):
					return nil, nil
				case joined == "inspect -- foo-egress":
					// A separate legitimate ToolHive workload (has toolhive=true, but not auxiliary/owner/role).
					return []byte(`[{"status":"running","configuration":{"id":"foo-egress","labels":{"toolhive":"true","toolhive-basename":"foo-egress"}}}]`), nil
				case len(args) == 4 && args[0] == "delete":
					deletedNames = append(deletedNames, args[3])
					return nil, nil
				case len(args) == 4 && args[0] == "network" && args[1] == "delete":
					return nil, nil
				default:
					return nil, errors.New("unexpected command: " + joined)
				}
			}).AnyTimes()

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "foo", nil, nil, nil,
			&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, true,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not the egress proxy sidecar")
		assert.NotContains(t, deletedNames, "foo-egress")
	})
}

func TestClient_DeployWorkload_ArgumentEdgeCases(t *testing.T) {
	t.Parallel()

	captureDeployArgs := func(t *testing.T, name string) (*mocks.MockCommandRunner, *[]string) {
		t.Helper()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		var captured []string
		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", name).Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
				DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
					captured = slices.Clone(args)
					return nil, nil
				}),
		)
		return runner, &captured
	}

	t.Run("starts non-stdio transports when options are nil", func(t *testing.T) {
		t.Parallel()
		runner, args := captureDeployArgs(t, "mcp-sse")
		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "mcp-sse", nil, nil, nil,
			&permissions.Profile{}, "sse", nil, false,
		)
		require.NoError(t, err)
		assert.Equal(t, []string{"run", "-d", "--name", "mcp-sse"}, (*args)[:4])
	})

	t.Run("normalizes the none network mode to lowercase", func(t *testing.T) {
		t.Parallel()
		runner, args := captureDeployArgs(t, "mcp-none")
		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "mcp-none", nil, nil, nil,
			&permissions.Profile{Network: &permissions.NetworkPermissions{Mode: "NONE"}},
			"stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, false,
		)
		require.NoError(t, err)
		assert.Equal(t, "none", extractFlagValue(*args, "--network"))
	})

	t.Run("rejects names longer than Apple container allows", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", strings.Repeat("n", 64), nil, nil, nil,
			&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, false,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "limited to 63")
	})
}

func TestClient_DeployWorkload_IsolationRequiresDefaultGateway(t *testing.T) {
	t.Setenv("TOOLHIVE_NETWORK_PROXY", "squid")

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var deletedNetwork string
	netCreated := false
	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
	deployID := ""
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "inspect -- gw-app":
				return []byte(`[]`), nil
			case joined == "network inspect -- toolhive-gw-app-internal":
				if !netCreated {
					return []byte(`[]`), nil
				}
				return []byte(`[{"id":"toolhive-gw-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-deploy-id":"` + deployID + `","toolhive-name":"toolhive-gw-app-internal","toolhive-owner":"gw-app"}}}]`), nil
			case strings.HasPrefix(joined, "network create --internal"):
				netCreated = true
				deployID = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			case joined == "network list --format json":
				// The default network's gateway is missing, so it could not be blocked.
				return []byte(`[{"id":"default","status":{}},{"id":"toolhive-gw-app-internal","status":{"ipv4Gateway":"192.168.73.1/24"}}]`), nil
			case joined == "network delete -- toolhive-gw-app-internal":
				deletedNetwork = args[3]
				return nil, nil
			case strings.HasPrefix(joined, "delete --force -- "):
				return nil, &apple.CommandError{Stderr: "Error: container not found"}
			default:
				return nil, errors.New("unexpected command: " + joined)
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	_, err := client.DeployWorkload(
		context.Background(), "ghcr.io/example/mcp:latest", "gw-app", nil, nil, nil,
		&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, true,
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `required Apple container network "default"`)
	assert.Equal(t, "toolhive-gw-app-internal", deletedNetwork)
}

func TestClient_GetWorkloadLogs_FollowStop(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		stop    func() (context.Context, func())
		wantErr bool
	}{
		{
			name: "cancellation is a clean stop",
			stop: func() (context.Context, func()) {
				ctx, cancel := context.WithCancel(context.Background())
				return ctx, cancel
			},
		},
		{
			name: "deadline is reported",
			stop: func() (context.Context, func()) {
				ctx, cancel := context.WithDeadline(context.Background(), time.Now())
				return ctx, cancel
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)

			ctx, stop := tc.stop()
			t.Cleanup(stop)
			gomock.InOrder(
				runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
					Return([]byte(`[{"status":"running","configuration":{"id":"log-app","labels":{"toolhive":"true"}}}]`), nil),
				runner.EXPECT().RunStreaming(gomock.Any(), gomock.Any(), gomock.Any(), apple.ContainerBinary, "logs", "--follow", "--", "log-app").
					DoAndReturn(func(context.Context, io.Writer, io.Writer, string, ...string) error {
						// exec.CommandContext kills the CLI when ctx ends and
						// reports the signal, not the context error.
						stop()
						return &apple.CommandError{Command: apple.ContainerBinary, Err: errors.New("signal: killed")}
					}),
			)

			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
			logs, err := client.GetWorkloadLogs(ctx, "log-app", true, 0)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Empty(t, logs)
		})
	}
}

func TestClient_AttachToWorkload_StartupFailureDoesNotWaitOnHeldStderr(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)
	proc := mocks.NewMockAttachedProcess(ctrl)

	// A child process that keeps the stderr pipe open never delivers EOF.
	stderrReader, stderrWriter := io.Pipe()
	t.Cleanup(func() { _ = stderrWriter.Close() })

	proc.EXPECT().Stdin().Return(&stubWriteCloser{}).AnyTimes()
	proc.EXPECT().Stdout().Return(io.NopCloser(strings.NewReader(""))).AnyTimes()
	proc.EXPECT().Stderr().Return(stderrReader).AnyTimes()
	proc.EXPECT().Kill().Return(nil).Times(1)
	proc.EXPECT().Wait().Return(nil).Times(1)

	gomock.InOrder(
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
			Return([]byte(`[{"status":"created","configuration":{"id":"stdio-held","labels":{"toolhive":"true"}}}]`), nil),
		runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "stdio-held").
			Return(proc, nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "stdio-held").
			Return([]byte(`[{"status":"error","configuration":{"id":"stdio-held"}}]`), nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "5", "--", "stdio-held").Return(nil, nil),
	)

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

	done := make(chan error, 1)
	go func() {
		_, _, err := client.AttachToWorkload(context.Background(), "stdio-held")
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("AttachToWorkload hung waiting for a stderr pipe held open by a child process")
	}
}

func TestClient_DeployWorkload_RejectsToolHiveNetworkModes(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"toolhive-other-internal", "ToolHive-External", "container:other-ingress"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)
			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))

			opts := &runtime.DeployWorkloadOptions{IngressToken: "stale-token"}
			_, err := client.DeployWorkload(
				context.Background(),
				"ghcr.io/example/mcp:latest",
				"bad-net-app",
				nil,
				nil,
				map[string]string{"toolhive": "true"},
				&permissions.Profile{
					Network: &permissions.NetworkPermissions{Mode: mode},
				},
				"streamable-http",
				opts,
				false,
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "not allowed")
			assert.Empty(t, opts.IngressToken, "failed deploy must clear stale IngressToken")
		})
	}
}

func TestClient_DeployWorkload_IsolationFailsClosedWithoutInternalSubnet(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	deployID := ""
	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "no-subnet-app").Return([]byte(`[]`), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-no-subnet-app-internal").Return([]byte(`[]`), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "create", "--internal",
		"--label", "toolhive=true",
		"--label", gomock.Any(),
		"--label", "toolhive-name=toolhive-no-subnet-app-internal",
		"--label", "toolhive-owner=no-subnet-app",
		"--", "toolhive-no-subnet-app-internal",
	).DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
		deployID = extractLabelValue(args, apple.DeployIDLabel)
		return nil, nil
	})
	// Gateway IP has no CIDR suffix and ipv4Subnet is omitted, so subnet discovery must fail closed.
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
		Return([]byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1"}},{"id":"toolhive-no-subnet-app-internal","status":{"ipv4Gateway":"192.168.70.1"}}]`), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-no-subnet-app-internal").
		DoAndReturn(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte(`[{"id":"toolhive-no-subnet-app-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-deploy-id":"` + deployID + `","toolhive-name":"toolhive-no-subnet-app-internal","toolhive-owner":"no-subnet-app"}}}]`), nil
		})
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "delete", "--", "toolhive-no-subnet-app-internal").Return(nil, nil)

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	_, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"no-subnet-app",
		nil,
		nil,
		map[string]string{"toolhive": "true"},
		&permissions.Profile{},
		"stdio",
		&runtime.DeployWorkloadOptions{AttachStdio: true},
		true,
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "subnet")
}

func TestClient_DeployWorkload_DirectExplicitTargetPortWithAdditionalPublishedPorts(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	gomock.InOrder(
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "multi-port-direct").Return([]byte(`[]`), nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).Return(nil, nil),
	)

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	opts := &runtime.DeployWorkloadOptions{
		TargetPort: 8080,
		ExposedPorts: map[string]struct{}{
			"3000/tcp": {},
			"8080/tcp": {},
		},
		PortBindings: map[string][]runtime.PortBinding{
			"3000/tcp": {{HostPort: "19000"}},
			"8080/tcp": {{HostIP: "127.0.0.1", HostPort: "8080"}},
		},
	}

	hostPort, err := client.DeployWorkload(
		context.Background(), "ghcr.io/example/mcp:latest", "multi-port-direct",
		nil, nil, map[string]string{"toolhive": "true"}, &permissions.Profile{},
		"streamable-http", opts, false,
	)
	require.NoError(t, err)
	assert.Equal(t, 8080, hostPort)
}

func TestClient_DeployWorkload_IsolatedExplicitTargetPortWithAdditionalPublishedPorts(t *testing.T) {
	t.Setenv("TOOLHIVE_NETWORK_PROXY", "squid")
	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var createdDirs []string
	t.Cleanup(func() {
		for _, dir := range createdDirs {
			_ = os.RemoveAll(dir)
		}
	})
	extractConfigDir := extractProxyConfigDirLabel

	var ingressConfDir string
	mcpRan := false
	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "inspect -- multi-port-iso" && !mcpRan:
				return []byte(`[]`), nil
			case joined == "inspect -- multi-port-iso":
				return []byte(`[{"status":"running","configuration":{"id":"multi-port-iso"},"networks":[{"network":"toolhive-multi-port-iso-internal","ipv4Address":"192.168.74.3/24"}]}]`), nil
			case joined == "network inspect -- toolhive-multi-port-iso-internal":
				return []byte(`[]`), nil
			case strings.HasPrefix(joined, "network create --internal"):
				return nil, nil
			case joined == "network list --format json":
				return []byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-multi-port-iso-internal","status":{"ipv4Gateway":"192.168.74.1/24"}}]`), nil
			case strings.HasPrefix(joined, "image pull -- "):
				return nil, nil
			case joined == "inspect -- multi-port-iso-egress" && len(createdDirs) == 0:
				return []byte(`[]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "multi-port-iso-egress":
				if dir := extractConfigDir(args); dir != "" {
					createdDirs = append(createdDirs, dir)
				}
				return nil, nil
			case joined == "inspect -- multi-port-iso-egress":
				return []byte(`[{"status":"running","configuration":{"id":"multi-port-iso-egress"},"networks":[{"network":"toolhive-multi-port-iso-internal","ipv4Address":"192.168.74.2/24"}]}]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "multi-port-iso":
				mcpRan = true
				return nil, nil
			case joined == "inspect -- multi-port-iso-ingress":
				return []byte(`[]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "multi-port-iso-ingress":
				ingressConfDir = extractConfigDir(args)
				if ingressConfDir != "" {
					createdDirs = append(createdDirs, ingressConfDir)
				}
				return nil, nil
			default:
				return nil, errors.New("unexpected command: " + joined)
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

	opts := &runtime.DeployWorkloadOptions{
		TargetPort: 8080,
		ExposedPorts: map[string]struct{}{
			"3000/tcp": {},
			"8080/tcp": {},
		},
		PortBindings: map[string][]runtime.PortBinding{
			"3000/tcp": {{HostPort: "19000"}},
			"8080/tcp": {{HostIP: "127.0.0.1", HostPort: "8080"}},
		},
	}

	hostPort, err := client.DeployWorkload(
		context.Background(), "ghcr.io/example/mcp:latest", "multi-port-iso",
		nil, nil, map[string]string{"toolhive": "true"}, &permissions.Profile{},
		"streamable-http", opts, true,
	)
	require.NoError(t, err)
	assert.Greater(t, hostPort, 0)
	require.NotEmpty(t, ingressConfDir)

	confBytes, readErr := os.ReadFile(filepath.Join(ingressConfDir, apple.ProxyConfigSubdir, apple.SquidConfigFileName))
	require.NoError(t, readErr)
	assert.Contains(t, string(confBytes), "cache_peer 192.168.74.3 parent 8080 ")
	assert.NotContains(t, string(confBytes), "cache_peer 192.168.74.3 parent 3000 ")
}

//nolint:paralleltest // mutates global slog default logger
func TestDrainStderr_BoundsOversizedNewlineFreeOutput(t *testing.T) {
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// 128 KiB without a newline must drain completely while truncating logged output.
	oversized := strings.Repeat("x", 128*1024)
	done := make(chan struct{})
	apple.DrainStderr(io.NopCloser(strings.NewReader(oversized)), "noisy-app", done)
	<-done

	logged := logBuf.String()
	assert.Contains(t, logged, "truncated=true")
	assert.Less(t, len(logged), apple.MaxStderrLineBytes*2, "diagnostic log output must stay bounded")
}

func extractLabelValue(args []string, key string) string {
	prefix := key + "="
	for idx, arg := range args {
		if arg == "--label" && idx+1 < len(args) && strings.HasPrefix(args[idx+1], prefix) {
			return strings.TrimPrefix(args[idx+1], prefix)
		}
	}
	return ""
}

func TestClient_CleanupOrphanedResources(t *testing.T) {
	t.Parallel()

	t.Run("removes verified owned sidecars and network without touching any primary container", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		egressDir, err := apple.WriteProxyConfigDir(apple.SquidDirPrefix, apple.SquidConfigFileName, []byte("egress"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(egressDir) })

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-actual").Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-actual-egress").
				Return([]byte(`[{"status":"running","configuration":{"id":"foo-actual-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-owner":"foo-actual","toolhive-proxy-role":"egress","toolhive-config-dir":"`+filepath.ToSlash(egressDir)+`"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "foo-actual-egress").Return(nil, nil),
			// Colliding ordinary workload named foo-actual-ingress is left untouched without failing.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-actual-ingress").
				Return([]byte(`[{"status":"running","configuration":{"id":"foo-actual-ingress","labels":{"toolhive":"true"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-foo-actual-internal").
				Return([]byte(`[{"id":"toolhive-foo-actual-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-name":"toolhive-foo-actual-internal","toolhive-owner":"foo-actual"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "delete", "--", "toolhive-foo-actual-internal").Return(nil, nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.CleanupOrphanedResources(context.Background(), "foo", "foo-actual"))

		_, statErr := os.Stat(egressDir)
		assert.True(t, os.IsNotExist(statErr), "owned egress config dir should be deleted")
	})

	t.Run("skips sidecars and network when primary container ID is occupied by a replacement workload", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		// Replacement workload "foo-actual" now occupies foo-actual while deleting "foo";
		// no sidecar or network commands may be issued.
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-actual").
			Return([]byte(`[{"status":"running","configuration":{"id":"foo-actual","labels":{"toolhive":"true","toolhive-basename":"foo-actual","toolhive-network-isolation":"true"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.CleanupOrphanedResources(context.Background(), "foo", "foo-actual"))
	})

	t.Run("returns error when primary container for the same workload appears under lock", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "race").
			Return([]byte(`[{"status":"running","configuration":{"id":"race","labels":{"toolhive":"true","toolhive-basename":"race","toolhive-network-isolation":"true"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		err := client.CleanupOrphanedResources(context.Background(), "race", "race")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "concurrent deployment completed")
	})

	t.Run("propagates deletion error for verified owned busy sidecar", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "busy").Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "busy-egress").
				Return([]byte(`[{"status":"running","configuration":{"id":"busy-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-owner":"busy","toolhive-proxy-role":"egress"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "busy-egress").
				Return(nil, &apple.CommandError{Stderr: "Error: vm busy", Err: errors.New("exit 1")}),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "busy-ingress").Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-busy-internal").Return([]byte(`[]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		err := client.CleanupOrphanedResources(context.Background(), "busy", "busy")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "busy-egress")
	})
}

func TestClient_DeployWorkload_RejectsAuxiliaryRoleMismatch(t *testing.T) {
	t.Parallel()

	t.Run("inspector deploy refuses to replace ordinary workload named inspector", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "inspector").
			Return([]byte(`[{"status":"running","configuration":{"id":"inspector","labels":{"toolhive":"true","toolhive-transport":"stdio"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(),
			"ghcr.io/example/inspector:latest",
			"inspector",
			nil,
			nil,
			map[string]string{
				"toolhive":           "true",
				"toolhive-auxiliary": "true",
				"toolhive-transport": "inspector",
			},
			&permissions.Profile{},
			"inspector",
			&runtime.DeployWorkloadOptions{AttachStdio: false, Auxiliary: true},
			false,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "regular ToolHive workload")
	})

	t.Run("regular workload refuses to replace existing inspector auxiliary container", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "inspector").
			Return([]byte(`[{"status":"running","configuration":{"id":"inspector","labels":{"toolhive":"true","toolhive-auxiliary":"true","toolhive-transport":"inspector"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(),
			"ghcr.io/example/mcp:latest",
			"inspector",
			nil,
			nil,
			map[string]string{"toolhive": "true", "toolhive-transport": "stdio"},
			&permissions.Profile{},
			"stdio",
			&runtime.DeployWorkloadOptions{AttachStdio: true},
			false,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "auxiliary ToolHive workload")
	})

	t.Run("imported config refuses to replace existing primary belonging to a different workload basename", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		// Existing workload has canonical basename "foo-actual".
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "foo-actual").
			Return([]byte(`[{"status":"running","configuration":{"id":"foo-actual","labels":{"toolhive":"true","toolhive-basename":"foo-actual","toolhive-transport":"stdio"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(),
			"ghcr.io/example/mcp:latest",
			"foo-actual",
			nil,
			nil,
			map[string]string{
				"toolhive":           "true",
				"toolhive-basename":  "foo",
				"toolhive-transport": "stdio",
			},
			&permissions.Profile{},
			"stdio",
			&runtime.DeployWorkloadOptions{AttachStdio: true},
			false,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `belongs to workload "foo-actual"`)
		assert.Contains(t, err.Error(), `replaced by workload "foo"`)
	})
}

func TestClient_DeployWorkload_RollbackDoesNotDeleteConcurrentDeploy(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var deleted []string
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "inspect -- testserver" && len(deleted) == 0:
				// First call is pre-deploy check: absent. Subsequent call is rollback inspect.
				return []byte(`[]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "testserver":
				// Concurrent deployment won the name race.
				return nil, &apple.CommandError{Stderr: "Error: container already exists: testserver", Err: errors.New("exit 1")}
			case len(args) == 4 && args[0] == "delete" && args[1] == "--force":
				deleted = append(deleted, args[3])
				return nil, nil
			default:
				return nil, errors.New("unexpected command: " + joined)
			}
		}).Times(2)
	// Rollback inspects testserver and sees a different deployment's deploy ID.
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "testserver").
		Return([]byte(`[{"status":"running","configuration":{"id":"testserver","labels":{"toolhive":"true","toolhive-deploy-id":"other-deploy-id"}}}]`), nil)

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	_, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"testserver",
		nil,
		nil,
		map[string]string{"toolhive": "true"},
		&permissions.Profile{},
		"streamable-http",
		&runtime.DeployWorkloadOptions{AttachStdio: false},
		false,
	)
	require.Error(t, err)
	assert.Empty(t, deleted, "losing deployment rollback must not delete another deployment's container")
}

func TestClient_DeployWorkload_NormalizesAndValidatesLabels(t *testing.T) {
	t.Parallel()

	t.Run("normalizes missing ownership labels on from-config deploy", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		var createArgs []string
		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bare-app").Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
				DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
					createArgs = slices.Clone(args)
					return nil, nil
				}),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		_, err := client.DeployWorkload(
			context.Background(),
			"ghcr.io/example/mcp:latest",
			"bare-app",
			nil,
			nil,
			nil, // missing container_labels
			&permissions.Profile{},
			"stdio",
			&runtime.DeployWorkloadOptions{AttachStdio: true},
			false,
		)
		require.NoError(t, err)
		assert.Equal(t, "true", extractLabelValue(createArgs, "toolhive"))
		assert.Equal(t, "bare-app", extractLabelValue(createArgs, "toolhive-name"))
		assert.Equal(t, "bare-app", extractLabelValue(createArgs, "toolhive-basename"))
		assert.Equal(t, "stdio", extractLabelValue(createArgs, "toolhive-transport"))
		assert.NotEmpty(t, extractLabelValue(createArgs, apple.DeployIDLabel))
	})

	t.Run("rejects reserved internal sidecar, auxiliary, and deployment labels", func(t *testing.T) {
		t.Parallel()
		for _, reserved := range []string{
			"toolhive-auxiliary",
			"toolhive-auxiliary-workload",
			apple.ProxyOwnerLabel,
			apple.ProxyRoleLabel,
			apple.ProxyConfigDirLabel,
			apple.DeployIDLabel,
		} {
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)
			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))

			_, err := client.DeployWorkload(
				context.Background(),
				"ghcr.io/example/mcp:latest",
				"bad-label-app",
				nil,
				nil,
				map[string]string{reserved: "true"},
				&permissions.Profile{},
				"stdio",
				&runtime.DeployWorkloadOptions{AttachStdio: true},
				false,
			)
			require.Error(t, err, "reserved label %q must be rejected", reserved)
			assert.Contains(t, err.Error(), reserved)
		}
	})
}

func TestClient_DeployWorkload_ConcurrentIsolatedDoesNotDeleteWinnerEgress(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var (
		mu              sync.Mutex
		winnerCreated   bool
		deletedTargets  []string
		ownNetworkIDSet string
	)

	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.0\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).DoAndReturn(
		func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			mu.Lock()
			defer mu.Unlock()

			switch {
			case joined == "inspect -- race":
				if winnerCreated {
					return []byte(`[{"status":"running","configuration":{"id":"race","labels":{"toolhive":"true","toolhive-deploy-id":"deploy-winner"}}}]`), nil
				}
				return []byte(`[]`), nil
			case joined == "network inspect -- toolhive-race-internal":
				if ownNetworkIDSet != "" {
					return []byte(`[{"id":"toolhive-race-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-deploy-id":"` + ownNetworkIDSet + `","toolhive-name":"toolhive-race-internal","toolhive-owner":"race"}}}]`), nil
				}
				return []byte(`[]`), nil
			case strings.HasPrefix(joined, "network create --internal"):
				ownNetworkIDSet = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			case joined == "network list --format json":
				return []byte(`[
					{"id":"default","status":{"ipv4Gateway":"192.168.64.1","ipv4Subnet":"192.168.64.0/24"}},
					{"id":"toolhive-race-internal","status":{"ipv4Gateway":"192.168.72.1","ipv4Subnet":"192.168.72.0/24"}}
				]`), nil
			case strings.HasPrefix(joined, "image pull "):
				// Simulate a concurrent Deployment B winning while A pulls the proxy image.
				winnerCreated = true
				return nil, nil
			case joined == "inspect -- race-egress":
				return []byte(`[{"status":"running","configuration":{"id":"race-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-deploy-id":"deploy-winner","toolhive-owner":"race","toolhive-proxy-role":"egress"}}}]`), nil
			case len(args) >= 3 && args[0] == "delete" && args[1] == "--force":
				deletedTargets = append(deletedTargets, args[len(args)-1])
				return nil, nil
			case joined == "network delete -- toolhive-race-internal":
				return nil, nil
			default:
				t.Fatalf("unexpected command: %s", joined)
				return nil, nil
			}
		},
	).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetDeployLockDirForTest(client, t.TempDir())
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

	_, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"race",
		nil,
		nil,
		map[string]string{"toolhive": "true", "toolhive-basename": "race"},
		&permissions.Profile{},
		"stdio",
		&runtime.DeployWorkloadOptions{AttachStdio: true},
		true,
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "belongs to a different deployment")
	assert.NotContains(t, deletedTargets, "race-egress", "losing deployment must never delete the winning deployment's egress sidecar")
	assert.NotContains(t, deletedTargets, "race", "losing deployment must never delete the winning deployment's primary container")
}

func TestClient_DeployWorkload_SerializesSameNameDeploys(t *testing.T) {
	t.Parallel()

	lockDir := t.TempDir()
	var active atomic.Int32
	var maxActive atomic.Int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var firstOnce sync.Once

	newStubClient := func() *apple.Client {
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).DoAndReturn(
			func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) >= 3 && args[0] == "inspect" {
					cur := active.Add(1)
					for {
						prev := maxActive.Load()
						if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
							break
						}
					}
					firstOnce.Do(func() {
						close(firstEntered)
						<-releaseFirst
					})
					return []byte(`[]`), nil
				}
				if len(args) > 0 && args[0] == "create" {
					active.Add(-1)
					return nil, nil
				}
				return nil, nil
			},
		).AnyTimes()
		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, lockDir)
		return client
	}

	clientA := newStubClient()
	clientB := newStubClient()

	errCh := make(chan error, 2)
	go func() {
		_, err := clientA.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "serial-app",
			nil, nil, map[string]string{"toolhive": "true", "toolhive-basename": "serial-app"},
			&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, false,
		)
		errCh <- err
	}()

	<-firstEntered

	secondDone := make(chan error, 1)
	go func() {
		_, err := clientB.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "serial-app",
			nil, nil, map[string]string{"toolhive": "true", "toolhive-basename": "serial-app"},
			&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, false,
		)
		secondDone <- err
	}()

	// Give B a brief window to attempt acquiring the lock; it must remain blocked
	// while A holds it.
	select {
	case err := <-secondDone:
		t.Fatalf("second same-name deployment completed while first still held lock (err=%v)", err)
	case <-time.After(75 * time.Millisecond):
	}

	close(releaseFirst)
	require.NoError(t, <-errCh)
	require.NoError(t, <-secondDone)
	assert.Equal(t, int32(1), maxActive.Load(), "same-name deployments must never overlap")
}

func TestClient_CleanupOrphanedResources_BlocksBehindActiveDeploy(t *testing.T) {
	t.Parallel()

	lockDir := t.TempDir()
	egressStarted := make(chan struct{})
	releaseDeploy := make(chan struct{})

	var (
		mu             sync.Mutex
		primaryCreated bool
		deletedTargets []string
	)

	ctrl := gomock.NewController(t)
	deployRunner := mocks.NewMockCommandRunner(ctrl)
	deployRunner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.0\n"), nil)
	deployRunner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).DoAndReturn(
		func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "inspect -- race-orphan":
				return []byte(`[]`), nil
			case joined == "network inspect -- toolhive-race-orphan-internal":
				return []byte(`[]`), nil
			case strings.HasPrefix(joined, "network create --internal"):
				return nil, nil
			case joined == "network list --format json":
				return []byte(`[
					{"id":"default","status":{"ipv4Gateway":"192.168.64.1","ipv4Subnet":"192.168.64.0/24"}},
					{"id":"toolhive-race-orphan-internal","status":{"ipv4Gateway":"192.168.73.1","ipv4Subnet":"192.168.73.0/24"}}
				]`), nil
			case strings.HasPrefix(joined, "image pull "):
				return nil, nil
			case joined == "inspect -- race-orphan-egress":
				mu.Lock()
				defer mu.Unlock()
				if len(deletedTargets) == 0 && !primaryCreated {
					// First inspect before egress run returns absent; second inspect after run returns IP.
					select {
					case <-egressStarted:
						return []byte(`[{"status":"running","configuration":{"id":"race-orphan-egress"},"networks":[{"network":"toolhive-race-orphan-internal","ipv4Address":"192.168.73.2/24"}]}]`), nil
					default:
						return []byte(`[]`), nil
					}
				}
				return []byte(`[{"status":"running","configuration":{"id":"race-orphan-egress"},"networks":[{"network":"toolhive-race-orphan-internal","ipv4Address":"192.168.73.2/24"}]}]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "race-orphan-egress":
				close(egressStarted)
				<-releaseDeploy
				return nil, nil
			case len(args) > 0 && args[0] == "create":
				mu.Lock()
				primaryCreated = true
				mu.Unlock()
				return nil, nil
			default:
				t.Fatalf("unexpected deploy command: %s", joined)
				return nil, nil
			}
		},
	).AnyTimes()

	cleanupRunner := mocks.NewMockCommandRunner(ctrl)
	cleanupRunner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).DoAndReturn(
		func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case joined == "inspect -- race-orphan":
				if primaryCreated {
					return []byte(`[{"status":"running","configuration":{"id":"race-orphan","labels":{"toolhive":"true","toolhive-basename":"race-orphan","toolhive-network-isolation":"true"}}}]`), nil
				}
				return []byte(`[]`), nil
			case len(args) >= 3 && args[0] == "delete":
				deletedTargets = append(deletedTargets, args[len(args)-1])
				return nil, nil
			default:
				t.Fatalf("unexpected cleanup command while deploy in flight: %s", joined)
				return nil, nil
			}
		},
	).AnyTimes()

	deployClient := apple.NewClientWithDependencies(deployRunner, apple.NewImageManagerWithRunner(deployRunner))
	apple.SetDeployLockDirForTest(deployClient, lockDir)
	apple.SetPollConfigForTest(deployClient, 5*time.Millisecond, 500*time.Millisecond)

	cleanupClient := apple.NewClientWithDependencies(cleanupRunner, apple.NewImageManagerWithRunner(cleanupRunner))
	apple.SetDeployLockDirForTest(cleanupClient, lockDir)

	deployDone := make(chan error, 1)
	go func() {
		_, err := deployClient.DeployWorkload(
			context.Background(), "ghcr.io/example/mcp:latest", "race-orphan",
			nil, nil, map[string]string{"toolhive": "true", "toolhive-basename": "race-orphan"},
			&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, true,
		)
		deployDone <- err
	}()

	<-egressStarted

	cleanupDone := make(chan error, 1)
	go func() {
		cleanupDone <- cleanupClient.CleanupOrphanedResources(context.Background(), "race-orphan", "race-orphan")
	}()

	// Orphan cleanup must block while the deployment holds the per-workload lock.
	select {
	case err := <-cleanupDone:
		t.Fatalf("orphan cleanup returned while deployment held lock (err=%v)", err)
	case <-time.After(75 * time.Millisecond):
	}

	close(releaseDeploy)
	require.NoError(t, <-deployDone)
	cleanupErr := <-cleanupDone
	require.Error(t, cleanupErr)
	assert.Contains(t, cleanupErr.Error(), "concurrent deployment completed")
	assert.Empty(t, deletedTargets, "orphan cleanup must not delete sidecars or network of an active deployment")
}

func TestClient_LockHandoff_ExactIDAndCancellationSafety(t *testing.T) {
	t.Parallel()

	t.Run("RemoveWorkload and StopWorkload do not jump to a different workload sharing the resolved ID as basename", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		// Two existing workloads: basename "foo" -> container ID "bar",
		// and basename "bar" -> container ID "baz".
		listJSON := `[
			{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo","toolhive-network-isolation":"false"}}},
			{"status":"running","configuration":{"id":"baz","labels":{"toolhive":"true","toolhive-basename":"bar","toolhive-network-isolation":"false"}}}
		]`
		barInspectJSON := `[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo","toolhive-network-isolation":"false"}}}]`

		gomock.InOrder(
			// StopWorkload("foo") must resolve "bar", re-inspect exact ID "bar", and stop "bar" (never "baz").
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").Return([]byte(listJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").Return([]byte(barInspectJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "30", "--", "bar").Return(nil, nil),
			// RemoveWorkload("foo") must resolve "bar", re-inspect exact ID "bar", and delete "bar" (never "baz").
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").Return([]byte(listJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").Return([]byte(barInspectJSON), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "bar").Return(nil, nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.StopWorkload(context.Background(), "foo"))
		require.NoError(t, client.RemoveWorkload(context.Background(), "foo"))
	})

	t.Run("cancelling second lock acquisition returns error without panicking", func(t *testing.T) {
		t.Parallel()
		lockDir := t.TempDir()
		barLockHeld := make(chan struct{})
		releaseBarLock := make(chan struct{})

		ctrl := gomock.NewController(t)
		holderRunner := mocks.NewMockCommandRunner(ctrl)
		holderRunner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).DoAndReturn(
			func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) >= 3 && args[0] == "inspect" && args[2] == "bar" {
					close(barLockHeld)
					<-releaseBarLock
					return []byte(`[]`), nil
				}
				return nil, nil
			},
		).Times(2)

		holderClient := apple.NewClientWithDependencies(holderRunner, apple.NewImageManagerWithRunner(holderRunner))
		apple.SetDeployLockDirForTest(holderClient, lockDir)

		deployDone := make(chan error, 1)
		go func() {
			var err error
			defer func() { deployDone <- err }()
			_, err = holderClient.DeployWorkload(
				context.Background(), "ghcr.io/example/mcp:latest", "bar",
				nil, nil, map[string]string{"toolhive": "true", "toolhive-basename": "foo"},
				&permissions.Profile{}, "stdio", &runtime.DeployWorkloadOptions{AttachStdio: true}, false,
			)
		}()
		<-barLockHeld

		listJSON := `[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`
		callerRunner := mocks.NewMockCommandRunner(ctrl)
		callerRunner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").Return([]byte(listJSON), nil).Times(2)
		callerClient := apple.NewClientWithDependencies(callerRunner, apple.NewImageManagerWithRunner(callerRunner))
		apple.SetDeployLockDirForTest(callerClient, lockDir)

		rmCtx, rmCancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer rmCancel()
		rmErr := callerClient.RemoveWorkload(rmCtx, "foo")
		require.Error(t, rmErr)
		assert.ErrorIs(t, rmErr, context.DeadlineExceeded)

		stopCtx, stopCancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer stopCancel()
		stopErr := callerClient.StopWorkload(stopCtx, "foo")
		require.Error(t, stopErr)
		assert.ErrorIs(t, stopErr, context.DeadlineExceeded)

		close(releaseBarLock)
		require.NoError(t, <-deployDone)
	})
}

func TestClient_DeployWorkload_RecoversExternallyDeletedIsolatedHTTPPrimaryRepeatedly(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var (
		mu             sync.Mutex
		netDeployID    = "old-dead-deploy"
		egressDeployID = "old-dead-deploy"
		ingressDeploy  = "old-dead-deploy"
		primaryPresent bool
		primaryDeploy  string
	)

	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.0\n"), nil).Times(2)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).DoAndReturn(
		func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case joined == "inspect -- recover-http":
				if !primaryPresent {
					return []byte(`[]`), nil
				}
				return []byte(`[{"status":"running","configuration":{"id":"recover-http","labels":{"toolhive":"true","toolhive-deploy-id":"` + primaryDeploy + `"}},"networks":[{"network":"toolhive-recover-http-internal","ipv4Address":"192.168.74.3/24"}]}]`), nil
			case joined == "network inspect -- toolhive-recover-http-internal":
				if netDeployID == "" {
					return []byte(`[]`), nil
				}
				return []byte(`[{"id":"toolhive-recover-http-internal","config":{"mode":"hostOnly","labels":{"toolhive":"true","toolhive-deploy-id":"` + netDeployID + `","toolhive-name":"toolhive-recover-http-internal","toolhive-owner":"recover-http"}}}]`), nil
			case joined == "network delete -- toolhive-recover-http-internal":
				netDeployID = ""
				return nil, nil
			case strings.HasPrefix(joined, "network create --internal"):
				netDeployID = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			case joined == "network list --format json":
				return []byte(`[
					{"id":"default","status":{"ipv4Gateway":"192.168.64.1","ipv4Subnet":"192.168.64.0/24"}},
					{"id":"toolhive-recover-http-internal","status":{"ipv4Gateway":"192.168.74.1","ipv4Subnet":"192.168.74.0/24"}}
				]`), nil
			case strings.HasPrefix(joined, "image pull "):
				return nil, nil
			case joined == "inspect -- recover-http-egress":
				if egressDeployID == "" {
					return []byte(`[]`), nil
				}
				return []byte(`[{"status":"running","configuration":{"id":"recover-http-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-deploy-id":"` + egressDeployID + `","toolhive-owner":"recover-http","toolhive-proxy-role":"egress"}},"networks":[{"network":"toolhive-recover-http-internal","ipv4Address":"192.168.74.2/24"}]}]`), nil
			case joined == "delete --force -- recover-http-egress":
				egressDeployID = ""
				return nil, nil
			case len(args) > 3 && args[0] == "run" && args[3] == "recover-http-egress":
				egressDeployID = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			case joined == "inspect -- recover-http-ingress":
				if ingressDeploy == "" {
					return []byte(`[]`), nil
				}
				return []byte(`[{"status":"running","configuration":{"id":"recover-http-ingress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-deploy-id":"` + ingressDeploy + `","toolhive-owner":"recover-http","toolhive-proxy-role":"ingress"}}}]`), nil
			case joined == "delete --force -- recover-http-ingress":
				ingressDeploy = ""
				return nil, nil
			case len(args) > 3 && args[0] == "run" && args[3] == "recover-http-ingress":
				ingressDeploy = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			case len(args) > 3 && args[0] == "run" && args[3] == "recover-http":
				primaryPresent = true
				primaryDeploy = extractLabelValue(args, apple.DeployIDLabel)
				return nil, nil
			default:
				t.Fatalf("unexpected command: %s", joined)
				return nil, nil
			}
		},
	).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetDeployLockDirForTest(client, t.TempDir())
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

	// First recovery after external primary deletion (both sidecars and network orphaned).
	port1, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"recover-http",
		nil,
		nil,
		map[string]string{"toolhive": "true", "toolhive-basename": "recover-http"},
		&permissions.Profile{},
		"streamable-http",
		&runtime.DeployWorkloadOptions{TargetPort: 8080, ExposedPorts: map[string]struct{}{"8080/tcp": {}}},
		true,
	)
	require.NoError(t, err)
	assert.Greater(t, port1, 0)
	firstDeployID := primaryDeploy
	require.NotEmpty(t, firstDeployID)
	assert.NotEqual(t, "old-dead-deploy", firstDeployID)
	assert.Equal(t, firstDeployID, netDeployID, "recreated internal network must carry the new deploy ID")
	assert.Equal(t, firstDeployID, egressDeployID, "recreated egress sidecar must carry the new deploy ID")
	assert.Equal(t, firstDeployID, ingressDeploy, "recreated ingress sidecar must carry the new deploy ID")

	// Simulate a second external primary deletion and verify repeated recovery succeeds cleanly.
	mu.Lock()
	primaryPresent = false
	primaryDeploy = ""
	mu.Unlock()

	port2, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"recover-http",
		nil,
		nil,
		map[string]string{"toolhive": "true", "toolhive-basename": "recover-http"},
		&permissions.Profile{},
		"streamable-http",
		&runtime.DeployWorkloadOptions{TargetPort: 8080, ExposedPorts: map[string]struct{}{"8080/tcp": {}}},
		true,
	)
	require.NoError(t, err)
	assert.Greater(t, port2, 0)
	assert.NotEqual(t, firstDeployID, primaryDeploy)
	assert.Equal(t, primaryDeploy, netDeployID)
	assert.Equal(t, primaryDeploy, egressDeployID)
	assert.Equal(t, primaryDeploy, ingressDeploy)
}

func TestClient_ContainerIDMutator_TargetsExactContainerWithoutBasenameReResolution(t *testing.T) {
	t.Parallel()

	t.Run("StopContainerByID stops bar directly even when bar is also another workload basename", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		gomock.InOrder(
			// Direct inspect by exact ID "bar" (never calls ls --all for basename re-resolution).
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "30", "--", "bar").
				Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar-egress").
				Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar-ingress").
				Return([]byte(`[]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.StopContainerByID(context.Background(), "bar", "foo"))
	})

	t.Run("StopContainerByID skips stopping when container basename no longer matches expectedBaseName", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
			Return([]byte(`[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"other"}}}]`), nil)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.StopContainerByID(context.Background(), "bar", "foo"))
	})

	t.Run("RemoveContainerByID removes bar directly and skips mismatched basename", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		gomock.InOrder(
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "delete", "--force", "--", "bar").
				Return(nil, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar-egress").
				Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar-ingress").
				Return([]byte(`[]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-bar-internal").
				Return([]byte(`[]`), nil),
			// Second call: bar now belongs to "other" -> must not delete.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"other"}}}]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		require.NoError(t, client.RemoveContainerByID(context.Background(), "bar", "foo"))
		require.NoError(t, client.RemoveContainerByID(context.Background(), "bar", "foo"))
	})

	t.Run("AttachToContainerByID, IsContainerRunningByID, GetContainerInfoByID, GetContainerLogsByID target exact ID only", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		proc := mocks.NewMockAttachedProcess(ctrl)
		stdinStub := &stubWriteCloser{}
		proc.EXPECT().Stdin().Return(stdinStub).AnyTimes()
		proc.EXPECT().Stdout().Return(io.NopCloser(strings.NewReader(""))).AnyTimes()
		proc.EXPECT().Stderr().Return(io.NopCloser(strings.NewReader(""))).Times(1)
		proc.EXPECT().Wait().Return(nil).Times(1)

		gomock.InOrder(
			// AttachToContainerByID("bar", "foo") inspects "bar" directly (no ls --all) and starts "bar".
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"stopped","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
			runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "bar").
				Return(proc, nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
			// IsContainerRunningByID("bar", "foo") inspects "bar" directly.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
			// GetContainerInfoByID("bar", "foo") inspects "bar" directly.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
			// GetContainerLogsByID("bar", "foo") inspects "bar" directly and reads logs from "bar".
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "logs", "-n", "10", "--", "bar").
				Return([]byte("bar-log-line\n"), nil),
			// Mismatched expectedBaseName ("bar" belongs to "foo", caller expects "other") returns ErrWorkloadNotFound.
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "bar").
				Return([]byte(`[{"status":"running","configuration":{"id":"bar","labels":{"toolhive":"true","toolhive-basename":"foo"}}}]`), nil),
		)

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)

		stdin, stdout, err := client.AttachToContainerByID(context.Background(), "bar", "foo")
		require.NoError(t, err)
		require.NoError(t, stdin.Close())
		require.NoError(t, stdout.Close())

		running, err := client.IsContainerRunningByID(context.Background(), "bar", "foo")
		require.NoError(t, err)
		assert.True(t, running)

		info, err := client.GetContainerInfoByID(context.Background(), "bar", "foo")
		require.NoError(t, err)
		assert.Equal(t, "bar", info.Name)

		logs, err := client.GetContainerLogsByID(context.Background(), "bar", "foo", false, 10)
		require.NoError(t, err)
		assert.Equal(t, "bar-log-line\n", logs)

		_, err = client.GetContainerInfoByID(context.Background(), "bar", "other")
		require.ErrorIs(t, err, runtime.ErrWorkloadNotFound)
	})
}

func extractProxyConfigDirLabel(args []string) string {
	for idx, arg := range args {
		if arg == "--label" && idx+1 < len(args) && strings.HasPrefix(args[idx+1], apple.ProxyConfigDirLabel+"=") {
			return strings.TrimPrefix(args[idx+1], apple.ProxyConfigDirLabel+"=")
		}
	}
	return ""
}

func TestDeployWorkload_HostInterfaceAddrsProtected(t *testing.T) {
	t.Parallel()

	lanIP := netip.MustParseAddr("192.168.1.42")
	vpnIP := netip.MustParseAddr("10.99.0.7")
	globalV6 := netip.MustParseAddr("2001:db8::42")

	for _, allowGateway := range []bool{false, true} {
		t.Run("allow_docker_gateway="+strings.ToLower(strings.TrimSpace(map[bool]string{false: "false", true: "true"}[allowGateway])), func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)

			var egressConfigDir string
			t.Cleanup(func() {
				if egressConfigDir != "" {
					_ = os.RemoveAll(egressConfigDir)
				}
			})

			runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "host-guard").Return([]byte(`[]`), nil)
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-host-guard-internal").
				Return(nil, &apple.CommandError{Stderr: "Error: network not found"})
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "create", "--internal",
				"--label", gomock.Any(), "--label", gomock.Any(), "--label", gomock.Any(), "--label", gomock.Any(), "--", "toolhive-host-guard-internal").
				Return(nil, nil)
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
				Return([]byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24","ipv6Gateway":"fd00:64::1/64"}},{"id":"toolhive-host-guard-internal","status":{"ipv4Gateway":"192.168.70.1/24"}}]`), nil)
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "image", "pull", "--", gomock.Any()).Return(nil, nil)
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "host-guard-egress").Return([]byte(`[]`), nil)
			runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
				DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
					switch {
					case len(args) > 3 && args[0] == "run" && args[3] == "host-guard-egress":
						egressConfigDir = extractProxyConfigDirLabel(args)
						return nil, nil
					case len(args) == 3 && args[0] == "inspect" && args[2] == "host-guard-egress":
						return []byte(`[{"status":"running","configuration":{"id":"host-guard-egress"},"networks":[{"network":"toolhive-host-guard-internal","ipv4Address":"192.168.70.2/24"}]}]`), nil
					case len(args) > 3 && args[0] == "create" && args[3] == "host-guard":
						return nil, nil
					default:
						return nil, errors.New("unexpected command: " + strings.Join(args, " "))
					}
				}).AnyTimes()

			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
			apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)
			apple.SetDeployLockDirForTest(client, t.TempDir())
			apple.SetHostInterfaceAddrsForTest(client, func() ([]netip.Addr, error) {
				return []netip.Addr{lanIP, vpnIP, globalV6, netip.MustParseAddr("192.168.64.1")}, nil
			})

			opts := &runtime.DeployWorkloadOptions{
				AttachStdio:        true,
				AllowDockerGateway: allowGateway,
			}
			_, err := client.DeployWorkload(
				context.Background(),
				"ghcr.io/example/mcp:latest",
				"host-guard",
				nil,
				nil,
				map[string]string{"toolhive": "true"},
				&permissions.Profile{
					Network: &permissions.NetworkPermissions{
						Outbound: &permissions.OutboundNetworkPermissions{
							InsecureAllowAll: true,
						},
					},
				},
				"stdio",
				opts,
				true,
			)
			require.NoError(t, err)
			require.NotEmpty(t, egressConfigDir)

			confBytes, readErr := os.ReadFile(filepath.Join(egressConfigDir, apple.ProxyConfigSubdir, apple.SquidConfigFileName))
			require.NoError(t, readErr)
			conf := string(confBytes)

			// vmnet gateways (IPv4 and IPv6) are always in the gateway ACL.
			assert.Contains(t, conf, "192.168.64.1")
			assert.Contains(t, conf, "192.168.70.1")
			assert.Contains(t, conf, "fd00:64::1")

			if !allowGateway {
				assert.Contains(t, conf, "http_access deny docker_gateway_ip")
				assert.Contains(t, conf, lanIP.String())
				assert.Contains(t, conf, vpnIP.String())
				assert.Contains(t, conf, globalV6.String())
			} else {
				// With --allow-docker-gateway, host LAN/VPN addresses must NOT be
				// added to the gateway allow-any-port ACL.
				assert.Contains(t, conf, "http_access allow docker_gateway_ip")
				assert.NotContains(t, conf, lanIP.String())
				assert.NotContains(t, conf, vpnIP.String())
				assert.NotContains(t, conf, globalV6.String())
			}
		})
	}

	t.Run("fails closed when host interface discovery returns an error", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := mocks.NewMockCommandRunner(ctrl)

		runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "host-err").Return([]byte(`[]`), nil)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-host-err-internal").
			Return(nil, &apple.CommandError{Stderr: "Error: network not found"})
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "create", "--internal",
			"--label", gomock.Any(), "--label", gomock.Any(), "--label", gomock.Any(), "--label", gomock.Any(), "--", "toolhive-host-err-internal").
			Return(nil, nil)
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
			Return([]byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-host-err-internal","status":{"ipv4Gateway":"192.168.70.1/24"}}]`), nil)
		// Rollback inspects and cleans up the internal network.
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-host-err-internal").
			Return([]byte(`[]`), nil).AnyTimes()

		client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
		apple.SetDeployLockDirForTest(client, t.TempDir())
		apple.SetHostInterfaceAddrsForTest(client, func() ([]netip.Addr, error) {
			return nil, errors.New("netlink unavailable")
		})

		_, err := client.DeployWorkload(
			context.Background(),
			"ghcr.io/example/mcp:latest",
			"host-err",
			nil,
			nil,
			map[string]string{"toolhive": "true"},
			&permissions.Profile{},
			"stdio",
			&runtime.DeployWorkloadOptions{AttachStdio: true},
			true,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "host interface addresses")
	})
}

func TestClient_DeployWorkload_RejectsSwiftNewlinesAndNULInEnv(t *testing.T) {
	t.Parallel()

	forbidden := []struct {
		name string
		ch   string
	}{
		{name: "LF", ch: "\n"},
		{name: "VT", ch: "\v"},
		{name: "FF", ch: "\f"},
		{name: "CR", ch: "\r"},
		{name: "NUL", ch: "\x00"},
		{name: "NEL_U0085", ch: "\u0085"},
		{name: "LS_U2028", ch: "\u2028"},
		{name: "PS_U2029", ch: "\u2029"},
	}

	for _, tc := range forbidden {
		t.Run("value_"+tc.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)
			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
			apple.SetDeployLockDirForTest(client, t.TempDir())

			secretVal := "super-secret-value" + tc.ch + "AWS_SECRET_ACCESS_KEY"
			_, err := client.DeployWorkload(
				context.Background(),
				"ghcr.io/example/mcp:latest",
				"env-val-"+strings.ToLower(tc.name),
				nil,
				map[string]string{"GREETING": secretVal},
				map[string]string{"toolhive": "true"},
				&permissions.Profile{},
				"stdio",
				&runtime.DeployWorkloadOptions{AttachStdio: true},
				false,
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "GREETING")
			assert.NotContains(t, err.Error(), "super-secret-value", "secret value must never be echoed in error")
			assert.NotContains(t, err.Error(), "AWS_SECRET_ACCESS_KEY", "injected token must never be echoed in error")
		})

		t.Run("key_"+tc.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			runner := mocks.NewMockCommandRunner(ctrl)
			client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
			apple.SetDeployLockDirForTest(client, t.TempDir())

			_, err := client.DeployWorkload(
				context.Background(),
				"ghcr.io/example/mcp:latest",
				"env-key-"+strings.ToLower(tc.name),
				nil,
				map[string]string{"BAD" + tc.ch + "KEY": "val"},
				map[string]string{"toolhive": "true"},
				&permissions.Profile{},
				"stdio",
				&runtime.DeployWorkloadOptions{AttachStdio: true},
				false,
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid environment variable name")
		})
	}
}

func TestClient_DeployWorkload_TmpfsOptionsByCLIVersion(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	var (
		mcpArgs     []string
		ingressArgs []string
		createdDirs []string
	)
	t.Cleanup(func() {
		for _, dir := range createdDirs {
			_ = os.RemoveAll(dir)
		}
	})

	runner.EXPECT().Run(gomock.Any(), apple.SwVersBinary, "-productVersion").Return([]byte("26.1\n"), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "v17-app").Return([]byte(`[]`), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "inspect", "--", "toolhive-v17-app-internal").
		Return(nil, &apple.CommandError{Stderr: "Error: network not found"})
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "create", "--internal",
		"--label", gomock.Any(), "--label", gomock.Any(), "--label", gomock.Any(), "--label", gomock.Any(), "--", "toolhive-v17-app-internal").
		Return(nil, nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "network", "list", "--format", "json").
		Return([]byte(`[{"id":"default","status":{"ipv4Gateway":"192.168.64.1/24"}},{"id":"toolhive-v17-app-internal","status":{"ipv4Gateway":"192.168.70.1/24"}}]`), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "image", "pull", "--", gomock.Any()).Return(nil, nil).Times(2)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "v17-app-egress").Return([]byte(`[]`), nil)
	runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			switch {
			case len(args) > 3 && args[0] == "run" && args[3] == "v17-app-egress":
				if dir := extractProxyConfigDirLabel(args); dir != "" {
					createdDirs = append(createdDirs, dir)
				}
				return nil, nil
			case len(args) == 3 && args[0] == "inspect" && args[2] == "v17-app-egress":
				return []byte(`[{"status":"running","configuration":{"id":"v17-app-egress"},"networks":[{"network":"toolhive-v17-app-internal","ipv4Address":"192.168.70.2/24"}]}]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "v17-app":
				mcpArgs = slices.Clone(args)
				return nil, nil
			case len(args) == 3 && args[0] == "inspect" && args[2] == "v17-app":
				return []byte(`[{"status":"running","configuration":{"id":"v17-app"},"networks":[{"network":"toolhive-v17-app-internal","ipv4Address":"192.168.70.3/24"}]}]`), nil
			case len(args) == 3 && args[0] == "inspect" && args[2] == "v17-app-ingress":
				return []byte(`[]`), nil
			case len(args) > 3 && args[0] == "run" && args[3] == "v17-app-ingress":
				ingressArgs = slices.Clone(args)
				if dir := extractProxyConfigDirLabel(args); dir != "" {
					createdDirs = append(createdDirs, dir)
				}
				return nil, nil
			default:
				return nil, errors.New("unexpected command: " + strings.Join(args, " "))
			}
		}).AnyTimes()

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetPollConfigForTest(client, 5*time.Millisecond, 500*time.Millisecond)
	apple.SetDeployLockDirForTest(client, t.TempDir())
	apple.SetCLIVersionForTest(client, 1, 7, 1)
	apple.SetHostInterfaceAddrsForTest(client, func() ([]netip.Addr, error) { return nil, nil })

	opts := &runtime.DeployWorkloadOptions{
		AttachStdio:    false,
		ReadOnlyRootfs: true,
		ExposedPorts:   map[string]struct{}{"8080/tcp": {}},
	}
	_, err := client.DeployWorkload(
		context.Background(),
		"ghcr.io/example/mcp:latest",
		"v17-app",
		nil,
		nil,
		map[string]string{"toolhive": "true"},
		&permissions.Profile{},
		"streamable-http",
		opts,
		true,
	)
	require.NoError(t, err)
	assert.Contains(t, mcpArgs, "/tmp:rw,nosuid,nodev,noexec,size=64m")
	assert.Contains(t, mcpArgs, "/var/tmp:rw,nosuid,nodev,noexec,size=64m")
	assert.Contains(t, mcpArgs, "/run:rw,nosuid,nodev,noexec,size=64m")
	assert.Contains(t, ingressArgs, "/usr/share/squid/errors/templates:ro,size=16k")
}

func TestClient_StopWorkload_StopsSidecarsWithBoundedContextOnPrimaryFailure(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	stopCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var sidecarStopCtxErr error
	gomock.InOrder(
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
			Return([]byte(`[{"status":"running","configuration":{"id":"iso-stop","labels":{"toolhive":"true","toolhive-network-isolated":"true"}}}]`), nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "30", "--", "iso-stop").
			DoAndReturn(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				cancel()
				return nil, context.DeadlineExceeded
			}),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "iso-stop-egress").
			DoAndReturn(func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
				sidecarStopCtxErr = ctx.Err()
				return []byte(`[{"status":"running","configuration":{"id":"iso-stop-egress","labels":{"toolhive":"true","toolhive-auxiliary-workload":"true","toolhive-owner":"iso-stop","toolhive-proxy-role":"egress"}}}]`), nil
			}),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "5", "--", "iso-stop-egress").
			Return(nil, nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "iso-stop-ingress").
			Return([]byte(`[]`), nil),
	)

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetDeployLockDirForTest(client, t.TempDir())

	err := client.StopWorkload(stopCtx, "iso-stop")
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NoError(t, sidecarStopCtxErr, "sidecar stop must run with a fresh bounded context even when caller ctx is canceled")
}

type earlyExitAttachedProcess struct {
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	stderr  io.ReadCloser
	done    chan struct{}
	waitErr error
}

func (p *earlyExitAttachedProcess) Stdin() io.WriteCloser { return p.stdin }
func (p *earlyExitAttachedProcess) Stdout() io.ReadCloser { return p.stdout }
func (p *earlyExitAttachedProcess) Stderr() io.ReadCloser { return p.stderr }
func (p *earlyExitAttachedProcess) Done() <-chan struct{} { return p.done }
func (p *earlyExitAttachedProcess) Wait() error           { <-p.done; return p.waitErr }
func (*earlyExitAttachedProcess) Kill() error             { return nil }

func TestClient_AttachToWorkload_EarlyExitReturnsPromptlyWithStderr(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	runner := mocks.NewMockCommandRunner(ctrl)

	done := make(chan struct{})
	proc := &earlyExitAttachedProcess{
		stdin:   &stubWriteCloser{},
		stdout:  io.NopCloser(strings.NewReader("")),
		stderr:  io.NopCloser(strings.NewReader("Error: executable file not found in $PATH\n")),
		done:    done,
		waitErr: errors.New("exit status 1"),
	}
	close(done)

	gomock.InOrder(
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "list", "--all", "--format", "json").
			Return([]byte(`[{"status":"stopped","configuration":{"id":"fast-fail","labels":{"toolhive":"true"}}}]`), nil),
		runner.EXPECT().StartAttached(gomock.Any(), apple.ContainerBinary, "start", "-a", "-i", "--", "fast-fail").
			Return(proc, nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "inspect", "--", "fast-fail").
			Return([]byte(`[{"status":"stopped","configuration":{"id":"fast-fail"}}]`), nil),
		runner.EXPECT().Run(gomock.Any(), apple.ContainerBinary, "stop", "--time", "5", "--", "fast-fail").
			Return(nil, nil),
	)

	client := apple.NewClientWithDependencies(runner, apple.NewImageManagerWithRunner(runner))
	apple.SetPollConfigForTest(client, 50*time.Millisecond, 10*time.Second)

	startTime := time.Now()
	_, _, err := client.AttachToWorkload(context.Background(), "fast-fail")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exited before container started")
	assert.Contains(t, err.Error(), "executable file not found")
	assert.Less(t, time.Since(startTime), time.Second, "early child exit must not wait for the 10s startup poll timeout")
}
