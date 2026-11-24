// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

func TestBuildInspectorURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		uiPort      int
		proxyMode   types.ProxyMode
		hostGateway string
		serverPort  int
		authToken   string
		want        string
	}{
		{
			name:        "SSE proxy mode uses sse suffix",
			uiPort:      6274,
			proxyMode:   types.ProxyModeSSE,
			hostGateway: "host.docker.internal",
			serverPort:  8080,
			authToken:   "abc123",
			want:        "http://localhost:6274?transport=sse&serverUrl=http://host.docker.internal:8080/sse&MCP_PROXY_AUTH_TOKEN=abc123",
		},
		{
			name:        "streamable-http proxy mode uses mcp suffix",
			uiPort:      6274,
			proxyMode:   types.ProxyModeStreamableHTTP,
			hostGateway: "host.docker.internal",
			serverPort:  8080,
			authToken:   "abc123",
			want:        "http://localhost:6274?transport=streamable-http&serverUrl=http://host.docker.internal:8080/mcp&MCP_PROXY_AUTH_TOKEN=abc123",
		},
		{
			name:        "different ports and token with podman gateway",
			uiPort:      9000,
			proxyMode:   types.ProxyModeStreamableHTTP,
			hostGateway: "host.containers.internal",
			serverPort:  3000,
			authToken:   "token-xyz-456",
			want:        "http://localhost:9000?transport=streamable-http&serverUrl=http://host.containers.internal:3000/mcp&MCP_PROXY_AUTH_TOKEN=token-xyz-456",
		},
		{
			name:        "apple vmnet IPv4 gateway",
			uiPort:      6274,
			proxyMode:   types.ProxyModeStreamableHTTP,
			hostGateway: "192.168.64.1",
			serverPort:  8080,
			authToken:   "abc123",
			want:        "http://localhost:6274?transport=streamable-http&serverUrl=http://192.168.64.1:8080/mcp&MCP_PROXY_AUTH_TOKEN=abc123",
		},
		{
			name:        "empty gateway falls back to host.docker.internal",
			uiPort:      6274,
			proxyMode:   types.ProxyModeStreamableHTTP,
			hostGateway: "",
			serverPort:  8080,
			authToken:   "abc123",
			want:        "http://localhost:6274?transport=streamable-http&serverUrl=http://host.docker.internal:8080/mcp&MCP_PROXY_AUTH_TOKEN=abc123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := buildInspectorURL(tt.uiPort, tt.proxyMode, tt.hostGateway, tt.serverPort, tt.authToken)
			if got != tt.want {
				t.Errorf("buildInspectorURL() =\n  %s\nwant:\n  %s", got, tt.want)
			}
		})
	}
}

func TestIsLoopbackHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		host string
		want bool
	}{
		{name: "IPv4 loopback bare", host: "127.0.0.1", want: true},
		{name: "IPv4 loopback URL", host: "http://127.0.0.1:8080/mcp", want: true},
		{name: "localhost bare", host: "localhost", want: true},
		{name: "uppercase localhost URL", host: "http://LocalHost:8080/sse", want: true},
		{name: "IPv6 loopback bare", host: "::1", want: true},
		{name: "IPv6 loopback URL", host: "http://[::1]:8080/mcp", want: true},
		{name: "all interfaces bare", host: "0.0.0.0", want: false},
		{name: "all interfaces URL", host: "http://0.0.0.0:8080/mcp", want: false},
		{name: "vmnet gateway bare", host: "192.168.64.1", want: false},
		{name: "vmnet gateway URL", host: "http://192.168.64.1:8080/mcp", want: false},
		{name: "empty", host: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := isLoopbackHost(tt.host); got != tt.want {
				t.Errorf("isLoopbackHost(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestResolveServerBindHost(t *testing.T) {
	t.Parallel()

	t.Run("prefers persisted RunConfig.Host over workload URL", func(t *testing.T) {
		t.Parallel()
		got := resolveServerBindHost(
			context.Background(),
			"demo",
			"http://127.0.0.1:8080/mcp",
			func(_ context.Context, _ string) (*runner.RunConfig, error) {
				return &runner.RunConfig{Host: "192.168.64.1"}, nil
			},
		)
		if got != "192.168.64.1" {
			t.Fatalf("resolveServerBindHost() = %q, want %q", got, "192.168.64.1")
		}
	})

	t.Run("falls back to workload URL when state fails to load", func(t *testing.T) {
		t.Parallel()
		got := resolveServerBindHost(
			context.Background(),
			"demo",
			"http://127.0.0.1:8080/mcp",
			func(_ context.Context, _ string) (*runner.RunConfig, error) {
				return nil, errors.New("not found")
			},
		)
		if got != "127.0.0.1" {
			t.Fatalf("resolveServerBindHost() = %q, want %q", got, "127.0.0.1")
		}
	})
}

type stubTypedRuntime struct {
	runtime.Runtime
	rtType runtime.Type
}

func (s stubTypedRuntime) RuntimeType() runtime.Type {
	return s.rtType
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestWarnIfAppleLoopbackServer(t *testing.T) {
	tests := []struct {
		name          string
		rtType        runtime.Type
		serverURL     string
		hostGateway   string
		wantWarn      bool
		wantSubstr    string
		wantNotSubstr string
	}{
		{
			name:          "warns for apple runtime on loopback and suggests only gateway host",
			rtType:        runtime.TypeApple,
			serverURL:     "http://127.0.0.1:8080/mcp",
			hostGateway:   "192.168.64.1",
			wantWarn:      true,
			wantSubstr:    "--host 192.168.64.1",
			wantNotSubstr: "0.0.0.0",
		},
		{
			name:          "uses placeholder hint when apple gateway falls back to host.docker.internal",
			rtType:        runtime.TypeApple,
			serverURL:     "http://127.0.0.1:8080/mcp",
			hostGateway:   defaultInspectorHostGateway,
			wantWarn:      true,
			wantSubstr:    "--host <vmnet-gateway-ip>",
			wantNotSubstr: "--host host.docker.internal",
		},
		{
			name:        "does not warn for apple runtime bound to gateway IP",
			rtType:      runtime.TypeApple,
			serverURL:   "http://192.168.64.1:8080/mcp",
			hostGateway: "192.168.64.1",
			wantWarn:    false,
		},
		{
			name:        "does not warn for docker runtime on loopback",
			rtType:      runtime.TypeDocker,
			serverURL:   "http://127.0.0.1:8080/mcp",
			hostGateway: "host.docker.internal",
			wantWarn:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			warnIfAppleLoopbackServer(stubTypedRuntime{rtType: tt.rtType}, "demo", tt.serverURL, tt.hostGateway)

			output := buf.String()
			if tt.wantWarn && output == "" {
				t.Fatalf("expected warning log, got empty output")
			}
			if !tt.wantWarn && output != "" {
				t.Fatalf("expected no warning log, got: %s", output)
			}
			if tt.wantSubstr != "" && !strings.Contains(output, tt.wantSubstr) {
				t.Errorf("warning output %q does not contain %q", output, tt.wantSubstr)
			}
			if tt.wantNotSubstr != "" && strings.Contains(output, tt.wantNotSubstr) {
				t.Errorf("warning output %q must not contain %q", output, tt.wantNotSubstr)
			}
		})
	}
}

type stubInspectorInfoRuntime struct {
	runtime.Runtime
	info        runtime.ContainerInfo
	err         error
	removedName string
}

func (s *stubInspectorInfoRuntime) GetWorkloadInfo(_ context.Context, _ string) (runtime.ContainerInfo, error) {
	return s.info, s.err
}

func (s *stubInspectorInfoRuntime) RemoveWorkload(_ context.Context, name string) error {
	s.removedName = name
	return nil
}

func TestInspectorOwnershipGuards(t *testing.T) {
	t.Parallel()

	noSavedState := func(_ context.Context, _ string) (*runner.RunConfig, error) {
		return nil, errors.New("not found")
	}

	t.Run("rejects preflight when ordinary workload named inspector exists", func(t *testing.T) {
		t.Parallel()
		rt := &stubInspectorInfoRuntime{
			info: runtime.ContainerInfo{
				Name: "inspector",
				Labels: map[string]string{
					labels.LabelToolHive:  labels.LabelToolHiveValue,
					labels.LabelTransport: "stdio",
				},
			},
		}
		err := checkInspectorContainerOwnership(context.Background(), rt, noSavedState)
		if err == nil || !strings.Contains(err.Error(), "not an MCP Inspector container") {
			t.Fatalf("expected non-inspector ownership error, got: %v", err)
		}
	})

	t.Run("rejects preflight when a saved remote workload named inspector exists", func(t *testing.T) {
		t.Parallel()
		missingRT := &stubInspectorInfoRuntime{err: runtime.ErrWorkloadNotFound}
		savedRemote := func(_ context.Context, _ string) (*runner.RunConfig, error) {
			return &runner.RunConfig{Name: "inspector", RemoteURL: "https://example.com/mcp"}, nil
		}
		err := checkInspectorContainerOwnership(context.Background(), missingRT, savedRemote)
		if err == nil || !strings.Contains(err.Error(), "saved workload") {
			t.Fatalf("expected saved-workload conflict error, got: %v", err)
		}
	})

	t.Run("allows preflight when existing container is inspector or absent", func(t *testing.T) {
		t.Parallel()
		missingRT := &stubInspectorInfoRuntime{err: runtime.ErrWorkloadNotFound}
		if err := checkInspectorContainerOwnership(context.Background(), missingRT, noSavedState); err != nil {
			t.Fatalf("unexpected error for missing container: %v", err)
		}

		inspectorRT := &stubInspectorInfoRuntime{
			info: runtime.ContainerInfo{
				Name: "inspector",
				Labels: map[string]string{
					labels.LabelToolHive:  labels.LabelToolHiveValue,
					labels.LabelAuxiliary: labels.LabelToolHiveValue,
					labels.LabelTransport: string(types.TransportTypeInspector),
				},
			},
		}
		if err := checkInspectorContainerOwnership(context.Background(), inspectorRT, noSavedState); err != nil {
			t.Fatalf("unexpected error for existing inspector container: %v", err)
		}
	})

	t.Run("cleanup refuses to remove non-inspector workload named inspector", func(t *testing.T) {
		t.Parallel()
		rt := &stubInspectorInfoRuntime{
			info: runtime.ContainerInfo{
				Name: "inspector",
				Labels: map[string]string{
					labels.LabelToolHive:  labels.LabelToolHiveValue,
					labels.LabelTransport: "stdio",
				},
			},
		}
		err := cleanupInspectorContainer(context.Background(), rt, "launch-a")
		if err == nil || !strings.Contains(err.Error(), "not an MCP Inspector container") {
			t.Fatalf("expected cleanup refusal error, got: %v", err)
		}
		if rt.removedName != "" {
			t.Fatalf("expected no container removal, got %q", rt.removedName)
		}
	})

	t.Run("cleanup refuses to remove concurrent winning inspector launch", func(t *testing.T) {
		t.Parallel()
		rt := &stubInspectorInfoRuntime{
			info: runtime.ContainerInfo{
				Name: "inspector",
				Labels: map[string]string{
					labels.LabelToolHive:   labels.LabelToolHiveValue,
					labels.LabelAuxiliary:  labels.LabelToolHiveValue,
					labels.LabelTransport:  string(types.TransportTypeInspector),
					inspectorInstanceLabel: "winner-launch-id",
				},
			},
		}
		err := cleanupInspectorContainer(context.Background(), rt, "loser-launch-id")
		if err == nil || !strings.Contains(err.Error(), "different inspector launch") {
			t.Fatalf("expected concurrent-launch refusal error, got: %v", err)
		}
		if rt.removedName != "" {
			t.Fatalf("expected no container removal, got %q", rt.removedName)
		}
	})

	t.Run("cleanup removes verified matching inspector container directly via runtime", func(t *testing.T) {
		t.Parallel()
		rt := &stubInspectorInfoRuntime{
			info: runtime.ContainerInfo{
				Name: "inspector",
				Labels: map[string]string{
					labels.LabelToolHive:   labels.LabelToolHiveValue,
					labels.LabelAuxiliary:  labels.LabelToolHiveValue,
					labels.LabelTransport:  string(types.TransportTypeInspector),
					inspectorInstanceLabel: "launch-a",
				},
			},
		}
		if err := cleanupInspectorContainer(context.Background(), rt, "launch-a"); err != nil {
			t.Fatalf("unexpected cleanup error: %v", err)
		}
		if rt.removedName != "inspector" {
			t.Fatalf("expected direct runtime RemoveWorkload(\"inspector\"), got %q", rt.removedName)
		}
	})
}
