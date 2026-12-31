// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/auth/oauth"
	"github.com/stacklok/toolhive/pkg/auth/remote"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	runtimeMocks "github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/state/importtx"
	"github.com/stacklok/toolhive/pkg/workloads"
	"github.com/stacklok/toolhive/pkg/workloads/statuses"
)

const promptHelperEnv = "THV_TEST_OAUTH_CHILD"

// The detached spawner re-execs this binary with "start <name> --foreground".
func TestMain(m *testing.M) {
	if mode := os.Getenv(promptHelperEnv); mode != "" && process.IsDetached() {
		os.Exit(promptChild(mode))
	}
	os.Exit(m.Run())
}

func promptChild(mode string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if mode == "import" || mode == "cancel" {
		attempt := os.Getenv(importtx.AttemptEnv)
		if attempt == "" || importtx.Claim(ctx, "manual", attempt) != nil {
			return 1
		}
	}
	ready := filepath.Join(xdg.DataHome, mode)
	info := fmt.Sprintf("%d\n%s\n", os.Getpid(), os.Getenv(oauth.PromptFileEnv))
	if os.WriteFile(ready, []byte(info), 0600) != nil {
		return 1
	}
	switch mode {
	case "exit":
		return 0
	case "api", "slow-a", "slow-b", "running":
		<-ctx.Done()
	case "cancel":
		// Answer a liveness probe sent only after the parent has returned.
		for ctx.Err() == nil {
			if _, err := os.Stat(ready + ".probe"); err == nil {
				_ = os.WriteFile(ready+".alive", nil, 0600)
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		<-ctx.Done()
	default:
		flow, err := oauth.NewFlow(&oauth.Config{
			ClientID: "test", UsePKCE: true, AuthURL: "https://login.example/" + mode,
			TokenURL: "https://login.example/token",
		})
		if err != nil {
			return 1
		}
		_, _ = flow.Start(ctx, true)
	}
	return 0
}

func promptTest(t *testing.T) *workloads.DefaultManager {
	t.Helper()
	t.Cleanup(xdg.Reload)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("TOOLHIVE_RUNTIME", "test")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	xdg.Reload()
	rt := runtimeMocks.NewMockRuntime(gomock.NewController(t))
	rt.EXPECT().GetWorkloadInfo(gomock.Any(), "manual").Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound).AnyTimes()
	old := runtime.DefaultRegistry
	t.Cleanup(func() { runtime.DefaultRegistry = old })
	runtime.DefaultRegistry = runtime.NewRegistry()
	runtime.RegisterRuntime(&runtime.Info{Name: "test", Initializer: func(context.Context) (runtime.Runtime, error) {
		return rt, nil
	}})
	manager, err := workloads.NewManagerFromRuntime(rt)
	require.NoError(t, err)
	return manager.(*workloads.DefaultManager)
}

func childPromptPath(t *testing.T, mode string) string {
	t.Helper()
	var lines []string
	require.Eventually(t, func() bool {
		data, _ := os.ReadFile(filepath.Join(xdg.DataHome, mode))
		lines = strings.Split(string(data), "\n")
		return len(lines) == 3
	}, 5*time.Second, 10*time.Millisecond, "child did not reach login")
	pid, err := strconv.Atoi(lines[0])
	require.NoError(t, err)
	if mode != "exit" {
		child, err := os.FindProcess(pid)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = child.Kill()
			_, _ = child.Wait()
		})
	}
	return lines[1]
}

func manualConfig() *runner.RunConfig {
	return &runner.RunConfig{
		BaseName: "manual", Name: "manual", RemoteURL: "https://example.org/mcp",
		RemoteAuthConfig: &remote.Config{SkipBrowser: true, Timeout: 5 * time.Second},
	}
}

//nolint:paralleltest // Changes CLI flags, stderr, the runtime registry and XDG directories.
func TestDetachedOAuthImport(t *testing.T) {
	for _, mode := range []string{"import", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			promptTest(t)
			t.Setenv(promptHelperEnv, mode)
			oldFlags, stderr := runFlags, os.Stderr
			t.Cleanup(func() { runFlags, os.Stderr = oldFlags, stderr })
			runFlags = RunFlags{FromConfig: filepath.Join(t.TempDir(), "config.json")}
			cfg, err := manualConfig().MarshalStateJSON()
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(runFlags.FromConfig, cfg, 0600))
			out, err := os.CreateTemp(t.TempDir(), "stderr")
			require.NoError(t, err)
			t.Cleanup(func() { _ = out.Close() })
			os.Stderr = out
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			var runErr error
			go func() {
				defer close(done)
				runErr = runFromConfigFile(ctx)
			}()
			defer func() {
				cancel()
				<-done
			}()
			if mode == "import" {
				<-done
				require.NoError(t, runErr)
				require.NoFileExists(t, childPromptPath(t, mode))
				output, err := os.ReadFile(out.Name())
				require.NoError(t, err)
				require.Contains(t, string(output), "Please open this URL in your browser: https://login.example/import?", "missing imported login URL")
				require.Contains(t, string(output), "\nWaiting for OAuth callback\n")
				return
			}
			path := childPromptPath(t, mode)
			require.FileExists(t, path)
			snapshot := func() [][]byte {
				config, ok, err := importtx.ReadCurrentSavedConfigBytes(t.Context(), "manual")
				require.NoError(t, err)
				require.True(t, ok)
				status, ok, err := importtx.ReadCurrentStatusBytes(t.Context(), "manual")
				require.NoError(t, err)
				require.True(t, ok)
				files, err := filepath.Glob(filepath.Join(xdg.StateHome, "toolhive", "import-pending", "*.json"))
				require.NoError(t, err)
				require.Len(t, files, 1)
				journal, err := os.ReadFile(files[0])
				require.NoError(t, err)
				return [][]byte{config, status, journal}
			}
			before := snapshot()
			cancel()
			select {
			case <-done:
				require.NoError(t, runErr)
			case <-time.After(2 * time.Second):
				t.Fatal("cancellation did not end the prompt wait")
			}
			require.NoFileExists(t, path)
			require.Equal(t, before, snapshot())
			ready := filepath.Join(xdg.DataHome, mode)
			require.NoError(t, os.WriteFile(ready+".probe", nil, 0600))
			require.Eventually(t, func() bool {
				_, err := os.Stat(ready + ".alive")
				return err == nil
			}, time.Second, 10*time.Millisecond, "cancel stopped the child")
		})
	}
}

//nolint:paralleltest // Changes process-wide environment and XDG paths.
func TestDetachedOAuthSameName(t *testing.T) {
	first := promptTest(t)
	second, err := workloads.NewManager(t.Context())
	require.NoError(t, err)
	var a, b bytes.Buffer
	first.OAuthOutput, second.OAuthOutput = &a, &b
	t.Setenv(promptHelperEnv, "first")
	require.NoError(t, first.RunWorkloadDetached(t.Context(), manualConfig()))
	pathA := childPromptPath(t, "first")
	t.Setenv(promptHelperEnv, "second")
	require.NoError(t, second.RunWorkloadDetached(t.Context(), manualConfig()))
	pathB := childPromptPath(t, "second")
	require.NotEqual(t, pathA, pathB, "each launch needs its own prompt file")
	info, err := os.Stat(pathA)
	require.NoError(t, err)
	if goruntime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	}
	second.WaitForOAuthPrompts(t.Context())
	first.WaitForOAuthPrompts(t.Context())
	require.Contains(t, a.String(), "https://login.example/first?")
	require.NotContains(t, a.String(), "/second?")
	require.Contains(t, b.String(), "https://login.example/second?")
	require.NotContains(t, b.String(), "/first?")
	require.NoFileExists(t, pathA)
	require.NoFileExists(t, pathB)
}

//nolint:paralleltest // Changes process-wide environment and XDG paths.
func TestDetachedOAuthExit(t *testing.T) {
	manager := promptTest(t)
	var out bytes.Buffer
	manager.OAuthOutput = &out
	t.Setenv(promptHelperEnv, "exit")
	require.NoError(t, manager.RunWorkloadDetached(t.Context(), manualConfig()))
	path := childPromptPath(t, "exit")
	start := time.Now()
	manager.WaitForOAuthPrompts(t.Context())
	require.Less(t, time.Since(start), 3*time.Second, "wait continued after child exit")
	require.Contains(t, out.String(), filepath.Join(xdg.DataHome, "toolhive", "logs", "manual.log"))
	require.NoFileExists(t, path)
}

//nolint:paralleltest // Changes process-wide environment and XDG paths.
func TestDetachedOAuthAPI(t *testing.T) {
	// The API uses NewManagerFromRuntime and calls RunWorkloadDetached directly.
	manager := promptTest(t)
	t.Setenv(promptHelperEnv, "api")
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TMP", os.Getenv("TMPDIR"))
	require.NoError(t, manager.RunWorkloadDetached(t.Context(), manualConfig()))
	require.Empty(t, childPromptPath(t, "api"), "API passed a prompt file to the child")
	files, err := filepath.Glob(filepath.Join(os.TempDir(), "thv-oauth-*"))
	require.NoError(t, err)
	require.Empty(t, files)
}

//nolint:paralleltest // Changes process-wide environment and XDG paths.
func TestDetachedOAuthGroup(t *testing.T) {
	manager := promptTest(t)
	var out bytes.Buffer
	manager.OAuthOutput = &out
	var paths []string
	for _, name := range []string{"slow-a", "slow-b", "fast"} {
		cfg := manualConfig()
		cfg.BaseName = name
		cfg.RemoteAuthConfig.Timeout = time.Second
		t.Setenv(promptHelperEnv, name)
		require.NoError(t, manager.RunWorkloadDetached(t.Context(), cfg))
		paths = append(paths, childPromptPath(t, name))
	}
	start := time.Now()
	manager.WaitForOAuthPrompts(t.Context())
	require.Less(t, time.Since(start), 1800*time.Millisecond, "prompt timeouts accumulated")
	require.Contains(t, out.String(), "https://login.example/fast?")
	require.Contains(t, out.String(), "slow-a.log")
	require.Contains(t, out.String(), "slow-b.log")
	for _, path := range paths {
		require.NoFileExists(t, path)
	}
}

//nolint:paralleltest // Changes process-wide environment and XDG paths.
func TestDetachedOAuthRunning(t *testing.T) {
	manager := promptTest(t)
	var out bytes.Buffer
	manager.OAuthOutput = &out
	t.Setenv(promptHelperEnv, "running")
	require.NoError(t, manager.RunWorkloadDetached(t.Context(), manualConfig()))
	path := childPromptPath(t, "running")
	store, err := statuses.NewFileStatusManager(nil)
	require.NoError(t, err)
	require.NoError(t, store.SetWorkloadStatus(t.Context(), "manual", runtime.WorkloadStatusRunning, ""))
	start := time.Now()
	manager.WaitForOAuthPrompts(t.Context())
	require.Less(t, time.Since(start), 2*time.Second, "wait continued after startup")
	require.Empty(t, out.String(), "a running workload needs no login message")
	require.NoFileExists(t, path)
}
