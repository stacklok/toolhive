// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transport_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/transport"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// overlappingIdentityRuntime simulates a runtime with two workloads whose
// container ID and basename overlap:
//   - workload "foo" -> container ID "bar"
//   - workload "bar" -> container ID "baz"
//
// Its basename-first Runtime methods intentionally resolve "bar" to "baz" (and
// record a test failure if called by transport or monitor), while its
// ExactContainerRuntime methods resolve by exact container ID and verify
// expectedBaseName.
type overlappingIdentityRuntime struct {
	t *testing.T

	mu                 sync.Mutex
	containers         map[string]runtime.ContainerInfo
	attachedExactIDs   []string
	checkedExactIDs    []string
	inspectedExactIDs  []string
	stoppedExactIDs    []string
	stoppedBaseNames   []string
	ambiguousCallsSeen []string
	pipeWriters        []*io.PipeWriter
}

var (
	_ runtime.Runtime               = (*overlappingIdentityRuntime)(nil)
	_ runtime.ExactContainerRuntime = (*overlappingIdentityRuntime)(nil)
)

func newOverlappingIdentityRuntime(t *testing.T, barState runtime.WorkloadStatus) *overlappingIdentityRuntime {
	t.Helper()
	now := time.Now().UTC()
	return &overlappingIdentityRuntime{
		t: t,
		containers: map[string]runtime.ContainerInfo{
			"bar": {
				Name:      "bar",
				State:     barState,
				StartedAt: now,
				Labels: map[string]string{
					"toolhive":          "true",
					"toolhive-basename": "foo",
				},
			},
			"baz": {
				Name:      "baz",
				State:     runtime.WorkloadStatusRunning,
				StartedAt: now,
				Labels: map[string]string{
					"toolhive":          "true",
					"toolhive-basename": "bar",
				},
			},
		},
	}
}

func (f *overlappingIdentityRuntime) recordAmbiguous(op, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ambiguousCallsSeen = append(f.ambiguousCallsSeen, op+":"+name)
}

func (*overlappingIdentityRuntime) DeployWorkload(
	_ context.Context, _, _ string, _ []string, _, _ map[string]string,
	_ *permissions.Profile, _ string, _ *runtime.DeployWorkloadOptions, _ bool,
) (int, error) {
	return 0, nil
}

func (*overlappingIdentityRuntime) ListWorkloads(_ context.Context) ([]runtime.ContainerInfo, error) {
	return nil, nil
}

func (f *overlappingIdentityRuntime) StopWorkload(_ context.Context, name string) error {
	f.recordAmbiguous("StopWorkload", name)
	return nil
}

func (f *overlappingIdentityRuntime) RemoveWorkload(_ context.Context, name string) error {
	f.recordAmbiguous("RemoveWorkload", name)
	return nil
}

func (f *overlappingIdentityRuntime) GetWorkloadLogs(_ context.Context, name string, _ bool, _ int) (string, error) {
	f.recordAmbiguous("GetWorkloadLogs", name)
	return "", nil
}

func (f *overlappingIdentityRuntime) IsWorkloadRunning(_ context.Context, name string) (bool, error) {
	f.recordAmbiguous("IsWorkloadRunning", name)
	return false, nil
}

func (f *overlappingIdentityRuntime) GetWorkloadInfo(_ context.Context, name string) (runtime.ContainerInfo, error) {
	f.recordAmbiguous("GetWorkloadInfo", name)
	return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
}

func (f *overlappingIdentityRuntime) AttachToWorkload(_ context.Context, name string) (io.WriteCloser, io.ReadCloser, error) {
	f.recordAmbiguous("AttachToWorkload", name)
	return nil, nil, runtime.ErrWorkloadNotFound
}

func (*overlappingIdentityRuntime) IsRunning(_ context.Context) error { return nil }

func (f *overlappingIdentityRuntime) lookupExact(containerID, expectedBaseName string) (runtime.ContainerInfo, bool) {
	info, ok := f.containers[containerID]
	if !ok {
		return runtime.ContainerInfo{}, false
	}
	if expectedBaseName != "" && info.Labels["toolhive-basename"] != expectedBaseName {
		return runtime.ContainerInfo{}, false
	}
	return info, true
}

func (f *overlappingIdentityRuntime) AttachToContainerByID(
	_ context.Context, containerID, expectedBaseName string,
) (io.WriteCloser, io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.lookupExact(containerID, expectedBaseName)
	if !ok {
		return nil, nil, runtime.ErrWorkloadNotFound
	}
	info.State = runtime.WorkloadStatusRunning
	f.containers[containerID] = info
	f.attachedExactIDs = append(f.attachedExactIDs, containerID+":"+expectedBaseName)

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	// Drain stdin so writes never block.
	go func() { _, _ = io.Copy(io.Discard, stdinR) }()
	f.pipeWriters = append(f.pipeWriters, stdoutW)
	return stdinW, stdoutR, nil
}

func (f *overlappingIdentityRuntime) IsContainerRunningByID(
	_ context.Context, containerID, expectedBaseName string,
) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.lookupExact(containerID, expectedBaseName)
	if !ok {
		return false, runtime.ErrWorkloadNotFound
	}
	f.checkedExactIDs = append(f.checkedExactIDs, containerID+":"+expectedBaseName)
	return info.State == runtime.WorkloadStatusRunning, nil
}

func (f *overlappingIdentityRuntime) GetContainerInfoByID(
	_ context.Context, containerID, expectedBaseName string,
) (runtime.ContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.lookupExact(containerID, expectedBaseName)
	if !ok {
		return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
	}
	f.inspectedExactIDs = append(f.inspectedExactIDs, containerID+":"+expectedBaseName)
	return info, nil
}

func (f *overlappingIdentityRuntime) GetContainerLogsByID(
	_ context.Context, containerID, expectedBaseName string, _ bool, _ int,
) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.lookupExact(containerID, expectedBaseName); !ok {
		return "", runtime.ErrWorkloadNotFound
	}
	return "logs for " + containerID, nil
}

func (f *overlappingIdentityRuntime) StopContainerByID(
	_ context.Context, containerID, expectedBaseName string,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.lookupExact(containerID, expectedBaseName)
	if !ok {
		return nil
	}
	info.State = runtime.WorkloadStatusStopped
	f.containers[containerID] = info
	f.stoppedExactIDs = append(f.stoppedExactIDs, containerID)
	f.stoppedBaseNames = append(f.stoppedBaseNames, expectedBaseName)
	for _, w := range f.pipeWriters {
		_ = w.Close()
	}
	return nil
}

func (*overlappingIdentityRuntime) RemoveContainerByID(_ context.Context, _, _ string) error {
	return nil
}

func TestStdioTransport_ExactContainerIdentityWithOverlappingNames(t *testing.T) {
	t.Parallel()

	rt := newOverlappingIdentityRuntime(t, runtime.WorkloadStatusStopped)
	tr, err := transport.NewFactory().Create(
		types.Config{
			Type:      types.TransportTypeStdio,
			ProxyMode: types.ProxyModeStreamableHTTP,
			Host:      "127.0.0.1",
			ProxyPort: 0,
			Deployer:  rt,
		},
		transport.WithContainerName("bar"),
		transport.WithContainerBaseName("foo"),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, tr.Start(ctx))
	require.NoError(t, tr.Stop(ctx))

	rt.mu.Lock()
	defer rt.mu.Unlock()
	assert.Empty(t, rt.ambiguousCallsSeen, "transport and monitor must never invoke basename-ambiguous runtime methods")
	assert.Equal(t, []string{"bar:foo"}, rt.attachedExactIDs)
	assert.Contains(t, rt.checkedExactIDs, "bar:foo")
	assert.Contains(t, rt.inspectedExactIDs, "bar:foo")
	assert.Equal(t, []string{"bar"}, rt.stoppedExactIDs)
	assert.Equal(t, []string{"foo"}, rt.stoppedBaseNames)
	assert.Equal(t, runtime.WorkloadStatusRunning, rt.containers["baz"].State, "unrelated container baz must remain untouched")
}

func TestHTTPTransport_ExactContainerIdentityWithOverlappingNames(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	u, err := url.Parse(backend.URL)
	require.NoError(t, err)
	targetPort, err := strconv.Atoi(u.Port())
	require.NoError(t, err)

	rt := newOverlappingIdentityRuntime(t, runtime.WorkloadStatusRunning)
	tr, err := transport.NewFactory().Create(
		types.Config{
			Type:       types.TransportTypeStreamableHTTP,
			Host:       "127.0.0.1",
			ProxyPort:  0,
			TargetHost: u.Hostname(),
			TargetPort: targetPort,
			Deployer:   rt,
		},
		transport.WithContainerName("bar"),
		transport.WithContainerBaseName("foo"),
		transport.WithTargetURI(backend.URL),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, tr.Start(ctx))
	require.NoError(t, tr.Stop(ctx))

	rt.mu.Lock()
	defer rt.mu.Unlock()
	assert.Empty(t, rt.ambiguousCallsSeen, "HTTP transport and monitor must never invoke basename-ambiguous runtime methods")
	assert.Contains(t, rt.checkedExactIDs, "bar:foo")
	assert.Contains(t, rt.inspectedExactIDs, "bar:foo")
	assert.Equal(t, []string{"bar"}, rt.stoppedExactIDs)
	assert.Equal(t, []string{"foo"}, rt.stoppedBaseNames)
	assert.Equal(t, runtime.WorkloadStatusRunning, rt.containers["baz"].State, "unrelated container baz must remain untouched")
}
