// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/state"
	"github.com/stacklok/toolhive/pkg/state/importtx"
)

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories and env
func TestFailPendingDetachedImport_RollsBackUnclaimedAttempt(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)

	ctx := context.Background()
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	require.NoError(t, err)

	writeRaw := func(payload string) {
		w, err := store.GetWriter(ctx, "early-fail")
		require.NoError(t, err)
		_, err = w.Write([]byte(payload))
		require.NoError(t, err)
		require.NoError(t, w.Close())
	}

	writeRaw(`{"name":"early-fail","image":"good:v1"}`)
	origBytes, exists, err := importtx.ReadCurrentSavedConfigBytes(ctx, "early-fail")
	require.NoError(t, err)
	require.True(t, exists)

	writeRaw(`{"name":"early-fail","image":"broken:v2"}`)
	statusDir := filepath.Join(tmpDir, "data", "toolhive", "statuses")
	require.NoError(t, os.MkdirAll(statusDir, 0o750))
	statusPath := filepath.Join(statusDir, "early-fail.json")
	require.NoError(t, os.WriteFile(statusPath, []byte(`{"status":"starting","process_id":99999999}`), 0o600))

	release, err := importtx.AcquireLock(ctx, "early-fail")
	require.NoError(t, err)
	tx, err := importtx.RecordLocked(ctx, importtx.RecordInput{
		BaseName:  "early-fail",
		PrevBytes: origBytes,
		HadPrev:   true,
		Detached:  true,
	})
	require.NoError(t, err)
	release()

	// Simulate detached child failing in main() before restartSingleWorkload claims.
	t.Setenv(importtx.AttemptEnv, tx.AttemptID)
	t.Setenv(importtx.WorkloadEnv, "early-fail")
	failPendingDetachedImport()

	restored, exists, err := importtx.ReadCurrentSavedConfigBytes(ctx, "early-fail")
	require.NoError(t, err)
	require.True(t, exists)
	assert.JSONEq(t, `{"name":"early-fail","image":"good:v1"}`, string(restored))
	_, statErr := os.Stat(statusPath)
	assert.True(t, os.IsNotExist(statErr), "early detached failure must remove ghost starting status file")
}
