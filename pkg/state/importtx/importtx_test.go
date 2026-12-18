// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package importtx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/state"
)

func isolateImportXDG(t *testing.T) {
	t.Helper()
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)
}

func saveRawConfig(t *testing.T, baseName, payload string) {
	t.Helper()
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	require.NoError(t, err)
	w, err := store.GetWriter(context.Background(), baseName)
	require.NoError(t, err)
	_, err = w.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, w.Close())
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestCommitClearsJournalAndSurvivesSubsequentRollback(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	saveRawConfig(t, "committed-app", `{"name":"committed-app","image":"v1"}`)

	release, err := AcquireLock(ctx, "committed-app")
	require.NoError(t, err)
	require.NoError(t, PrepareLocked(ctx, "committed-app", false))
	tx, err := RecordLocked(ctx, RecordInput{BaseName: "committed-app"})
	require.NoError(t, err)
	release()

	// Reaching WorkloadStatusRunning commits the transaction.
	Commit("committed-app")

	// Pending journal must be gone even without Clear/Rollback.
	pending, _, err := readPending("committed-app")
	require.NoError(t, err)
	assert.Nil(t, pending)

	// A later operational failure calling Rollback must not delete the committed config.
	require.NoError(t, Rollback("committed-app", tx.AttemptID))
	data, exists, err := ReadCurrentSavedConfigBytes(ctx, "committed-app")
	require.NoError(t, err)
	require.True(t, exists, "committed import must survive later rollback calls")
	assert.JSONEq(t, `{"name":"committed-app","image":"v1"}`, string(data))

	// A subsequent import after normal shutdown must see no pending journal to roll back.
	release, err = AcquireLock(ctx, "committed-app")
	require.NoError(t, err)
	require.NoError(t, PrepareLocked(ctx, "committed-app", false))
	release()

	data, exists, err = ReadCurrentSavedConfigBytes(ctx, "committed-app")
	require.NoError(t, err)
	require.True(t, exists)
	assert.JSONEq(t, `{"name":"committed-app","image":"v1"}`, string(data))
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestClearAndRollbackSucceedWithUncancelledContext(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	// Clear removes pending journal without touching saved config.
	saveRawConfig(t, "clear-app", `{"name":"clear-app","image":"v1"}`)
	release, err := AcquireLock(ctx, "clear-app")
	require.NoError(t, err)
	tx, err := RecordLocked(ctx, RecordInput{BaseName: "clear-app"})
	require.NoError(t, err)
	release()

	Clear("clear-app", tx.AttemptID)
	pending, _, err := readPending("clear-app")
	require.NoError(t, err)
	assert.Nil(t, pending)

	// Rollback restores previous config bytes when still owned.
	saveRawConfig(t, "rollback-app", `{"name":"rollback-app","image":"v2"}`)
	release, err = AcquireLock(ctx, "rollback-app")
	require.NoError(t, err)
	tx2, err := RecordLocked(ctx, RecordInput{
		BaseName:  "rollback-app",
		PrevBytes: []byte(`{"name":"rollback-app","image":"v1"}`),
		HadPrev:   true,
	})
	require.NoError(t, err)
	release()

	require.NoError(t, Rollback("rollback-app", tx2.AttemptID))
	data, exists, err := ReadCurrentSavedConfigBytes(ctx, "rollback-app")
	require.NoError(t, err)
	require.True(t, exists)
	assert.JSONEq(t, `{"name":"rollback-app","image":"v1"}`, string(data))
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestDetachedHandoff_UpdatePIDAndClaimFailClosed(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	saveRawConfig(t, "detached-app", `{"name":"detached-app","image":"v1"}`)
	release, err := AcquireLock(ctx, "detached-app")
	require.NoError(t, err)
	tx, err := RecordLocked(ctx, RecordInput{BaseName: "detached-app", Detached: true})
	require.NoError(t, err)

	// Simulate parent recording a live child PID before releasing the lock.
	require.NoError(t, UpdatePIDLocked("detached-app", tx.AttemptID, os.Getpid()))
	release()

	// Another import attempting to start sees the live child PID and is rejected.
	release, err = AcquireLock(ctx, "detached-app")
	require.NoError(t, err)
	err = PrepareLocked(ctx, "detached-app", false)
	release()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already in progress")

	// Legitimate child can claim its own active attempt.
	require.NoError(t, Claim(ctx, "detached-app", tx.AttemptID))

	// A stale/superseded attempt ID must fail closed with ErrAttemptNotActive.
	err = Claim(ctx, "detached-app", "stale-attempt-id")
	require.ErrorIs(t, err, ErrAttemptNotActive)

	// Once committed, Claim for the old attempt ID also fails closed with ErrAttemptNotActive.
	Commit("detached-app")
	err = Claim(ctx, "detached-app", tx.AttemptID)
	require.ErrorIs(t, err, ErrAttemptNotActive)
}

//nolint:paralleltest // t.Setenv mutates process-wide environment
func TestIsPersistentStore_KubernetesReturnsFalse(t *testing.T) {
	isolateImportXDG(t)

	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	assert.True(t, IsPersistentStore(), "local file store should be reported as persistent")

	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	assert.False(t, IsPersistentStore(), "KubernetesStore should be reported as non-persistent")
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestRollbackRetainsJournalOnRestoreFailureAndRecovers(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	saveRawConfig(t, "perm-app", `{"name":"perm-app","image":"v1"}`)
	origBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, "perm-app")
	require.NoError(t, err)
	require.True(t, exists)

	// Overwrite with replacement config and record pending journal.
	saveRawConfig(t, "perm-app", `{"name":"perm-app","image":"v2-broken"}`)
	release, err := AcquireLock(ctx, "perm-app")
	require.NoError(t, err)
	tx, err := RecordLocked(ctx, RecordInput{
		BaseName:  "perm-app",
		PrevBytes: origBytes,
		HadPrev:   true,
	})
	require.NoError(t, err)
	release()

	// Make the runconfigs directory read-only so RestoreState fails.
	runConfigsDir := filepath.Join(os.Getenv("XDG_STATE_HOME"), "toolhive", "runconfigs")
	require.NoError(t, os.Chmod(runConfigsDir, 0o500))
	t.Cleanup(func() {
		_ = os.Chmod(runConfigsDir, 0o700)
	})

	err = Rollback("perm-app", tx.AttemptID)
	require.Error(t, err, "rollback must propagate restoration error")

	// Pending journal MUST still exist with the original snapshot intact.
	pending, _, readErr := readPending("perm-app")
	require.NoError(t, readErr)
	require.NotNil(t, pending, "pending journal must be retained when restoration fails")
	assert.Equal(t, tx.AttemptID, pending.AttemptID)
	assert.JSONEq(t, `{"name":"perm-app","image":"v1"}`, string(pending.PrevBytes))

	// Restore directory permissions and retry recovery: original config must be
	// restored and the journal removed.
	require.NoError(t, os.Chmod(runConfigsDir, 0o700))
	require.NoError(t, Rollback("perm-app", tx.AttemptID))

	restored, exists, err := ReadCurrentSavedConfigBytes(ctx, "perm-app")
	require.NoError(t, err)
	require.True(t, exists)
	assert.JSONEq(t, `{"name":"perm-app","image":"v1"}`, string(restored))

	pendingAfter, _, readErr := readPending("perm-app")
	require.NoError(t, readErr)
	assert.Nil(t, pendingAfter)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestRollbackRestoresAndRemovesStatusFileWithPIDGuard(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	// Case 1: Fresh import leaves a ghost {status:"starting", process_id:self}
	// status file; rollback must remove both config and status file.
	saveRawConfig(t, "ghost-fresh", `{"name":"ghost-fresh","image":"v1"}`)
	release, err := AcquireLock(ctx, "ghost-fresh")
	require.NoError(t, err)
	txFresh, err := RecordLocked(ctx, RecordInput{
		BaseName: "ghost-fresh",
		Detached: true,
	})
	require.NoError(t, err)
	release()

	statusPath, _, err := statusFilePaths("ghost-fresh")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(statusPath), 0o750))
	require.NoError(t, os.WriteFile(statusPath, []byte(`{"status":"starting","process_id":99999999}`), 0o600))

	require.NoError(t, Rollback("ghost-fresh", txFresh.AttemptID))
	_, exists, err := ReadCurrentSavedConfigBytes(ctx, "ghost-fresh")
	require.NoError(t, err)
	assert.False(t, exists, "fresh config must be removed on rollback")
	_, statErr := os.Stat(statusPath)
	assert.True(t, os.IsNotExist(statErr), "ghost starting status file must be removed on fresh import rollback")

	// Case 2: Reimport over an existing stopped workload restores both the prior
	// config and the prior status file.
	saveRawConfig(t, "reimport-status", `{"name":"reimport-status","image":"v1"}`)
	origCfg, _, err := ReadCurrentSavedConfigBytes(ctx, "reimport-status")
	require.NoError(t, err)
	reStatusPath, _, err := statusFilePaths("reimport-status")
	require.NoError(t, err)
	origStatus := []byte(`{"status":"stopped","process_id":0}`)
	require.NoError(t, os.WriteFile(reStatusPath, origStatus, 0o600))

	prevStatus, hadPrevStatus, err := ReadCurrentStatusBytes(ctx, "reimport-status")
	require.NoError(t, err)
	require.True(t, hadPrevStatus)

	saveRawConfig(t, "reimport-status", `{"name":"reimport-status","image":"v2"}`)
	release, err = AcquireLock(ctx, "reimport-status")
	require.NoError(t, err)
	txRe, err := RecordLocked(ctx, RecordInput{
		BaseName:        "reimport-status",
		PrevBytes:       origCfg,
		HadPrev:         true,
		PrevStatusBytes: prevStatus,
		HadPrevStatus:   hadPrevStatus,
		Detached:        true,
	})
	require.NoError(t, err)
	release()

	// Detached launch overwrote status to starting with current process PID.
	require.NoError(t, os.WriteFile(reStatusPath, []byte(`{"status":"starting","process_id":99999999}`), 0o600))
	require.NoError(t, Rollback("reimport-status", txRe.AttemptID))

	restoredStatus, err := os.ReadFile(reStatusPath)
	require.NoError(t, err)
	assert.JSONEq(t, string(origStatus), string(restoredStatus))

	// Case 3: Rollback does not clobber a status file OR saved configuration
	// owned by a different live supervisor PID.
	saveRawConfig(t, "live-other-pid", `{"name":"live-other-pid","image":"v1"}`)
	release, err = AcquireLock(ctx, "live-other-pid")
	require.NoError(t, err)
	txLive, err := RecordLocked(ctx, RecordInput{BaseName: "live-other-pid", Detached: true})
	require.NoError(t, err)
	require.NoError(t, UpdatePIDLocked("live-other-pid", txLive.AttemptID, 99999999))
	release()

	livePath, _, err := statusFilePaths("live-other-pid")
	require.NoError(t, err)
	// Use parent PID (guaranteed alive and != os.Getpid() and != txLive.PID).
	otherLivePID := os.Getppid()
	if otherLivePID > 0 && otherLivePID != os.Getpid() {
		require.NoError(t, os.WriteFile(livePath, []byte(fmt.Sprintf(`{"status":"running","process_id":%d}`, otherLivePID)), 0o600))
		require.NoError(t, Rollback("live-other-pid", txLive.AttemptID))
		kept, readErr := os.ReadFile(livePath)
		require.NoError(t, readErr)
		assert.Contains(t, string(kept), `"running"`, "rollback must not clobber status owned by another live supervisor PID")

		keptCfg, cfgExists, cfgErr := ReadCurrentSavedConfigBytes(ctx, "live-other-pid")
		require.NoError(t, cfgErr)
		require.True(t, cfgExists, "rollback must preserve saved RunConfig when another live supervisor owns the workload")
		assert.JSONEq(t, `{"name":"live-other-pid","image":"v1"}`, string(keptCfg))
	}
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestPrepareLocked_HandlesCorruptAndReusedPIDJournals(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	// Case 1: Corrupt/unparsable pending journal is removed as abandoned.
	corruptPath, err := hashedStatePath("import-pending", "corrupt-app", ".json")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(corruptPath), 0o750))
	require.NoError(t, os.WriteFile(corruptPath, []byte(`{"attempt_id":`), 0o600))

	release, err := AcquireLock(ctx, "corrupt-app")
	require.NoError(t, err)
	require.NoError(t, PrepareLocked(ctx, "corrupt-app", false))
	release()

	_, statErr := os.Stat(corruptPath)
	assert.True(t, os.IsNotExist(statErr), "corrupt pending journal must be removed instead of wedging imports")

	// Case 2: Journal whose PID matches a live process (current PID) but with a
	// different ProcessCreateTime (simulating PID reuse after reboot/crash) is
	// treated as dead and recovered cleanly.
	prevBytes := []byte(`{"name":"reused-pid-app","image":"v1"}`)
	newBytes := []byte(`{"name":"reused-pid-app","image":"v2"}`)
	saveRawConfig(t, "reused-pid-app", string(newBytes))

	reusedTx := &Transaction{
		AttemptID:         "stale-reused-pid",
		BaseName:          "reused-pid-app",
		PID:               os.Getpid(),
		ProcessCreateTime: 1, // definitely differs from current process start time
		WrittenSHA256:     sha256Hex(newBytes),
		HadPrev:           true,
		PrevBytes:         prevBytes,
	}
	require.NoError(t, writePending(reusedTx))

	release, err = AcquireLock(ctx, "reused-pid-app")
	require.NoError(t, err)
	require.NoError(t, PrepareLocked(ctx, "reused-pid-app", false))
	release()

	gotBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, "reused-pid-app")
	require.NoError(t, err)
	require.True(t, exists)
	assert.JSONEq(t, string(prevBytes), string(gotBytes))
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestCommitAndRemoveForWorkload_ClearStaleDeadOwnerJournal(t *testing.T) {
	isolateImportXDG(t)

	// Case 1: Dead import owner left a journal; a plain restart later succeeded
	// with the exact WrittenSHA256 config and calls Commit.
	written := []byte(`{"name":"dead-owner-commit","image":"v2"}`)
	saveRawConfig(t, "dead-owner-commit", string(written))
	deadTx := &Transaction{
		AttemptID:         "dead-attempt",
		BaseName:          "dead-owner-commit",
		PID:               99999999,
		ProcessCreateTime: 1,
		WrittenSHA256:     sha256Hex(written),
		HadPrev:           true,
		PrevBytes:         []byte(`{"name":"dead-owner-commit","image":"v1"}`),
	}
	require.NoError(t, writePending(deadTx))

	Commit("dead-owner-commit")
	pending, _, err := readPending("dead-owner-commit")
	require.NoError(t, err)
	assert.Nil(t, pending, "Commit must clear a dead-owner journal whose WrittenSHA256 matches current config")

	// Case 2: RemoveForWorkload removes any pending journal when deleting a workload.
	require.NoError(t, writePending(&Transaction{
		AttemptID: "delete-me",
		BaseName:  "deleted-app",
		PID:       99999999,
	}))
	RemoveForWorkload("deleted-app")
	pending, _, err = readPending("deleted-app")
	require.NoError(t, err)
	assert.Nil(t, pending, "RemoveForWorkload must clear any pending journal on delete")
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestRecordLocked_RestoresPreviousConfigWhenReadbackMissing(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	prevBytes := []byte(`{"name":"missing-readback","image":"v1"}`)

	release, err := AcquireLock(ctx, "missing-readback")
	require.NoError(t, err)
	defer release()

	// Simulate missing saved config at RecordLocked time (no file present).
	tx, err := RecordLocked(ctx, RecordInput{
		BaseName:  "missing-readback",
		PrevBytes: prevBytes,
		HadPrev:   true,
	})
	require.Error(t, err)
	assert.Nil(t, tx)
	assert.NotContains(t, err.Error(), "%!w(<nil>)")
	assert.Contains(t, err.Error(), "saved configuration file not found")

	// Previous config must have been restored so caller secret cleanup does not
	// leave the workload in an inconsistent state.
	restored, exists, readErr := ReadCurrentSavedConfigBytes(ctx, "missing-readback")
	require.NoError(t, readErr)
	require.True(t, exists)
	assert.JSONEq(t, string(prevBytes), string(restored))
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories and package hook
func TestStageLocked_CrashBetweenSaveStateAndSealRecoversPreviousConfig(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	var cleaned []string
	origCleanup := cleanupMigratedSecretsFn
	cleanupMigratedSecretsFn = func(_ context.Context, names []string) {
		cleaned = append(cleaned, names...)
	}
	t.Cleanup(func() { cleanupMigratedSecretsFn = origCleanup })

	prevBytes := []byte(`{"name":"wal-crash-app","image":"v1"}`)
	intendedBytes := []byte(`{"name":"wal-crash-app","image":"v2-unsealed"}`)
	saveRawConfig(t, "wal-crash-app", string(prevBytes))

	// Step 1: Stage write-ahead journal with intended digest before SaveState.
	release, err := AcquireLock(ctx, "wal-crash-app")
	require.NoError(t, err)
	tx, err := StageLocked(ctx, RecordInput{
		BaseName:        "wal-crash-app",
		IntendedBytes:   intendedBytes,
		PrevBytes:       prevBytes,
		HadPrev:         true,
		MigratedSecrets: []string{"MIGRATED_TOKEN_1"},
	})
	require.NoError(t, err)
	assert.Equal(t, sha256Hex(intendedBytes), tx.WrittenSHA256)

	// Step 2: Overwrite saved config, then simulate crash (dead PID) before SealLocked.
	saveRawConfig(t, "wal-crash-app", string(intendedBytes))
	tx.PID = 99999999
	tx.ProcessCreateTime = 1
	require.NoError(t, writePending(tx))
	release()

	// Step 3: Next import calls PrepareLocked and must recover prevBytes and clean
	// up the orphaned migrated secret.
	release2, err := AcquireLock(ctx, "wal-crash-app")
	require.NoError(t, err)
	require.NoError(t, PrepareLocked(ctx, "wal-crash-app", false))
	release2()

	gotBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, "wal-crash-app")
	require.NoError(t, err)
	require.True(t, exists)
	assert.JSONEq(t, string(prevBytes), string(gotBytes))
	assert.Equal(t, []string{"MIGRATED_TOKEN_1"}, cleaned)

	pending, _, err := readPending("wal-crash-app")
	require.NoError(t, err)
	assert.Nil(t, pending)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories and package hook
func TestStageLocked_InterveningOrdinaryRunPreservesNewConfig(t *testing.T) {
	tests := []struct {
		name             string
		hadPrev          bool
		saveCrashedFirst bool
		callCommit       bool
	}{
		{
			name:             "had prev, crash before SaveState, ordinary run commits",
			hadPrev:          true,
			saveCrashedFirst: false,
			callCommit:       true,
		},
		{
			name:             "had prev, crash after SaveState, ordinary run commits",
			hadPrev:          true,
			saveCrashedFirst: true,
			callCommit:       true,
		},
		{
			name:             "no prev, crash before SaveState, ordinary run commits",
			hadPrev:          false,
			saveCrashedFirst: false,
			callCommit:       true,
		},
		{
			name:             "no prev, crash before SaveState, ordinary run fails before Commit",
			hadPrev:          false,
			saveCrashedFirst: false,
			callCommit:       false,
		},
		{
			name:             "had prev, crash before SaveState, ordinary run fails before Commit",
			hadPrev:          true,
			saveCrashedFirst: false,
			callCommit:       false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateImportXDG(t)
			ctx := context.Background()

			var cleaned []string
			origCleanup := cleanupMigratedSecretsFn
			cleanupMigratedSecretsFn = func(_ context.Context, names []string) {
				cleaned = append(cleaned, names...)
			}
			t.Cleanup(func() { cleanupMigratedSecretsFn = origCleanup })

			const appName = "intervening-ordinary-app"
			prevBytes := []byte(`{"name":"intervening-ordinary-app","image":"v1-old"}`)
			crashedImportBytes := []byte(`{"name":"intervening-ordinary-app","image":"v2-crashed-import"}`)
			ordinaryRunBytes := []byte(`{"name":"intervening-ordinary-app","image":"v3-ordinary-run"}`)

			if tc.hadPrev {
				saveRawConfig(t, appName, string(prevBytes))
			}

			// Step 1: Import stages write-ahead journal with its intended digest and crashes.
			release, err := AcquireLock(ctx, appName)
			require.NoError(t, err)
			in := RecordInput{
				BaseName:        appName,
				IntendedBytes:   crashedImportBytes,
				HadPrev:         tc.hadPrev,
				MigratedSecrets: []string{"CRASHED_IMPORT_SECRET"},
			}
			if tc.hadPrev {
				in.PrevBytes = prevBytes
			}
			tx, err := StageLocked(ctx, in)
			require.NoError(t, err)
			if tc.saveCrashedFirst {
				saveRawConfig(t, appName, string(crashedImportBytes))
			}
			tx.PID = 99999999
			tx.ProcessCreateTime = 1
			require.NoError(t, writePending(tx))
			release()

			// Step 2: Subsequent ordinary `thv run` saves a different configuration.
			saveRawConfig(t, appName, string(ordinaryRunBytes))
			if tc.callCommit {
				Commit(appName)
			}

			// Step 3: After the ordinary workload stops, a subsequent import runs
			// PrepareLocked. It must preserve ordinaryRunBytes and never restore
			// prevBytes or delete the saved configuration.
			release2, err := AcquireLock(ctx, appName)
			require.NoError(t, err)
			require.NoError(t, PrepareLocked(ctx, appName, false))
			release2()

			gotBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, appName)
			require.NoError(t, err)
			require.True(t, exists, "subsequent ordinary run config must not be deleted")
			assert.JSONEq(t, string(ordinaryRunBytes), string(gotBytes))
			assert.Empty(t, cleaned)

			pending, _, err := readPending(appName)
			require.NoError(t, err)
			assert.Nil(t, pending)
		})
	}
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories and package hook
func TestSealLocked_RejectsConcurrentWriteAndRollbackPreservesIt(t *testing.T) {
	for _, hadPrev := range []bool{true, false} {
		name := "without previous config"
		if hadPrev {
			name = "with previous config"
		}
		t.Run(name, func(t *testing.T) {
			isolateImportXDG(t)
			ctx := context.Background()

			var cleaned []string
			origCleanup := cleanupMigratedSecretsFn
			cleanupMigratedSecretsFn = func(_ context.Context, names []string) {
				cleaned = append(cleaned, names...)
			}
			t.Cleanup(func() { cleanupMigratedSecretsFn = origCleanup })

			const appName = "concurrent-seal-app"
			prevBytes := []byte(`{"name":"concurrent-seal-app","image":"v1-prev"}`)
			importBytes := []byte(`{"name":"concurrent-seal-app","image":"v2-import"}`)
			ordinaryBytes := []byte(`{"name":"concurrent-seal-app","image":"v3-ordinary"}`)

			if hadPrev {
				saveRawConfig(t, appName, string(prevBytes))
			}

			release, err := AcquireLock(ctx, appName)
			require.NoError(t, err)
			in := RecordInput{
				BaseName:        appName,
				IntendedBytes:   importBytes,
				HadPrev:         hadPrev,
				MigratedSecrets: []string{"IMPORT_SECRET"},
			}
			if hadPrev {
				in.PrevBytes = prevBytes
			}
			tx, err := StageLocked(ctx, in)
			require.NoError(t, err)
			expectedDigest := sha256Hex(importBytes)
			assert.Equal(t, expectedDigest, tx.WrittenSHA256)

			// Import saves its config, then an intervening ordinary save overwrites
			// the config before SealLocked runs.
			saveRawConfig(t, appName, string(importBytes))
			saveRawConfig(t, appName, string(ordinaryBytes))

			sealErr := SealLocked(ctx, tx)
			require.Error(t, sealErr)
			assert.Contains(t, sealErr.Error(), "modified concurrently")
			assert.Equal(t, expectedDigest, tx.WrittenSHA256, "SealLocked must not adopt the concurrent writer's digest")

			// A subsequent rollback must also leave the ordinary run's config intact.
			require.NoError(t, RollbackLocked(ctx, appName, tx.AttemptID))
			release()
			require.NoError(t, Rollback(appName, tx.AttemptID))

			gotBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, appName)
			require.NoError(t, err)
			require.True(t, exists, "intervening ordinary config must not be deleted")
			assert.JSONEq(t, string(ordinaryBytes), string(gotBytes))
			assert.Empty(t, cleaned)

			pending, _, err := readPending(appName)
			require.NoError(t, err)
			assert.Nil(t, pending)
		})
	}
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories and package hook
func TestSealAndRecordLocked_SimultaneousJournalAndRestoreFailureRetainsSecrets(t *testing.T) {
	isolateImportXDG(t)
	ctx := context.Background()

	var cleaned []string
	origCleanup := cleanupMigratedSecretsFn
	cleanupMigratedSecretsFn = func(_ context.Context, names []string) {
		cleaned = append(cleaned, names...)
	}
	t.Cleanup(func() { cleanupMigratedSecretsFn = origCleanup })

	prevBytes := []byte(`{"name":"dual-fail-app","image":"v1"}`)
	newBytes := []byte(`{"name":"dual-fail-app","image":"v2"}`)
	saveRawConfig(t, "dual-fail-app", string(prevBytes))

	release, err := AcquireLock(ctx, "dual-fail-app")
	require.NoError(t, err)
	defer release()

	tx, err := StageLocked(ctx, RecordInput{
		BaseName:        "dual-fail-app",
		IntendedBytes:   newBytes,
		PrevBytes:       prevBytes,
		HadPrev:         true,
		MigratedSecrets: []string{"KEEP_ME_SECRET"},
	})
	require.NoError(t, err)

	// Save the replacement config referencing KEEP_ME_SECRET and seal.
	saveRawConfig(t, "dual-fail-app", string(newBytes))
	require.NoError(t, SealLocked(ctx, tx))

	// Make the runconfigs directory read-only so restoring prevBytes during
	// RollbackLocked fails.
	pendingPath, err := hashedStatePath("import-pending", "dual-fail-app", ".json")
	require.NoError(t, err)
	cfgDir := filepath.Join(xdg.StateHome, "toolhive", "runconfigs")
	require.NoError(t, os.Chmod(cfgDir, 0o500))
	t.Cleanup(func() {
		_ = os.Chmod(cfgDir, 0o700)
	})

	rbErr := RollbackLocked(ctx, "dual-fail-app", tx.AttemptID)
	require.Error(t, rbErr)
	assert.Empty(t, cleaned, "migrated secrets must NOT be deleted when config restoration failed")

	// Pending journal must still be on disk for subsequent recovery once writable.
	_, statErr := os.Stat(pendingPath)
	assert.NoError(t, statErr, "staged recovery journal must be retained when rollback fails")

	// Once writable again, RollbackLocked succeeds and THEN cleans up the secret.
	require.NoError(t, os.Chmod(cfgDir, 0o700))
	require.NoError(t, RollbackLocked(ctx, "dual-fail-app", tx.AttemptID))
	assert.Equal(t, []string{"KEEP_ME_SECRET"}, cleaned)

	restored, exists, err := ReadCurrentSavedConfigBytes(ctx, "dual-fail-app")
	require.NoError(t, err)
	require.True(t, exists)
	assert.JSONEq(t, string(prevBytes), string(restored))
}
