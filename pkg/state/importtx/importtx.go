// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package importtx manages per-workload import transactions so --from-config
// persistence is serialized across processes, committed when a workload first
// reaches running, and safely rolled back via compare-and-swap on startup
// failure in both foreground and detached runs.
package importtx

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/adrg/xdg"

	"github.com/stacklok/toolhive-core/httperr"
	authsecrets "github.com/stacklok/toolhive/pkg/auth/secrets"
	"github.com/stacklok/toolhive/pkg/fileutils"
	"github.com/stacklok/toolhive/pkg/lockfile"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/state"
	workloaderrors "github.com/stacklok/toolhive/pkg/workloads/types/errors"
)

// ErrAttemptNotActive is returned by Claim when the pending import journal is
// absent or belongs to a different attempt ID (for example, committed or
// superseded). Callers must abort startup without rolling back the active state.
var ErrAttemptNotActive = errors.New("import attempt is no longer active")

// errCorruptPendingJournal marks an unparsable pending import journal so
// callers can treat it as abandoned instead of wedging future imports.
var errCorruptPendingJournal = errors.New("corrupt pending import journal")

const (
	// AttemptEnv carries the active import attempt identifier from a detached
	// parent process to the spawned child (`thv start <name> --foreground`).
	AttemptEnv = "TOOLHIVE_IMPORT_ATTEMPT_ID"

	// WorkloadEnv carries the target workload base name alongside AttemptEnv so
	// early child startup failures (before `restartSingleWorkload` runs) can
	// immediately roll back the pending import transaction.
	WorkloadEnv = "TOOLHIVE_IMPORT_WORKLOAD"

	statusesPrefix     = "toolhive/statuses"
	statusLockTimeout  = 5 * time.Second
	statusLockRetry    = 25 * time.Millisecond
	lockRetryDelay     = 25 * time.Millisecond
	lockAcquireTimeout = 30 * time.Second
	finalizeTimeout    = 15 * time.Second
)

// Transaction records the snapshot and ownership metadata for a single
// in-flight configuration import attempt.
type Transaction struct {
	AttemptID         string   `json:"attempt_id"`
	BaseName          string   `json:"base_name"`
	PID               int      `json:"pid"`
	ProcessCreateTime int64    `json:"process_create_time,omitempty"`
	Detached          bool     `json:"detached"`
	WrittenSHA256     string   `json:"written_sha256"`
	HadPrev           bool     `json:"had_prev"`
	PrevBytes         []byte   `json:"prev_bytes,omitempty"`
	HadPrevStatus     bool     `json:"had_prev_status"`
	PrevStatusBytes   []byte   `json:"prev_status_bytes,omitempty"`
	MigratedSecrets   []string `json:"migrated_secrets,omitempty"`
}

// RecordInput supplies the intended config bytes, prior config/status
// snapshots, and any newly created secret names recorded with an import
// transaction.
type RecordInput struct {
	BaseName        string
	IntendedBytes   []byte
	PrevBytes       []byte
	HadPrev         bool
	PrevStatusBytes []byte
	HadPrevStatus   bool
	MigratedSecrets []string
	Detached        bool
}

// IsPersistentStore reports whether the active run-configuration store persists
// files locally (false for KubernetesStore, which discards writes and always
// reports configurations as absent).
func IsPersistentStore() bool {
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	if err != nil {
		return false
	}
	_, isK8s := store.(*state.KubernetesStore)
	return !isK8s
}

// AcquireLock acquires a cross-process per-workload import lock for baseName.
func AcquireLock(ctx context.Context, baseName string) (func(), error) {
	lockPath, err := hashedStatePath("import-locks", baseName, ".lock")
	if err != nil {
		return nil, fmt.Errorf("failed to resolve import lock path: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(ctx, lockAcquireTimeout)
	defer cancel()

	lock, locked, err := lockfile.AcquireTrackedLock(lockCtx, lockPath, lockRetryDelay)
	if err != nil {
		return nil, err
	}
	if !locked {
		return nil, fmt.Errorf("timed out waiting for import lock on workload %q", baseName)
	}
	return func() {
		lockfile.ReleaseTrackedLock(lockPath, lock)
	}, nil
}

// HasPendingLocked reports whether a pending import journal file exists on disk
// for baseName. Callers should hold AcquireLock(baseName).
func HasPendingLocked(baseName string) bool {
	pendingPath, err := hashedStatePath("import-pending", baseName, ".json")
	if err != nil {
		return true
	}
	_, statErr := os.Stat(pendingPath)
	return statErr == nil || !os.IsNotExist(statErr)
}

// PrepareLocked inspects any existing pending import journal for baseName while
// the caller holds AcquireLock(baseName).
//   - If alreadyRunning is true, any leftover pending journal is cleared.
//   - If a pending import's owning process is still alive, an error is returned
//     so overlapping imports cannot snapshot uncommitted state.
//   - If a pending import's owning process is dead, its uncommitted state is
//     reconciled via compare-and-swap before the caller proceeds.
func PrepareLocked(ctx context.Context, baseName string, alreadyRunning bool) error {
	pending, pendingPath, err := readPending(baseName)
	if err != nil {
		if errors.Is(err, errCorruptPendingJournal) {
			slog.Warn("removing corrupt pending import journal", "workload", baseName, "error", err)
			removePendingFile(pendingPath)
			return nil
		}
		return fmt.Errorf("failed to inspect pending import state for %q: %w", baseName, err)
	}
	if pending == nil {
		return nil
	}
	if alreadyRunning {
		removePendingFile(pendingPath)
		return nil
	}
	if isTransactionOwnerAlive(pending) {
		return httperr.WithCode(
			fmt.Errorf(
				"import for workload %q is already in progress (pid %d); wait for it to finish",
				baseName, pending.PID,
			),
			http.StatusConflict,
		)
	}

	if _, _, err := restoreIfOwnedLocked(ctx, pending); err != nil {
		return fmt.Errorf("failed to recover previous configuration for %q from pending import journal: %w", baseName, err)
	}
	removePendingFile(pendingPath)
	return nil
}

// CheckNoPendingLocked verifies that no pending import journal blocks a
// non-import mutation (such as MoveToGroup) while the caller holds
// AcquireLock(baseName). Unlike PrepareLocked, CheckNoPendingLocked never rolls
// back or deletes saved configurations: if an interrupted import journal is
// present with a dead PID, it returns 409 Conflict and leaves both the saved
// configuration and the journal untouched.
func CheckNoPendingLocked(baseName string, alreadyRunning bool) error {
	pending, pendingPath, err := readPending(baseName)
	if err != nil {
		if errors.Is(err, errCorruptPendingJournal) {
			slog.Warn("removing corrupt pending import journal", "workload", baseName, "error", err)
			removePendingFile(pendingPath)
			return nil
		}
		return fmt.Errorf("failed to inspect pending import state for %q: %w", baseName, err)
	}
	if pending == nil {
		return nil
	}
	if alreadyRunning {
		removePendingFile(pendingPath)
		return nil
	}
	if isTransactionOwnerAlive(pending) {
		return httperr.WithCode(
			fmt.Errorf(
				"import for workload %q is already in progress (pid %d); wait for it to finish",
				baseName, pending.PID,
			),
			http.StatusConflict,
		)
	}
	return httperr.WithCode(
		fmt.Errorf(
			"workload %q has an interrupted pending import (pid %d is no longer running); "+
				"retry the import or start/remove the workload before modifying it",
			baseName, pending.PID,
		),
		http.StatusConflict,
	)
}

// RollbackOutcome describes the result of rolling back an import attempt while
// holding the per-workload import lock.
type RollbackOutcome struct {
	// Restored is true only when attemptID was still the active pending
	// transaction, still owned the persisted saved configuration (not
	// superseded by another writer or live supervisor), and rollback completed
	// without error.
	Restored bool
	// HadPrev is true when a previous saved configuration existed before the
	// rolled-back import attempt.
	HadPrev bool
	// IsRemote is true when the rolled-back saved configuration had a non-empty
	// remote_url (so no local container could have been deployed by this attempt).
	IsRemote bool
}

// StageLocked writes a durable write-ahead recovery journal—including the
// SHA-256 digest of in.IntendedBytes—before the caller overwrites baseName's
// persisted RunConfig via SaveState. Persisting the intended digest up front
// guarantees that a crash before SealLocked can recover only the crashed
// import's exact bytes and can never overwrite or delete a configuration saved
// by a subsequent ordinary `thv run`.
func StageLocked(_ context.Context, in RecordInput) (*Transaction, error) {
	if len(in.IntendedBytes) == 0 {
		return nil, fmt.Errorf("failed to stage pending import journal for %q: intended configuration bytes are required", in.BaseName)
	}
	pid := os.Getpid()
	tx := &Transaction{
		AttemptID:         newAttemptID(),
		BaseName:          in.BaseName,
		PID:               pid,
		ProcessCreateTime: processCreateTime(pid),
		Detached:          in.Detached,
		WrittenSHA256:     sha256Hex(in.IntendedBytes),
		HadPrev:           in.HadPrev,
		PrevBytes:         in.PrevBytes,
		HadPrevStatus:     in.HadPrevStatus,
		PrevStatusBytes:   in.PrevStatusBytes,
		MigratedSecrets:   append([]string(nil), in.MigratedSecrets...),
	}
	if err := writePending(tx); err != nil {
		return nil, fmt.Errorf("failed to stage pending import journal: %w", err)
	}
	return tx, nil
}

// SealLocked verifies that baseName's persisted RunConfig exists on disk after
// SaveState and still matches the staged tx.WrittenSHA256 while the caller
// holds AcquireLock(baseName). SealLocked never adopts unexpected bytes from
// another writer: if the persisted file is missing or its digest does not match
// tx.WrittenSHA256, SealLocked invokes RollbackLocked (which leaves any
// superseding configuration intact and removes only this attempt's stale
// journal) and returns an error.
func SealLocked(ctx context.Context, tx *Transaction) error {
	if tx == nil || tx.BaseName == "" {
		return nil
	}
	writtenBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, tx.BaseName)
	if err != nil || !exists {
		sealErr := fmt.Errorf("failed to verify saved run configuration for %q: saved configuration file not found", tx.BaseName)
		if err != nil {
			sealErr = fmt.Errorf("failed to verify saved run configuration for %q: %w", tx.BaseName, err)
		}
		if rbErr := RollbackLocked(ctx, tx.BaseName, tx.AttemptID); rbErr != nil {
			return fmt.Errorf("%w (rollback also failed: %w)", sealErr, rbErr)
		}
		return sealErr
	}

	if sha256Hex(writtenBytes) != tx.WrittenSHA256 {
		sealErr := fmt.Errorf("saved run configuration for %q was modified concurrently before sealing import transaction", tx.BaseName)
		if rbErr := RollbackLocked(ctx, tx.BaseName, tx.AttemptID); rbErr != nil {
			return fmt.Errorf("%w (rollback also failed: %w)", sealErr, rbErr)
		}
		return sealErr
	}

	return nil
}

// RecordLocked hashes the just-saved run configuration for in.BaseName and
// writes a pending import journal while the caller holds AcquireLock(baseName).
// Prefer StageLocked before SaveState followed by SealLocked after SaveState
// for crash-safe write-ahead recovery.
func RecordLocked(ctx context.Context, in RecordInput) (*Transaction, error) {
	writtenBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, in.BaseName)
	if err != nil || !exists {
		readErr := fmt.Errorf("failed to verify saved run configuration for %q: saved configuration file not found", in.BaseName)
		if err != nil {
			readErr = fmt.Errorf("failed to verify saved run configuration for %q: %w", in.BaseName, err)
		}
		if restoreErr := RestoreState(ctx, in.BaseName, in.PrevBytes, in.HadPrev); restoreErr != nil {
			slog.Warn("failed to restore saved config after readback failure", "workload", in.BaseName, "error", restoreErr)
			return nil, fmt.Errorf("%w (rollback also failed: %w)", readErr, restoreErr)
		}
		cleanupMigratedSecretsFn(ctx, in.MigratedSecrets)
		return nil, readErr
	}

	pid := os.Getpid()
	tx := &Transaction{
		AttemptID:         newAttemptID(),
		BaseName:          in.BaseName,
		PID:               pid,
		ProcessCreateTime: processCreateTime(pid),
		Detached:          in.Detached,
		WrittenSHA256:     sha256Hex(writtenBytes),
		HadPrev:           in.HadPrev,
		PrevBytes:         in.PrevBytes,
		HadPrevStatus:     in.HadPrevStatus,
		PrevStatusBytes:   in.PrevStatusBytes,
		MigratedSecrets:   append([]string(nil), in.MigratedSecrets...),
	}
	if err := writePending(tx); err != nil {
		writeErr := fmt.Errorf("failed to record pending import journal: %w", err)
		if _, _, restoreErr := restoreIfOwnedLocked(ctx, tx); restoreErr != nil {
			slog.Warn("failed to restore saved config after journal write failure", "workload", in.BaseName, "error", restoreErr)
			return nil, fmt.Errorf("%w (rollback also failed: %w)", writeErr, restoreErr)
		}
		return nil, writeErr
	}
	return tx, nil
}

// UpdatePIDLocked updates the owning PID of attemptID while the caller still
// holds AcquireLock(baseName) (used by a detached parent to record the spawned
// child PID before releasing the lock).
func UpdatePIDLocked(baseName, attemptID string, pid int) error {
	if baseName == "" || attemptID == "" || pid <= 0 {
		return nil
	}
	pending, _, err := readPending(baseName)
	if err != nil {
		return err
	}
	if pending == nil || pending.AttemptID != attemptID {
		return fmt.Errorf("pending import attempt %q for workload %q is no longer active", attemptID, baseName)
	}
	pending.PID = pid
	pending.ProcessCreateTime = processCreateTime(pid)
	return writePending(pending)
}

// Claim verifies that attemptID is still the active pending import for baseName
// and records the current process PID as its owner. Detached children must call
// Claim before starting the workload and abort if Claim returns an error.
func Claim(ctx context.Context, baseName, attemptID string) error {
	if baseName == "" || attemptID == "" {
		return nil
	}
	releaseLock, err := AcquireLock(ctx, baseName)
	if err != nil {
		return fmt.Errorf("failed to acquire import lock to claim attempt for %q: %w", baseName, err)
	}
	defer releaseLock()

	pending, _, err := readPending(baseName)
	if err != nil {
		return fmt.Errorf("failed to inspect pending import attempt for %q: %w", baseName, err)
	}
	if pending == nil || pending.AttemptID != attemptID {
		return fmt.Errorf("%w: detached import attempt %q for workload %q", ErrAttemptNotActive, attemptID, baseName)
	}
	pid := os.Getpid()
	pending.PID = pid
	pending.ProcessCreateTime = processCreateTime(pid)
	if err := writePending(pending); err != nil {
		return fmt.Errorf("failed to claim pending import attempt for %q: %w", baseName, err)
	}
	return nil
}

// Commit marks any pending import transaction for baseName as committed by
// removing its journal under an uncancelled bounded context. It is a fast
// no-op (without taking a lock) when no pending journal exists. Callers invoke
// Commit on the first successful transition to WorkloadStatusRunning so later
// shutdowns or operational failures can never roll back a successful import.
func Commit(baseName string) {
	if baseName == "" {
		return
	}
	pendingPath, err := hashedStatePath("import-pending", baseName, ".json")
	if err != nil {
		return
	}
	if _, statErr := os.Stat(pendingPath); os.IsNotExist(statErr) {
		return
	}

	opCtx, cancel := context.WithTimeout(context.Background(), finalizeTimeout)
	defer cancel()
	releaseLock, err := AcquireLock(opCtx, baseName)
	if err != nil {
		slog.Warn("failed to acquire import lock to commit transaction", "workload", baseName, "error", err)
		return
	}
	defer releaseLock()

	pending, _, readErr := readPending(baseName)
	if readErr != nil {
		if errors.Is(readErr, errCorruptPendingJournal) {
			slog.Warn("removing corrupt pending import journal on commit", "workload", baseName, "error", readErr)
			removePendingFile(pendingPath)
		}
		return
	}
	if pending == nil {
		return
	}
	if pending.PID == os.Getpid() {
		removePendingFile(pendingPath)
		return
	}
	// If a previous import process died before committing and a subsequent
	// start succeeded (either with the imported configuration or with a new
	// configuration saved by an ordinary `thv run`), clear the stale journal so
	// later imports cannot mistake it for an active rollback target.
	if !isTransactionOwnerAlive(pending) {
		currentBytes, exists, err := ReadCurrentSavedConfigBytes(opCtx, baseName)
		if err == nil && exists &&
			(sha256Hex(currentBytes) == pending.WrittenSHA256 || !isPreImportConfig(pending, currentBytes, exists)) {
			removePendingFile(pendingPath)
		}
	}
}

// RemoveForWorkload removes any pending import journal for baseName without
// rolling back saved state. Callers use it when the workload is deleted and
// when a user stop ends an import before it reaches running, so the imported
// configuration is kept. It is a fast no-op when no journal exists.
func RemoveForWorkload(baseName string) {
	if baseName == "" {
		return
	}
	pendingPath, err := hashedStatePath("import-pending", baseName, ".json")
	if err != nil {
		return
	}
	if _, statErr := os.Stat(pendingPath); os.IsNotExist(statErr) {
		return
	}

	opCtx, cancel := context.WithTimeout(context.Background(), finalizeTimeout)
	defer cancel()
	releaseLock, err := AcquireLock(opCtx, baseName)
	if err != nil {
		slog.Warn("failed to acquire import lock to remove journal on delete", "workload", baseName, "error", err)
		return
	}
	defer releaseLock()

	removePendingFile(pendingPath)
}

// Clear removes the pending journal for attemptID under an uncancelled bounded
// context without rolling back saved state.
func Clear(baseName, attemptID string) {
	if baseName == "" || attemptID == "" {
		return
	}
	opCtx, cancel := context.WithTimeout(context.Background(), finalizeTimeout)
	defer cancel()
	releaseLock, err := AcquireLock(opCtx, baseName)
	if err != nil {
		slog.Warn("failed to acquire import lock to clear transaction", "workload", baseName, "error", err)
		return
	}
	defer releaseLock()

	pending, pendingPath, err := readPending(baseName)
	if err != nil || pending == nil || pending.AttemptID != attemptID {
		return
	}
	removePendingFile(pendingPath)
}

// Rollback restores the prior saved configuration (or deletes the newly written
// configuration) under an uncancelled bounded context, only if attemptID is
// still pending and the persisted bytes still match WrittenSHA256. If
// restoration fails, the pending journal is retained so its recovery snapshot
// is not lost.
func Rollback(baseName, attemptID string) error {
	_, err := RollbackWithOutcome(baseName, attemptID)
	return err
}

// RollbackWithOutcome performs Rollback under AcquireLock(baseName) and returns
// a RollbackOutcome describing whether attemptID actually owned and restored
// the workload's persisted configuration. Callers use this outcome to decide
// whether container cleanup is safe without a TOCTOU gap outside the lock.
func RollbackWithOutcome(baseName, attemptID string) (RollbackOutcome, error) {
	if baseName == "" || attemptID == "" {
		return RollbackOutcome{}, nil
	}
	opCtx, cancel := context.WithTimeout(context.Background(), finalizeTimeout)
	defer cancel()
	releaseLock, err := AcquireLock(opCtx, baseName)
	if err != nil {
		slog.Warn("failed to acquire import lock for rollback", "workload", baseName, "error", err)
		return RollbackOutcome{}, err
	}
	defer releaseLock()

	return RollbackLockedWithOutcome(opCtx, baseName, attemptID)
}

// RollbackLocked performs the compare-and-swap rollback for attemptID while
// the caller already holds AcquireLock(baseName). The pending journal is only
// removed once restoration succeeds or a superseding write/deletion is
// confirmed.
func RollbackLocked(ctx context.Context, baseName, attemptID string) error {
	_, err := RollbackLockedWithOutcome(ctx, baseName, attemptID)
	return err
}

// RollbackLockedWithOutcome performs RollbackLocked and returns the atomic
// ownership and restoration outcome.
func RollbackLockedWithOutcome(ctx context.Context, baseName, attemptID string) (RollbackOutcome, error) {
	pending, pendingPath, err := readPending(baseName)
	if err != nil {
		if errors.Is(err, errCorruptPendingJournal) {
			slog.Warn("removing corrupt pending import journal during rollback", "workload", baseName, "error", err)
			removePendingFile(pendingPath)
			return RollbackOutcome{}, nil
		}
		slog.Warn("failed to read pending import journal for rollback", "workload", baseName, "error", err)
		return RollbackOutcome{}, err
	}
	if pending == nil || pending.AttemptID != attemptID {
		return RollbackOutcome{}, nil
	}
	restored, isRemote, err := restoreIfOwnedLocked(ctx, pending)
	if err != nil {
		slog.Warn("failed to restore saved config during import rollback; retaining recovery journal",
			"workload", baseName, "error", err)
		return RollbackOutcome{}, err
	}
	removePendingFile(pendingPath)
	return RollbackOutcome{
		Restored: restored,
		HadPrev:  pending.HadPrev,
		IsRemote: isRemote,
	}, nil
}

// ReadCurrentSavedConfigBytes returns the raw bytes of the persisted RunConfig
// for baseName, or (nil, false, nil) when it does not exist.
func ReadCurrentSavedConfigBytes(ctx context.Context, baseName string) ([]byte, bool, error) {
	reader, err := state.LoadRunConfigJSON(ctx, baseName)
	if err != nil {
		if errors.Is(err, workloaderrors.ErrRunConfigNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	data, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if readErr != nil {
		return nil, false, readErr
	}
	return data, true, nil
}

// RestoreState overwrites baseName's persisted RunConfig with prevBytes (or
// deletes it when hadPrev is false).
func RestoreState(ctx context.Context, baseName string, prevBytes []byte, hadPrev bool) error {
	if baseName == "" {
		return nil
	}
	if !hadPrev {
		if err := state.DeleteSavedRunConfig(ctx, baseName); err != nil {
			slog.Warn("failed to remove saved state after failed import", "workload", baseName, "error", err)
			return err
		}
		return nil
	}
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	if err != nil {
		slog.Warn("failed to open state store to restore saved config after failed import", "workload", baseName, "error", err)
		return err
	}
	writer, err := store.GetWriter(ctx, baseName)
	if err != nil {
		slog.Warn("failed to open saved config writer to restore state after failed import", "workload", baseName, "error", err)
		return err
	}
	if _, err := writer.Write(prevBytes); err != nil {
		_ = state.AbortWriter(writer)
		slog.Warn("failed to write restored saved config after failed import", "workload", baseName, "error", err)
		return err
	}
	if err := writer.Close(); err != nil {
		slog.Warn("failed to close restored saved config after failed import", "workload", baseName, "error", err)
		return err
	}
	return nil
}

func isRemoteRunConfigBytes(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	var meta struct {
		RemoteURL string `json:"remote_url"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return false
	}
	return len(bytes.TrimSpace([]byte(meta.RemoteURL))) > 0
}

func restoreIfOwnedLocked(ctx context.Context, tx *Transaction) (restored bool, isRemote bool, err error) {
	if tx == nil || tx.BaseName == "" {
		return false, false, nil
	}
	currentBytes, exists, err := ReadCurrentSavedConfigBytes(ctx, tx.BaseName)
	if err != nil {
		return false, false, fmt.Errorf("failed to inspect current saved config for %q before rollback: %w", tx.BaseName, err)
	}
	owned, needsConfigRestore := evaluateConfigRestore(tx, currentBytes, exists)
	if !owned {
		return false, false, nil
	}
	if needsConfigRestore {
		superseded, err := restoreStatusFileIfOwned(ctx, tx)
		if err != nil {
			return false, false, err
		}
		if superseded {
			// Another live supervisor owns this workload; skip restoring/deleting
			// its saved RunConfig and migrated secrets.
			return false, false, nil
		}
		isRemote = isRemoteRunConfigBytes(currentBytes)
		if err := RestoreState(ctx, tx.BaseName, tx.PrevBytes, tx.HadPrev); err != nil {
			return false, false, err
		}
	}
	cleanupMigratedSecretsFn(ctx, tx.MigratedSecrets)
	return needsConfigRestore, isRemote, nil
}

func evaluateConfigRestore(tx *Transaction, currentBytes []byte, exists bool) (owned, needsRestore bool) {
	if tx.WrittenSHA256 == "" {
		return false, false
	}
	if exists && sha256Hex(currentBytes) == tx.WrittenSHA256 {
		return true, true
	}
	// If the process crashed after StageLocked before SaveState persisted the
	// replacement config, the persisted config is still strictly in its
	// pre-import state. Clean up newly migrated secrets without overwriting
	// config or status files.
	if isPreImportConfig(tx, currentBytes, exists) {
		return true, false
	}
	return false, false
}

func isPreImportConfig(tx *Transaction, currentBytes []byte, exists bool) bool {
	if tx.HadPrev {
		return exists && bytes.Equal(currentBytes, tx.PrevBytes)
	}
	return !exists
}

// ReadCurrentStatusBytes returns the raw JSON bytes of baseName's persisted
// status file, or (nil, false, nil) when no status file exists.
func ReadCurrentStatusBytes(ctx context.Context, baseName string) ([]byte, bool, error) {
	if baseName == "" {
		return nil, false, nil
	}
	statusPath, lockPath, err := statusFilePaths(baseName)
	if err != nil {
		return nil, false, err
	}
	if _, statErr := os.Stat(statusPath); os.IsNotExist(statErr) {
		return nil, false, nil
	}

	release, err := acquireStatusFileLock(ctx, lockPath)
	if err != nil {
		return nil, false, err
	}
	defer release()

	// #nosec G304 - path is derived from xdg.DataFile and validated workload name
	data, err := os.ReadFile(filepath.Clean(statusPath))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

// cleanupMigratedSecretsFn is indirected so unit tests can assert that
// migrated secrets are only cleaned up after state restoration succeeds.
var cleanupMigratedSecretsFn = CleanupMigratedSecrets

// CleanupMigratedSecrets best-effort deletes secrets created during a failed
// import attempt so they are not left orphaned in the secrets provider.
func CleanupMigratedSecrets(ctx context.Context, secretNames []string) {
	if len(secretNames) == 0 {
		return
	}
	secretManager, err := authsecrets.GetSecretsManager()
	if err != nil || !secretManager.Capabilities().CanDelete {
		return
	}
	for _, name := range secretNames {
		if name == "" {
			continue
		}
		if delErr := secretManager.DeleteSecret(ctx, name); delErr != nil {
			slog.Warn("failed to clean up migrated secret after failed import", "secret", name, "error", delErr)
		}
	}
}

func restoreStatusFileIfOwned(ctx context.Context, tx *Transaction) (bool, error) {
	statusPath, lockPath, err := statusFilePaths(tx.BaseName)
	if err != nil {
		return false, err
	}
	if !tx.HadPrevStatus {
		if _, statErr := os.Stat(statusPath); os.IsNotExist(statErr) {
			return false, nil
		}
	}

	if err := os.MkdirAll(filepath.Dir(statusPath), 0o750); err != nil {
		return false, fmt.Errorf("failed to prepare status directory for rollback: %w", err)
	}
	release, err := acquireStatusFileLock(ctx, lockPath)
	if err != nil {
		return false, err
	}
	defer release()

	ownedByOther, err := statusOwnedByOtherLiveSupervisor(statusPath, tx.PID)
	if err != nil {
		return false, fmt.Errorf("failed to inspect current status file for %q before rollback: %w", tx.BaseName, err)
	}
	if ownedByOther {
		return true, nil
	}

	if !tx.HadPrevStatus {
		if err := os.Remove(statusPath); err != nil && !os.IsNotExist(err) {
			return false, fmt.Errorf("failed to remove status file for %q during rollback: %w", tx.BaseName, err)
		}
		return false, nil
	}

	if err := atomicWriteFile(statusPath, tx.PrevStatusBytes, 0o600); err != nil {
		return false, fmt.Errorf("failed to restore status file for %q during rollback: %w", tx.BaseName, err)
	}
	return false, nil
}

// statusOwnedByOtherLiveSupervisor reports whether statusPath currently records
// a live supervisor process distinct from both txPID and the current process.
func statusOwnedByOtherLiveSupervisor(statusPath string, txPID int) (bool, error) {
	// #nosec G304 - path is derived from xdg.DataFile and validated workload name
	currentData, err := os.ReadFile(filepath.Clean(statusPath))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	var currentStatus struct {
		ProcessID         int   `json:"process_id"`
		ProcessCreateTime int64 `json:"process_create_time,omitempty"`
	}
	if json.Unmarshal(currentData, &currentStatus) != nil || currentStatus.ProcessID <= 0 {
		return false, nil
	}
	pid := currentStatus.ProcessID
	return pid != txPID && pid != os.Getpid() &&
		process.IsAliveWithCreateTime(pid, currentStatus.ProcessCreateTime), nil
}

func statusFilePaths(baseName string) (string, string, error) {
	sanitized := strings.ReplaceAll(baseName, "/", "-")
	if err := fileutils.ValidateWorkloadNameForPath(sanitized); err != nil {
		return "", "", fmt.Errorf("invalid workload name %q: %w", baseName, err)
	}
	baseDir, err := xdg.DataFile(statusesPrefix)
	if err != nil {
		return "", "", fmt.Errorf("failed to resolve statuses directory: %w", err)
	}
	return filepath.Join(baseDir, sanitized+".json"), filepath.Join(baseDir, sanitized+".lock"), nil
}

func acquireStatusFileLock(ctx context.Context, lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o750); err != nil {
		return nil, fmt.Errorf("failed to create status lock directory: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(ctx, statusLockTimeout)
	defer cancel()
	lock, locked, err := lockfile.AcquireTrackedLock(lockCtx, lockPath, statusLockRetry)
	if err != nil {
		return nil, err
	}
	if !locked {
		return nil, fmt.Errorf("timed out waiting for status lock %q", lockPath)
	}
	return func() {
		lockfile.ReleaseTrackedLock(lockPath, lock)
	}, nil
}

func hashedStatePath(subdir, baseName, ext string) (string, error) {
	sum := sha256.Sum256([]byte(baseName))
	return xdg.StateFile(filepath.Join("toolhive", subdir, hex.EncodeToString(sum[:16])+ext))
}

func newAttemptID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("import-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

func readPending(baseName string) (*Transaction, string, error) {
	path, err := hashedStatePath("import-pending", baseName, ".json")
	if err != nil {
		return nil, "", err
	}
	// #nosec G304 - path is derived from xdg.StateFile and sha256 hash
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, path, nil
		}
		return nil, path, err
	}
	var tx Transaction
	if err := json.Unmarshal(data, &tx); err != nil {
		return nil, path, fmt.Errorf("%w: %w", errCorruptPendingJournal, err)
	}
	return &tx, path, nil
}

func writePending(tx *Transaction) error {
	path, err := hashedStatePath("import-pending", tx.BaseName, ".json")
	if err != nil {
		return err
	}
	data, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, data, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	cleanPath := filepath.Clean(path)
	dir := filepath.Dir(cleanPath)
	tmpFile, err := os.CreateTemp(dir, ".import-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(perm); err != nil {
		cleanupTmp()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanupTmp()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		cleanupTmp()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func removePendingFile(path string) {
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		slog.Warn("failed to remove pending import journal", "path", path, "error", err)
	}
}

func processCreateTime(pid int) int64 {
	return process.CreateTime(pid)
}

func isTransactionOwnerAlive(tx *Transaction) bool {
	if tx == nil {
		return false
	}
	return process.IsAliveWithCreateTime(tx.PID, tx.ProcessCreateTime)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
