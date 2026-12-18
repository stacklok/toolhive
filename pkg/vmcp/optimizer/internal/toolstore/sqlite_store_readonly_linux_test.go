// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package toolstore

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// readOnlySetupFailed is the child exit code when the read-only mounts could
// not be set up. It is distinct from a test failure (1).
const readOnlySetupFailed = 97

// runInReadOnlyFilesystem re-executes this test binary in a new user and mount
// namespace, where the child makes every mount read-only before running the
// test body. The mounts belong to that namespace only, so the host filesystem
// stays writable. Where the kernel does not allow unprivileged user
// namespaces, the test is skipped rather than passed without checking.
func runInReadOnlyFilesystem(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), exe,
		"-test.run=^TestSQLiteToolStore_SearchWithoutWritableTempDir$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), readOnlyTempEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	t.Logf("child output:\n%s", out)
	if err != nil && len(out) == 0 {
		t.Skipf("could not start the test in a user and mount namespace: %v", err)
	}
	require.NoError(t, err, "search failed when SQLite had no writable temporary directory")
	require.Contains(t, string(out), "--- PASS: TestSQLiteToolStore_SearchWithoutWritableTempDir")
}

// makeFilesystemReadOnly is called by the child before it runs any test. It
// bind-mounts the root onto itself and remounts it recursively read-only, so
// /tmp, /var/tmp and the working directory all reject new files.
func makeFilesystemReadOnly() error {
	if err := syscall.Mount("/", "/", "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind root: %w", err)
	}
	if err := syscall.Mount("/", "/", "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("remount root read-only: %w", err)
	}
	return nil
}

func TestMain(m *testing.M) {
	if os.Getenv(readOnlyTempEnv) == "1" {
		if err := makeFilesystemReadOnly(); err != nil {
			fmt.Fprintf(os.Stderr, "read-only setup failed: %v\n", err)
			os.Exit(readOnlySetupFailed)
		}
	}
	os.Exit(m.Run())
}
