// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package workloads

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDetachedOAuthWindowsCleanup(t *testing.T) {
	t.Parallel()
	writer, err := os.CreateTemp(t.TempDir(), "prompt")
	require.NoError(t, err)
	closed := make(chan error, 1)
	time.AfterFunc(75*time.Millisecond, func() { closed <- writer.Close() })
	oauthPrompt{path: writer.Name()}.remove()
	require.NoError(t, <-closed)
	require.NoFileExists(t, writer.Name())
}
