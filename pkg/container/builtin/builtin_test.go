// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package builtin_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/container"
	_ "github.com/stacklok/toolhive/pkg/container/builtin"
	"github.com/stacklok/toolhive/pkg/container/docker"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
)

func TestRegistersBuiltinRuntimes(t *testing.T) {
	t.Parallel()

	runtimes := container.NewFactory().ListRuntimes()
	require.Len(t, runtimes, 2)
	require.Equal(t, 100, runtimes[docker.RuntimeName].Priority)
	require.Equal(t, 200, runtimes[kubernetes.RuntimeName].Priority)
}
