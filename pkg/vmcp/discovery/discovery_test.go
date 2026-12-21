// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewRuntimeDiscovererRequiresEnvironmentPackage(t *testing.T) {
	t.Parallel()

	_, err := NewRuntimeDiscoverer(t.Context())
	require.ErrorContains(t, err, "import github.com/stacklok/toolhive/pkg/vmcp/discovery/environment")
}
