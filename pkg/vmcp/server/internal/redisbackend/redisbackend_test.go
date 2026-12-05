// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisbackend

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetRequiresRedisStoragePackage(t *testing.T) {
	t.Parallel()

	_, err := Get()
	require.ErrorContains(t, err, "import github.com/stacklok/toolhive/pkg/vmcp/server/redisstorage")
}
