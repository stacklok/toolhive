// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package process

import (
	"math"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCreateTimeAndIsAliveWithCreateTime(t *testing.T) {
	t.Parallel()

	assert.Equal(t, int64(0), CreateTime(0))
	assert.Equal(t, int64(0), CreateTime(-1))
	assert.False(t, IsAliveWithCreateTime(0, 0))
	assert.False(t, IsAliveWithCreateTime(-1, 0))
	assert.False(t, MatchesCreateTime(0, 0))
	assert.False(t, MatchesCreateTime(-1, 0))
	if math.MaxInt > math.MaxInt32 {
		maxInt32 := math.MaxInt32
		overMax := maxInt32 + 1
		assert.Equal(t, int64(0), CreateTime(overMax))
		assert.False(t, IsAliveWithCreateTime(overMax, 0))
		assert.False(t, MatchesCreateTime(overMax, 0))
	}

	selfPID := os.Getpid()
	ct := CreateTime(selfPID)
	assert.Greater(t, ct, int64(0))
	assert.True(t, IsAliveWithCreateTime(selfPID, 0))
	assert.True(t, IsAliveWithCreateTime(selfPID, ct))
	assert.True(t, IsAliveWithCreateTime(selfPID, ct-1000))
	assert.True(t, IsAliveWithCreateTime(selfPID, ct+1000))
	assert.True(t, IsAliveWithCreateTime(selfPID, ct-createTimeToleranceMs))
	assert.True(t, IsAliveWithCreateTime(selfPID, ct+createTimeToleranceMs))
	assert.False(t, IsAliveWithCreateTime(selfPID, ct-createTimeToleranceMs-1))
	assert.False(t, IsAliveWithCreateTime(selfPID, ct+createTimeToleranceMs+1))

	assert.True(t, MatchesCreateTime(selfPID, 0))
	assert.True(t, MatchesCreateTime(selfPID, ct))
	assert.True(t, MatchesCreateTime(selfPID, ct-createTimeToleranceMs))
	assert.True(t, MatchesCreateTime(selfPID, ct+createTimeToleranceMs))
	assert.False(t, MatchesCreateTime(selfPID, ct-createTimeToleranceMs-1))
	assert.False(t, MatchesCreateTime(selfPID, ct+createTimeToleranceMs+1))
}
