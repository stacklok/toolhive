// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBuildOutput_EnvValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		stream string
		want   string
	}{
		{
			name:   "Docker step",
			stream: `Step 2/17 : ENV NPM_TOKEN="npm_example secret=1"`,
			want:   `Step 2/17 : ENV NPM_TOKEN=[REDACTED]`,
		},
		{
			name:   "Podman step in a multi-stage build",
			stream: "[1/2] STEP 2/17: ENV NPM_TOKEN=\"npm_example_secret\"\n",
			want:   "[1/2] STEP 2/17: ENV NPM_TOKEN=[REDACTED]\n",
		},
		{
			name:   "several variables",
			stream: `Step 8/17 : ENV NODE_ENV=production     NPM_TOKEN=npm_example_secret`,
			want:   `Step 8/17 : ENV NODE_ENV=[REDACTED]`,
		},
		{
			name:   "several steps in one message, one with extra spaces",
			stream: "Step 2/17 : ENV NPM_TOKEN=\"npm_example_secret\"\nStep 3/17 : ENV   OTHER=\"value\"\n",
			want:   "Step 2/17 : ENV NPM_TOKEN=[REDACTED]\nStep 3/17 : ENV   OTHER=[REDACTED]\n",
		},
		{
			name:   "other instruction",
			stream: `Step 3/17 : COPY --from=builder /build /app`,
			want:   `Step 3/17 : COPY --from=builder /build /app`,
		},
		{
			name:   "output of a command",
			stream: "ENV KEY=value\n",
			want:   "ENV KEY=value\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var in, out bytes.Buffer
			require.NoError(t, json.NewEncoder(&in).Encode(map[string]string{"stream": tt.stream}))

			require.NoError(t, parseBuildOutput(&in, &out))
			assert.Equal(t, tt.want, out.String())
		})
	}
}
