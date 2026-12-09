// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// paramHeaderCheckSchema annotates a string, an integer, a boolean and an
// array element, and leaves one string parameter unannotated.
func paramHeaderCheckSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"region": map[string]any{"type": "string", XMCPHeaderAnnotation: "Region"},
			"count":  map[string]any{"type": "integer", XMCPHeaderAnnotation: "Count"},
			"dry":    map[string]any{"type": "boolean", XMCPHeaderAnnotation: "Dry"},
			"tags": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "string", XMCPHeaderAnnotation: "Tag"},
			},
			"note": map[string]any{"type": "string"},
		},
	}
}

func sentinel(v string) string {
	return sentinelPrefix + base64.StdEncoding.EncodeToString([]byte(v)) + sentinelSuffix
}

func TestCheckParamHeaders(t *testing.T) {
	t.Parallel()

	type want struct {
		header string
		reason requestHeaderMismatchReason
	}
	tests := []struct {
		name    string
		args    map[string]any
		headers map[string][]string
		want    *want // nil: accepted
	}{
		{
			name: "every annotated header matches",
			args: map[string]any{"region": "eu-west-1", "count": float64(42), "dry": true, "note": "x"},
			headers: map[string][]string{
				"Mcp-Param-Region": {"eu-west-1"}, "Mcp-Param-Count": {"42"}, "Mcp-Param-Dry": {"true"},
			},
		},
		{
			name:    "Base64 sentinel form of a plain value matches",
			args:    map[string]any{"region": "eu-west-1"},
			headers: map[string][]string{"Mcp-Param-Region": {sentinel("eu-west-1")}},
		},
		{
			name:    "non-ASCII value sent in the sentinel form matches",
			args:    map[string]any{"region": "Zürich"},
			headers: map[string][]string{"Mcp-Param-Region": {sentinel("Zürich")}},
		},
		{
			name:    "empty string sent in the sentinel form matches",
			args:    map[string]any{"region": ""},
			headers: map[string][]string{"Mcp-Param-Region": {sentinel("")}},
		},
		{
			name: "absent and null arguments need no header",
			args: map[string]any{"region": nil},
		},
		{
			name:    "headers of unannotated parameters and array elements are ignored",
			args:    map[string]any{"note": "x", "tags": []any{"a"}},
			headers: map[string][]string{"Mcp-Param-Note": {"y"}, "Mcp-Param-Tag": {"b"}},
		},
		{
			name:    "an unrenderable argument is left to header derivation",
			args:    map[string]any{"count": 1.5},
			headers: map[string][]string{"Mcp-Param-Count": {"2"}},
		},
		{
			name:    "string mismatch",
			args:    map[string]any{"region": "eu-west-1"},
			headers: map[string][]string{"Mcp-Param-Region": {"us-east-1"}},
			want:    &want{"Mcp-Param-Region", headerMismatchReasonValue},
		},
		{
			name:    "sentinel-encoded mismatch",
			args:    map[string]any{"region": "eu-west-1"},
			headers: map[string][]string{"Mcp-Param-Region": {sentinel("us-east-1")}},
			want:    &want{"Mcp-Param-Region", headerMismatchReasonValue},
		},
		{
			name:    "integer mismatch",
			args:    map[string]any{"count": float64(42)},
			headers: map[string][]string{"Mcp-Param-Count": {"43"}},
			want:    &want{"Mcp-Param-Count", headerMismatchReasonValue},
		},
		{
			name:    "boolean mismatch",
			args:    map[string]any{"dry": true},
			headers: map[string][]string{"Mcp-Param-Dry": {"false"}},
			want:    &want{"Mcp-Param-Dry", headerMismatchReasonValue},
		},
		{
			name:    "header missing for a present argument",
			args:    map[string]any{"region": "eu-west-1", "count": float64(1)},
			headers: map[string][]string{"Mcp-Param-Region": {"eu-west-1"}},
			want:    &want{"Mcp-Param-Count", headerMismatchReasonMissing},
		},
		{
			name:    "header sent for an absent argument",
			args:    map[string]any{},
			headers: map[string][]string{"Mcp-Param-Region": {"eu-west-1"}},
			want:    &want{"Mcp-Param-Region", headerMismatchReasonValue},
		},
		{
			name:    "header sent for a null argument",
			args:    map[string]any{"region": nil},
			headers: map[string][]string{"Mcp-Param-Region": {"eu-west-1"}},
			want:    &want{"Mcp-Param-Region", headerMismatchReasonValue},
		},
		{
			name:    "header repeated",
			args:    map[string]any{"region": "eu-west-1"},
			headers: map[string][]string{"Mcp-Param-Region": {"eu-west-1", "us-east-1"}},
			want:    &want{"Mcp-Param-Region", headerMismatchReasonMalformed},
		},
		{
			name:    "sentinel with an invalid Base64 payload",
			args:    map[string]any{"region": "eu-west-1"},
			headers: map[string][]string{"Mcp-Param-Region": {sentinelPrefix + "!!!" + sentinelSuffix}},
			want:    &want{"Mcp-Param-Region", headerMismatchReasonMalformed},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			header := http.Header{}
			for name, values := range tc.headers {
				for _, v := range values {
					header.Add(name, v)
				}
			}

			err := CheckParamHeaders(paramHeaderCheckSchema(), tc.args, header)
			if tc.want == nil {
				assert.NoError(t, err)
				return
			}
			var mismatch *RequestHeaderMismatchError
			require.True(t, errors.As(err, &mismatch), "want a *RequestHeaderMismatchError, got %v", err)
			assert.Equal(t, tc.want.header, mismatch.Header)
			assert.Equal(t, tc.want.reason, mismatch.reason)
			assert.Equal(t, CodeHeaderMismatch, mismatch.Code())
		})
	}
}

func TestCheckParamHeaders_NoAnnotationsOrMalformedSchema(t *testing.T) {
	t.Parallel()

	header := http.Header{"Mcp-Param-Region": {"anything"}}
	args := map[string]any{"region": "eu-west-1"}

	assert.NoError(t, CheckParamHeaders(nil, args, header))
	assert.NoError(t, CheckParamHeaders(map[string]any{
		"type": "object", "properties": map[string]any{"region": map[string]any{"type": "string"}},
	}, args, header))
	// A malformed annotation (type "number") is rejected at ingestion, not here.
	assert.NoError(t, CheckParamHeaders(map[string]any{
		"type": "object", "properties": map[string]any{
			"region": map[string]any{"type": "number", XMCPHeaderAnnotation: "Region"},
		},
	}, args, header))
}
