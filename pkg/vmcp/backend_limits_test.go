// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// closeRecorder is a response body that records whether it was closed.
type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestCheckBackendSessionID(t *testing.T) {
	t.Parallel()

	withID := func(id string, body io.ReadCloser) *http.Response {
		h := http.Header{}
		if id != "" {
			h.Set(backendSessionIDHeader, id)
		}
		return &http.Response{Header: h, Body: body}
	}

	t.Run("no header", func(t *testing.T) {
		t.Parallel()
		assert.NoError(t, CheckBackendSessionID("b1", withID("", nil)))
	})

	t.Run("at the limit", func(t *testing.T) {
		t.Parallel()
		body := &closeRecorder{Reader: strings.NewReader("ok")}
		require.NoError(t, CheckBackendSessionID("b1",
			withID(strings.Repeat("a", MaxBackendSessionIDLength), body)))
		assert.False(t, body.closed, "an accepted response keeps its body open")
	})

	t.Run("over the limit closes the body", func(t *testing.T) {
		t.Parallel()
		body := &closeRecorder{Reader: strings.NewReader("payload")}
		err := CheckBackendSessionID("b1",
			withID(strings.Repeat("a", MaxBackendSessionIDLength+1), body))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "backend b1")
		assert.True(t, body.closed)
	})

	t.Run("over the limit with no body", func(t *testing.T) {
		t.Parallel()
		err := CheckBackendSessionID("b1",
			withID(strings.Repeat("a", MaxBackendSessionIDLength+1), nil))
		require.Error(t, err)
	})
}
