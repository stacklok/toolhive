// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/registry/api"
)

func TestRegistryProbeStopsAfterFirstPage(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v0.1/servers", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		query := r.URL.Query()
		assert.Equal(t, "1", query.Get("limit"))
		w.Header().Set("Content-Type", "application/json")
		if query.Get("cursor") == "" {
			_, _ = fmt.Fprint(w, `{"servers":[{"server":{"name":"example.org/one"}}],"metadata":{"nextCursor":"page2"}}`)
			return
		}
		assert.Equal(t, "page2", query.Get("cursor"))
		_, _ = fmt.Fprint(w, `{"servers":[{"server":{"name":"example.org/two"}}],"metadata":{}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	provider, err := NewAPIRegistryProvider(srv.URL, true, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), requests.Swap(0), "the validation probe should fetch one page")

	// Ordinary listings still follow cursors even with a page size of one.
	servers, err := provider.client.ListServers(t.Context(), &api.ListOptions{Limit: 1})
	require.NoError(t, err)
	require.Len(t, servers, 2)
	assert.Equal(t, int32(2), requests.Load())
}
