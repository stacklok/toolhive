// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
)

// The proxy rewrites the wire ID of every request (encodeRequestWithID),
// restores it on the response (restoreResponseID) and rewrites the progress
// token (rewriteMetaProgressToken). None of those may reparse the surrounding
// numbers through float64: that rounds integers above 2^53 and turns 1.0 into
// 1, corrupting tool arguments and results.
func TestStreamableProxy_PreservesNumberPrecision(t *testing.T) {
	t.Parallel()
	const bigInt = "9007199254740993"
	const rounded = "9007199254740992"

	t.Run("request params survive encodeRequestWithID", func(t *testing.T) {
		t.Parallel()
		req := &jsonrpc2.Request{
			ID:     jsonrpc2.StringID("7"),
			Method: "tools/call",
			Params: json.RawMessage(`{"name":"echo","arguments":{"n":` + bigInt + `,"f":1.0}}`),
		}
		msg := encodeRequestWithID(req, "composite-key")
		data, err := jsonrpc2.EncodeMessage(msg)
		require.NoError(t, err)
		require.Contains(t, string(data), bigInt)
		require.NotContains(t, string(data), rounded)
		require.Contains(t, string(data), `1.0`)
	})

	t.Run("result survives restoreResponseID", func(t *testing.T) {
		t.Parallel()
		p := &HTTPProxy{}
		p.idRestore.Store("ck", jsonrpc2.StringID("orig-7"))
		resp := &jsonrpc2.Response{
			ID:     jsonrpc2.StringID("composite-key"),
			Result: json.RawMessage(`{"structuredContent":{"n":` + bigInt + `,"f":1.0}}`),
		}
		msg := p.restoreResponseID(resp, "ck")
		data, err := jsonrpc2.EncodeMessage(msg)
		require.NoError(t, err)
		require.Contains(t, string(data), bigInt)
		require.NotContains(t, string(data), rounded)
		require.Contains(t, string(data), `1.0`)
	})

	t.Run("arguments survive rewriteMetaProgressToken", func(t *testing.T) {
		t.Parallel()
		req := &jsonrpc2.Request{
			ID:     jsonrpc2.StringID("7"),
			Method: "tools/call",
			Params: json.RawMessage(`{"name":"echo","arguments":{"n":` + bigInt + `},"_meta":{"progressToken":7}}`),
		}
		_, had, rewritten, err := rewriteMetaProgressToken(req, "pt-global")
		require.NoError(t, err)
		require.True(t, had)
		require.Contains(t, string(rewritten.Params), bigInt)
		require.NotContains(t, string(rewritten.Params), rounded)
		require.Contains(t, string(rewritten.Params), "pt-global")
	})
}
