// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package jsonrpcbad holds one of each violation TestJSONRPCEnvelopes must catch.
package jsonrpcbad

import (
	"encoding/json"
	"io"

	"golang.org/x/exp/jsonrpc2"
)

// Bad marshals jsonrpc2 types by reflection and hand-builds a null id.
func Bad(w io.Writer, resp *jsonrpc2.Response, id jsonrpc2.ID, msg jsonrpc2.Message) {
	_, _ = json.Marshal(resp)
	_, _ = json.MarshalIndent(id, "", " ")
	_ = json.NewEncoder(w).Encode(msg)
	_, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": "x"})
}
