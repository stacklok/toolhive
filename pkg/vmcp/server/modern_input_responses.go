// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
)

// Elicitation result actions (ElicitResult.action) that refuse the request.
// The third action, "accept", is not a refusal.
const (
	elicitActionDecline = "decline"
	elicitActionCancel  = "cancel"
)

// modernURLElicitationRefused reports whether a Modern tools/call retry
// declined or cancelled an elicitation. It reads params.inputResponses, which
// maps each input request key to the client's response, and reports true when
// any response's action is decline or cancel, whatever its key.
//
// It does not compare the keys with the elicitation IDs of the answer the
// decorator returned this time. vMCP keeps no state between rounds, so a
// decorator that mints a fresh elicitation ID per call would otherwise make
// every refusal look like a first call: the user would be asked again until
// the client's retry cap, and a retry that stopped declaring elicitation.url
// would receive the embedder's fallback text, which may carry the link the
// user refused. vMCP's URL elicitation answer is its only source of Modern
// inputRequests today, so every response on a tools/call retry answers it.
//
// Params that do not decode, a missing inputResponses, and responses with no
// refusing action all report false: the request is treated as a first call or
// an accept, and the answer is rendered by the client's declared
// capabilities.
func modernURLElicitationRefused(params json.RawMessage) bool {
	if len(params) == 0 {
		return false
	}
	var p struct {
		InputResponses map[string]struct {
			Action string `json:"action"`
		} `json:"inputResponses"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return false
	}
	for _, resp := range p.InputResponses {
		if resp.Action == elicitActionDecline || resp.Action == elicitActionCancel {
			return true
		}
	}
	return false
}
