// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package registration

import (
	"authelia.com/provider/oauth2"
)

// configuredClient is implemented only by the wrappers MarkConfigured returns.
// It is deliberately separate from dcrIssued: a configured client must keep
// every behaviour that skips DCR-issued clients (audience binding, TTL
// renewal) applying to it.
type configuredClient interface {
	configured()
}

// IsConfigured reports whether client carries the configured stamp, meaning
// storage read it back from a row written by ReconcileConfiguredClient.
func IsConfigured(client oauth2.Client) bool {
	_, ok := client.(configuredClient)
	return ok
}

// MarkConfigured wraps a client read back from a row written by
// ReconcileConfiguredClient so the stamp survives the storage round-trip.
//
// client must be *oauth2.DefaultJARClient or *oauth2.DefaultClient.
// The wrapper embeds the concrete pointer rather than the oauth2.Client
// interface so every optional interface the concrete type implements
// (oauth2.AuthenticationMethodClient, RotatedClientSecretsClient) is promoted.
//
// For any other type it returns (nil, false). Callers must treat that as a
// denial: handing back the client unmarked would let a configured client
// escape the check the stamp exists for.
func MarkConfigured(client oauth2.Client) (oauth2.Client, bool) {
	switch c := client.(type) {
	case *oauth2.DefaultJARClient:
		return &configuredJAR{DefaultJARClient: c}, true
	case *oauth2.DefaultClient:
		return &configuredDefault{DefaultClient: c}, true
	default:
		return nil, false
	}
}

type configuredJAR struct {
	*oauth2.DefaultJARClient
}

func (configuredJAR) configured() {}

type configuredDefault struct {
	*oauth2.DefaultClient
}

func (configuredDefault) configured() {}
