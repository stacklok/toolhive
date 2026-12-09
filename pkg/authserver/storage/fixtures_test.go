// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// contractEpoch is the instant every contract record is built around. A backend
// whose clock starts elsewhere must start it here.
var contractEpoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// contractChild builds a child of the grant whose signature is "parent".
func contractChild(signature string) *ExchangeGrant {
	g := contractGrant(signature)
	g.ParentSignature = "parent"
	g.SourceIssuer = ""
	g.SourceJTI = ""
	g.SourceExpiresAt = time.Time{}
	return g
}

func contractGrant(signature string) *ExchangeGrant {
	return &ExchangeGrant{
		Signature:          signature,
		ClientID:           "client-a",
		Subject:            "user-1",
		SubjectIdentifier:  `{"format":"iss_sub","iss":"https://issuer.example","sub":"user-1"}`,
		UpstreamSubject:    `{"claim":"oid","iss":"https://issuer.example","value":"obj-1"}`,
		SourceIssuer:       "https://issuer.example",
		SourceJTI:          "jti-" + signature,
		SourceExpiresAt:    contractEpoch.Add(10 * time.Minute),
		IssuableTokenTypes: []string{"urn:ietf:params:oauth:token-type:refresh_token"},
		CreatedAt:          contractEpoch,
		ExpiresAt:          contractEpoch.Add(time.Hour),
	}
}

// waitOrFail waits for wg and fails the test if it does not finish in time, so
// a stuck goroutine cannot hang the suite.
func waitOrFail(t *testing.T, wg *sync.WaitGroup, msg string) {
	t.Helper()
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal(msg)
	}
}

// dcrFixtureKey returns a populated DCRKey for use in DCR tests.
func dcrFixtureKey() DCRKey {
	return DCRKey{
		Issuer:      "https://thv.example.com",
		UpstreamID:  "https://idp.example.com",
		RedirectURI: "https://thv.example.com/oauth/callback",
		ScopesHash:  ScopesHash([]string{"openid", "profile"}),
	}
}

// dcrCASFixture returns a valid DCRCredentials at key whose ClientSecret is
// secret, for the UpdateDCRCredentialsIfUnchanged tests on every backend.
func dcrCASFixture(key DCRKey, secret string) *DCRCredentials {
	return &DCRCredentials{
		Key:                   key,
		ClientID:              "client-" + secret,
		ClientSecret:          secret,
		AuthorizationEndpoint: "https://idp.example.com/auth",
		TokenEndpoint:         "https://idp.example.com/token",
	}
}

// requireSingleDCRCASWinner asserts that of a set of racing
// UpdateDCRCredentialsIfUnchanged calls made against the same expected value,
// exactly one succeeded and every other one was refused with
// ErrDCRCredentialsChanged.
func requireSingleDCRCASWinner(t *testing.T, errs []error) {
	t.Helper()
	winners := 0
	for gid, e := range errs {
		if e == nil {
			winners++
			continue
		}
		require.ErrorIsf(t, e, ErrDCRCredentialsChanged,
			"a losing writer must be refused as changed (goroutine %d)", gid)
	}
	require.Equal(t, 1, winners, "exactly one racing compare-and-set must win")
}
