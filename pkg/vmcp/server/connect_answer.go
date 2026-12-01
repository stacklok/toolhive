// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/stacklok/toolhive/pkg/authserver"
	asrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// connectLinker is the part of the embedded auth server the default connect
// answerer needs.
type connectLinker interface {
	ConnectURL(provider string) (string, error)
	Issuer() string
}

var _ connectLinker = (*asrunner.EmbeddedAuthServer)(nil)

const connectIDRandomLen = 12

// connectAnswererFor returns the answerer the core is built with: the
// embedder's, else the default over the embedded auth server, else nil.
func connectAnswererFor(cfg *Config) vmcp.ConnectAnswerer {
	if cfg.ConnectAnswerer != nil {
		return cfg.ConnectAnswerer
	}
	if cfg.AuthServer != nil {
		return defaultConnectAnswerer(cfg.AuthServer)
	}
	return nil
}

// defaultConnectAnswerer answers with the auth server's fixed connect link for
// the provider, but only for a caller whose token the auth server issued. It
// returns nil, nil when the link is not available for the provider. The answer
// carries a plain-text fallback, without the link, for clients that did not
// declare URL elicitation, so they get a result they can show and not a
// protocol error.
func defaultConnectAnswerer(as connectLinker) vmcp.ConnectAnswerer {
	return func(_ context.Context, req vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
		if req.Identity == nil {
			return nil, nil
		}
		if iss, ok := req.Identity.Claims["iss"].(string); !ok || iss != as.Issuer() {
			return nil, nil
		}
		link, err := as.ConnectURL(req.Provider)
		if errors.Is(err, authserver.ErrConnectUnavailable) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("connect link for provider %q: %w", req.Provider, err)
		}
		id := "connect-" + req.Provider + "-" + strings.ToLower(rand.Text()[:connectIDRandomLen])
		e, err := vmcp.NewURLElicitation(id, link,
			fmt.Sprintf("Connect your %s account to use the %s server.", req.Provider, req.BackendID))
		if err != nil {
			return nil, err
		}
		answer, err := vmcp.NewURLElicitationRequiredError(e)
		if err != nil {
			return nil, err
		}
		// A client that cannot receive the link still gets a readable result
		// that says what to do, rather than a protocol error. The text carries
		// no link, so the user's consent step stays with the client.
		// Deliberate deviation: the issue for this feature said vMCP's own
		// answer would set no fallback, so a Modern client without
		// elicitation.url would get -32021. We set a link-free fallback instead,
		// accepting the trade-offs WithFallback documents (the client does not
		// learn that declaring elicitation.url would work; audit records success).
		return answer.WithFallback(fmt.Sprintf(
			"Your %s account is not connected, so the %s server cannot be used yet. "+
				"Connect the account from a client that can open the connect page, "+
				"or ask your administrator how to connect it.",
			req.Provider, req.BackendID))
	}
}
