// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package strategies

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// Option configures a strategy's upstream credential resolution.
type Option func(*upstreamCredentials)

// WithUserCredentialReader configures the reader used to look up delegated
// credentials by platform user ID and provider. It does not change token
// resolution on non-delegated routes.
//
// A nil or typed-nil reader is treated as no reader. A reader that implements
// upstreamtoken.UserKeyedReader and reports false is refused, because it
// cannot find rows by user ID and would report every user as unauthorized; the
// strategy then fails closed on delegated requests. A reader that does not
// implement UserKeyedReader is accepted as given.
func WithUserCredentialReader(reader upstreamtoken.UserCredentialReader) Option {
	return func(c *upstreamCredentials) {
		switch {
		case isNilReader(reader):
		case notUserKeyed(reader):
			c.reader = nil
			c.readerNotUserKeyed = true
		default:
			c.reader = reader
			c.readerNotUserKeyed = false
		}
	}
}

func notUserKeyed(reader upstreamtoken.UserCredentialReader) bool {
	uk, ok := reader.(upstreamtoken.UserKeyedReader)
	return ok && !uk.UserKeyed()
}

// isNilReader reports whether reader is nil or wraps a nil value, which would
// panic on the first delegated read instead of failing closed.
func isNilReader(reader upstreamtoken.UserCredentialReader) bool {
	if reader == nil {
		return true
	}
	v := reflect.ValueOf(reader)
	if slices.Contains([]reflect.Kind{
		reflect.Pointer, reflect.Map, reflect.Func, reflect.Interface, reflect.Slice, reflect.Chan,
	}, v.Kind()) {
		return v.IsNil()
	}
	return false
}

type upstreamCredentials struct {
	reader upstreamtoken.UserCredentialReader
	// readerNotUserKeyed records that a reader was supplied but refused, so
	// the fail-closed warning names the right cause.
	readerNotUserKeyed  bool
	missingReaderWarned atomic.Bool
}

func (c *upstreamCredentials) apply(opts ...Option) {
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
}

type credentialUse int

const (
	useAccess credentialUse = iota
	useSubject
	useIDToken
)

func (c *upstreamCredentials) accessToken(ctx context.Context, identity *auth.Identity, provider string) (string, error) {
	return c.resolve(ctx, identity, provider, useAccess)
}

func (c *upstreamCredentials) subjectToken(ctx context.Context, identity *auth.Identity, provider string) (string, error) {
	return c.resolve(ctx, identity, provider, useSubject)
}

func (c *upstreamCredentials) idToken(ctx context.Context, identity *auth.Identity, provider string) (string, error) {
	return c.resolve(ctx, identity, provider, useIDToken)
}

func (c *upstreamCredentials) resolve(
	ctx context.Context, identity *auth.Identity, provider string, use credentialUse,
) (string, error) {
	if identity == nil {
		return "", errors.New("no identity for upstream token lookup")
	}

	switch identity.AdmissionRoute {
	case auth.AdmissionRouteDelegated:
		if use == useSubject && provider == "" {
			return inboundSubjectToken(identity)
		}
		return c.delegatedCredential(ctx, identity, provider, use)
	case auth.AdmissionRouteUnspecified, auth.AdmissionRouteInteractive:
		if use == useSubject && provider == "" {
			return inboundSubjectToken(identity)
		}
		return mapCredential(identity, provider, use)
	case auth.AdmissionRouteDirect:
		ownProvider, ok := identity.DirectProvider()
		if !ok {
			return "", errors.New("direct identity has no admitted provider")
		}
		// With no provider named on the direct route, the incoming token is
		// used as the subject token, matching the other routes.
		if use == useSubject && provider == "" {
			return inboundSubjectToken(identity)
		}
		if provider == ownProvider {
			if use == useSubject {
				return inboundSubjectToken(identity)
			}
			return "", fmt.Errorf("provider %q: %w", provider, authtypes.ErrDirectCredentialNotForwardable)
		}
		return mapCredential(identity, provider, use)
	default:
		return "", errors.New("unsupported admission route")
	}
}

func (c *upstreamCredentials) delegatedCredential(
	ctx context.Context, identity *auth.Identity, provider string, use credentialUse,
) (string, error) {
	cred, err := c.readDelegatedCredential(ctx, identity, provider)
	if err != nil {
		return "", err
	}
	switch use {
	case useAccess, useSubject:
		if cred.AccessToken == "" {
			slog.WarnContext(ctx, "delegated credential lookup failed", "provider", provider, "reason", "empty_access_token")
			return "", authtypes.ErrDelegatedCredentialUnavailable
		}
		return cred.AccessToken, nil
	case useIDToken:
		if !isUsableDelegatedIDToken(cred.IDToken, time.Now()) {
			return "", authtypes.NewDelegatedAuthRequiredError(provider, upstreamtoken.ErrNeedsAuthorization)
		}
		return cred.IDToken, nil
	default:
		return "", errors.New("unsupported credential use")
	}
}

func inboundSubjectToken(identity *auth.Identity) (string, error) {
	if identity.Token == "" {
		return "", errors.New("identity has no token")
	}
	return identity.Token, nil
}

func mapCredential(identity *auth.Identity, provider string, use credentialUse) (string, error) {
	var token string
	switch use {
	case useAccess, useSubject:
		token = identity.UpstreamTokens[provider]
	case useIDToken:
		// The IdP checks expiration for ID tokens from the map.
		token = identity.UpstreamIDTokens[provider]
	default:
		return "", errors.New("unsupported credential use")
	}
	if token == "" {
		return "", fmt.Errorf("provider %q: %w", provider, authtypes.ErrUpstreamTokenNotFound)
	}
	return token, nil
}

func (c *upstreamCredentials) readDelegatedCredential(
	ctx context.Context, identity *auth.Identity, provider string,
) (*upstreamtoken.UpstreamCredential, error) {
	switch {
	case provider == "":
		slog.DebugContext(ctx, "delegated credential provider is empty")
		return nil, authtypes.ErrDelegatedCredentialUnavailable
	case c.reader == nil:
		msg := "delegated credential reader is not configured"
		if c.readerNotUserKeyed {
			msg = "delegated credential reader does not read user-keyed storage"
		}
		if c.missingReaderWarned.CompareAndSwap(false, true) {
			slog.WarnContext(ctx, msg+"; failing closed on delegated requests", "provider", provider)
		} else {
			slog.DebugContext(ctx, msg, "provider", provider)
		}
		return nil, authtypes.ErrDelegatedCredentialUnavailable
	case identity.PlatformUserID == "":
		slog.ErrorContext(ctx, "delegated identity missing platform user ID", "provider", provider)
		return nil, authtypes.ErrDelegatedCredentialUnavailable
	}

	cred, err := c.reader.GetValidTokensForUser(ctx, identity.PlatformUserID, provider)
	// A reader's own timeout is not the caller's deadline.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	switch {
	case errors.Is(err, upstreamtoken.ErrNeedsAuthorization):
		return nil, authtypes.NewDelegatedAuthRequiredError(provider, upstreamtoken.ErrNeedsAuthorization)
	case errors.Is(err, upstreamtoken.ErrInvalidBinding):
		slog.ErrorContext(ctx, "delegated credential lookup has invalid binding", "provider", provider)
	case errors.Is(err, upstreamtoken.ErrSessionNotFound), errors.Is(err, upstreamtoken.ErrNoCanonicalUser),
		errors.Is(err, upstreamtoken.ErrNoRefreshToken):
		// Persistent per-user conditions; WARN would repeat on every request.
		slog.DebugContext(ctx, "delegated credential lookup failed", "provider", provider, "reason", readerFailureReason(err))
	case err != nil:
		slog.WarnContext(ctx, "delegated credential lookup failed", "provider", provider, "reason", readerFailureReason(err))
	case cred == nil:
		slog.WarnContext(ctx, "delegated credential lookup failed", "provider", provider, "reason", "no_credential_returned")
	default:
		return cred, nil
	}
	return nil, authtypes.ErrDelegatedCredentialUnavailable
}

// readerFailureReason maps a reader error to a fixed category. Reader error
// text can include provider-supplied detail, so it must never be logged.
func readerFailureReason(err error) string {
	switch {
	case errors.Is(err, upstreamtoken.ErrSessionNotFound):
		return "user_not_found"
	case errors.Is(err, upstreamtoken.ErrNoCanonicalUser):
		return "no_canonical_user"
	case errors.Is(err, upstreamtoken.ErrRefreshFailed):
		return "refresh_failed"
	case errors.Is(err, upstreamtoken.ErrNoRefreshToken):
		return "no_refresh_token"
	default:
		return "storage_or_infrastructure"
	}
}
