// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"net/http"

	"github.com/google/uuid"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// requestIDMiddleware mints a random UUID for every request and stores it on
// the request context with toolhive-core's audit.ContextWithRequestID, where
// audit events read it back with audit.RequestIDFromContext.
//
// A request whose context already carries an ID, set by code in this process
// such as a host's own middleware, keeps it, so audit events carry the ID the
// host knows. An inbound X-Request-Id header is ignored either way: it stays
// the client's claim, which the auditor records separately. chi's middleware.RequestID is not used
// because it trusts that header and prefixes its IDs with the hostname, which
// in Kubernetes is the pod name. The ID is not returned in a response header.
func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := coreaudit.RequestIDFromContext(r.Context()); ok {
			next.ServeHTTP(w, r)
			return
		}
		ctx := coreaudit.ContextWithRequestID(r.Context(), uuid.NewString())
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
