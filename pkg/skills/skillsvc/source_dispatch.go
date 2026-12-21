// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
)

// sourceOps are the per-kind leaf operations dispatchSource routes a skill
// source to.
type sourceOps[T any] struct {
	// git handles a git:// reference.
	git func(ctx context.Context, gitURL string) (T, error)
	// local handles a registry-less local OCI reference (e.g. "my-skill:v0.1.0",
	// "org/my-skill:v0.1.0", "org/my-skill"). When nil, local references
	// return 404 (subject to the ambiguous "namespace/name" catalogue fallback).
	local func(ctx context.Context, ref oci.Reference) (T, error)
	// oci handles a registry-qualified OCI reference (e.g. "ghcr.io/org/skill:v1").
	oci func(ctx context.Context, ref oci.Reference) (T, error)
	// registry handles a source resolved through the registry catalogue
	// (either the ambiguous "namespace/name" fallback or a plain-name lookup).
	registry func(ctx context.Context, resolved *registryResolveResult) (T, error)
	// plainName, when non-nil, handles a validated bare skill name instead
	// of the default registry lookup — for callers with a richer flow
	// (Install checks the local OCI store and takes a per-name lock).
	plainName func(ctx context.Context, name string) (T, error)
}

// dispatchSource is the single source of truth for how a skill source
// string is routed: git prefix first (unambiguous), then structured OCI
// references (split cleanly into registry-less local references and
// registry-qualified remote references, with a registry-catalogue fallback
// when an ambiguous tag-less "namespace/name" misses), and finally validated
// plain skill names. Every consumer (Install, Upgrade) goes through this
// function so routing cannot diverge.
//
// The fallback never runs after a 409 Conflict from the direct operation: the
// reference resolved, and retrying against the catalogue could install from
// a different source.
//
// Fallback error precedence: when the direct local/OCI operation fails and the
// registry lookup itself errors, the registry error wins (it is the more
// actionable signal); when the registry simply has no match, the original
// local/OCI error is returned.
func dispatchSource[T any](ctx context.Context, s *service, source string, ops sourceOps[T]) (T, error) {
	var zero T

	if gitresolver.IsGitReference(source) {
		return ops.git(ctx, source)
	}

	if strings.ContainsAny(source, "/:@") {
		ref, err := oci.ParseRef(source)
		if err != nil {
			return zero, httperr.WithCode(
				fmt.Errorf("invalid OCI reference %q: %w", source, err),
				http.StatusBadRequest,
			)
		}

		var (
			result    T
			directErr error
		)
		if ref.IsLocal() {
			if ops.local != nil {
				result, directErr = ops.local(ctx, ref)
			} else {
				directErr = localBuildNotFoundError(ref.Raw)
			}
		} else {
			result, directErr = ops.oci(ctx, ref)
		}
		if directErr == nil {
			return result, nil
		}

		// Direct local/OCI resolution failed — an ambiguous tag-less
		// "namespace/name" (e.g. "io.github.stacklok/skill" or "myorg/skill")
		// may be a registry catalogue name. References with an explicit tag,
		// digest, or more than one '/' never trigger a registry search. A
		// conflict means the reference resolved and the install was refused,
		// so it is returned as is rather than retried against the catalogue.
		if !isAmbiguousCatalogCandidate(ref) || httperr.Code(directErr) == http.StatusConflict {
			return zero, directErr
		}
		resolved, regErr := s.resolveFromRegistry(source)
		if regErr != nil {
			return zero, regErr
		}
		if resolved == nil {
			return zero, directErr
		}
		return ops.registry(ctx, resolved)
	}

	if err := skills.ValidateSkillName(source); err != nil {
		return zero, httperr.WithCode(err, http.StatusBadRequest)
	}
	if ops.plainName != nil {
		return ops.plainName(ctx, source)
	}
	resolved, regErr := s.resolveFromRegistry(source)
	if regErr != nil {
		return zero, regErr
	}
	if resolved == nil {
		return zero, httperr.WithCode(
			fmt.Errorf("skill %q not found in registry", source),
			http.StatusNotFound,
		)
	}
	return ops.registry(ctx, resolved)
}
