---
disable-model-invocation: true
name: add-rule
description: Captures a team convention as a lint or test, falling back to one line of CLAUDE.md only when no check can express it
---

# Add Rule — Encode a Team Convention

A convention that lives only in prose drifts from the code and costs context in
every session. An ablation of this repo's agent text (Dec 2026) found that
rules prose did not change outcomes on real tasks, so conventions are encoded
as checks.

## Input

The convention in natural language, e.g. `/add-rule "reconcilers never call
r.Update on a CR"`. If none is given, ask for it, and always ask for the
incident or PR that motivated it.

## Steps

1. **Find the mechanism**, in this order:
   - **Type or API**: can the wrong thing be made unrepresentable (unexported
     field, typed option, constructor that validates)?
   - **golangci-lint** (`.golangci.yml`): `forbidigo` with `analyze-types` for
     forbidden calls or methods, `depguard` for imports. Scope with exclusion
     rules matching the message text; list legacy files as a ratchet.
   - **Go test**: `test/conventions/` for repository-wide checks needing types
     or ASTs (see `jsonrpc_test.go`), or a test beside the code it constrains
     (see `cmd/thv-operator/api/v1beta1/status_conventions_test.go`).
   - **CI workflow** for PR- or repo-level policy (see
     `.github/workflows/pr-description-lint.yml`).
2. **Prove it fires**: add a violating case (testdata package or a temporary
   probe file) and show the check fails, then passes on the real tree.
3. **Only if no check can express it**, add one line to the "Judgment no check
   makes" section of `CLAUDE.md`. `TestAlwaysLoadedTextBudget` caps that file.
4. Present the diff, the motivating incident, and the proof from step 2.
