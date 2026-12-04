---
paths:
  - "cmd/thv-operator/**"
  - "test/e2e/chainsaw/**"
---

# Operator Judgment Rules

Mechanically enforced elsewhere, so not repeated here: status writes go through
`controllerutil.MutateAndPatchStatus`, no server-side apply, no dropped
resourceVersion, no sleeping reconcilers, `log.FromContext` logging
(`.golangci.yml`); status subresource, `observedGeneration`, and list-map
conditions on every CRD, validated duration and int32 fields
(`cmd/thv-operator/api/v1beta1/*_test.go`); generated code in sync (CI
`verify-gen`). After changing API types or markers run
`task operator-generate`, `task operator-manifests`, and `task crdref-gen`
from the repo root.

A reconciler is an idempotent, level-triggered function from observed state to
desired state. Most rules below follow from that.

## Reconcile

- Recompute; never branch on which event triggered the run. Diffing desired
  against live objects is fine. Model one-shot requests (restarts, migrations)
  as durable state you compare against.
- Idempotent: a second reconcile with no change performs no write. Prove it in
  a unit test by asserting `RequeueAfter == 0` and an unchanged
  `ResourceVersion` on the second pass.
- `Reconcile` re-derives every relationship from the `NamespacedName`; mappers
  may List to find affected objects but pass no context along.
- Return an error for transient failures (controller-runtime backs off). For
  expected waiting, return `RequeueAfter` with a nil error. Never a hand-rolled
  retry loop or a tight `Requeue: true`.
- Terminal spec errors set a `Valid=False` condition (with
  `ObservedGeneration`) and return nil; returning them requeues forever.
- No log-and-swallow: return the error or record it as a condition. A
  best-effort status write in an error branch, or an advisory step whose
  failure does not block the objective, may log and continue with a comment
  saying why.
- Never `Get` your own write to check it within one reconcile; the cache lags.
  `mgr.GetAPIReader()` is for genuine read-your-write needs off the hot path.

## Writes and ownership

- Spec and metadata (including finalizers) change only through
  `controllerutil.MutateAndPatchSpec`; never a full-PUT `Update` on a CR, which
  zeroes fields other writers own. Selective `Update` of operator-exclusive
  children after a `Get` is tolerated.
- A 409 is the optimistic lock working: return it and let the requeue refetch.
- `MutateAndPatchStatus` replaces `status.conditions` wholesale (merge patch),
  so the caller must hold a fresh `Get`, be the only writer of the conditions
  array, and not co-own scalar fields it writes. Two writers of one CRD's
  conditions is a design bug to fix, not a race to narrow.
- Owner-reference every child so GC handles cascade deletion. Finalizers only
  for what GC cannot do (external systems, cross-namespace, reference
  bookkeeping); handlers are idempotent, tolerate NotFound, and always remove
  the finalizer on success.

## Watches and scale

- Index every field you filter a `List` by (`IndexField` + `MatchingFields`);
  reverse-reference lookups use the referrer's ref-field index, and the
  extractor returns nil for objects without a ref.
- `EnqueueRequestsFromMapFunc` already maps both old and new objects on
  update; do not hand-roll stale-reference scans. Pair it with a predicate that
  fires only when the ref changes.
- `GenerationChangedPredicate` on spec-driven `Watches`, never on the primary
  `For()` type or on objects whose status/data you must react to (write a
  field-specific predicate instead).
- Do not store denormalized reverse-reference lists for deletion protection;
  recompute referrers on demand in the finalizer.
- Periodic `RequeueAfter` only for a real missed-event mode (unwatchable
  dependency, polled readiness), gated on the unconverged condition.
- Leave `MaxConcurrentReconciles` at 1 until throughput is shown to bottleneck
  and list filters are indexed.

## API design

- Reject bad specs at admission with schema markers and CEL
  (`+kubebuilder:validation:XValidation`); Go validation is for what CEL
  cannot express or for assembled config. Say so when Go mirrors a CEL rule.
- Behavior of the operator or MCP server is a CRD field; where/how pods run is
  `PodTemplateSpec`.
- Conditions are the machine-readable status, with specific types and reason
  constants; shared types live in `api/v1beta1/conditions.go`. `Phase` is
  derived from conditions, never set independently.
- A condition added to one CRD is added to the parallel CRDs sharing the
  feature (e.g. `MCPServer` and `VirtualMCPServer`).
- Leader election stays on unconditionally (the chart passes
  `--leader-elect`); do not gate it on `replicaCount`.
