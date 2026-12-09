# Observability brief

Read this before assessing a PR that touches metrics, traces, or telemetry
configuration. You are deciding whether dashboards, alerts, or trace queries
built on the previous release stop matching.

## What counts as breaking

- A metric was renamed or removed, changed type or unit, or changed label
  names or label values.
- A span name or span attribute changed.
- Telemetry configuration fields (CLI flags, CRD fields, environment
  variables) were renamed, removed, or changed default, including exporter
  endpoints and sampling.

## Where to look

- `pkg/telemetry/` (middleware, provider setup, exporters)
- vMCP telemetry: `pkg/vmcp/core/core_telemetry.go`,
  `pkg/vmcp/internal/backendtelemetry/`
- Operator telemetry CRDs: `cmd/thv-operator/api/v1beta1/`

Read the diff and the affected files; don't rely on the PR description alone.

## Verdict

Return Breaking, Deprecation, or Not breaking. For Breaking, name which
dashboards or alerts are affected and the old and new names.
