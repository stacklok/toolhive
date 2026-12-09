# Kubernetes operator brief

Read this before assessing a PR that touches CRD types, controllers, or the
Helm charts. You are deciding whether the change breaks someone who upgrades
the operator, and if so, how they migrate.

## What counts as breaking

- The API is `v1beta1`. CONTRIBUTING.md "API Stability" defines what may
  change; the CI `api-compat` check flags schema breaks, and the
  `api-break-allowed` label marks an accepted one. A PR carrying that label is
  breaking by definition.
- Removed or renamed CRD fields, a field that became required, narrower
  validation (enum, pattern, min/max), or a changed default.
- A changed status contract (conditions, `observedGeneration`) that dashboards
  or GitOps health checks read.
- Helm values renamed or removed, changed chart defaults, or new RBAC the
  operator needs before it can start.
- Controllers that now reconcile existing objects differently (for example,
  recreating pods or rewriting owned resources on upgrade).

## Where to look

- CRD types: `cmd/thv-operator/api/v1beta1/`
- Generated CRDs: `deploy/charts/operator-crds/`
- Chart: `deploy/charts/operator/` (values and README)
- Design decisions: `cmd/thv-operator/DESIGN.md`
- Controllers: `cmd/thv-operator/controllers/`

Read the diff and the affected files; don't rely on the PR description alone.

## Verdict

Return Breaking, Deprecation, or Not breaking. For Breaking, name who is
affected (cluster admins, GitOps users, chart users), what fails on upgrade,
and the migration steps.
