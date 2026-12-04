---
paths:
  - "*_test.go"
  - "test/**"
---

# Testing Judgment Rules

- Business logic in `pkg/` gets thorough unit tests; CLI commands are covered
  by E2E tests in `test/e2e/`; operator controllers by unit tests, envtest
  suites under `cmd/thv-operator/test-integration/`, and Chainsaw scenarios.
- Mocks are generated with mockgen (`task gen`), never hand-written.
- Prefer table-driven tests; no overlapping cases; test only the package
  under test. Names say what the test asserts.
- When behavior is removed or replaced, delete or repurpose the tests that
  pinned the old behavior in the same change (#6400).
- A list derived by reflection from an SDK type gets a test pinning its
  expected members (#6709).
- E2E tests exercise the feature (send traffic), not just readiness.
- No test-only hook fields on production structs; use an interface seam, a
  constructor option, or control timing through the stub.
- In parallel tests register teardown with `t.Cleanup`, not `defer`.
- Every blocking wait (`WaitGroup.Wait`, channel receive) has a timeout.
- OS-assigned ports (`:0`), `t.Setenv`, and `filepath.EvalSymlinks(t.TempDir())`
  where symlinked temp dirs fail validation (macOS).
- Operator E2E needs a Kind cluster; tasks live in
  `cmd/thv-operator/Taskfile.yml` (`kind-setup-e2e`, `operator-deploy-local`,
  `thv-operator-e2e-test-run`, `operator-e2e-test` for Chainsaw).
