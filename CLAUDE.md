# CLAUDE.md

ToolHive runs MCP servers in isolated containers: the `thv` CLI (`cmd/thv`),
a Kubernetes operator (`cmd/thv-operator`), the proxy runner
(`cmd/thv-proxyrunner`), and the vMCP aggregator (`cmd/vmcp`). One Go module.

## Commands

- `task build`, `task test` (unit, no e2e), `task lint` / `task lint-fix`,
  `task gen` (mocks), `task docs` (CLI and API docs), `task test-e2e`.
- Use the task targets for full runs; they carry flags a bare `go test ./...`
  misses (race, e2e exclusions, the macOS linker workaround). A focused
  `go test ./pkg/x/ -run TestY` is fine while iterating.
- `task lint` and `task test` are the convention gate: `.golangci.yml` and
  `test/conventions/` encode rules that used to be prose. Run `task docs` after
  changing CLI commands or API handlers.

## Judgment no check makes

- A change a client or operator can observe (a response member, header, status
  code, default, or a request that now succeeds or fails differently) updates
  the subsystem's page under `docs/` in the same change, and the PR body gives
  before and after. A deliberate deviation from a sibling code path gets a
  comment at the site or a PR note.
- One logical change per PR, at most 400 changed lines and 10 files excluding
  tests, docs, and generated code.
- PRs follow `.github/pull_request_template.md`, why before what; CI checks the
  title and required sections. Commit subjects: imperative, capitalized, at most
  50 characters, no Conventional Commits prefix.
- A commit fixing an oss-scanner advisory carries a `Fixes: ANT-…` trailer per
  finding; see `SECURITY.md` "Crediting oss-scanner findings".
- When a developer states a convention, encode it as a check first
  (`.golangci.yml` or `test/conventions/`). Add a line here only for what no
  check can express, and only with evidence that it changes outcomes.
