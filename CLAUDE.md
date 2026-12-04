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
- When a developer states a convention, propose the lint or test that enforces
  it first; add prose under `.claude/rules/` only for what no check can express.

## Architecture docs

To understand the system, start with the [Architecture Documentation](docs/arch/README.md):
the [Architecture Overview](docs/arch/00-overview.md) and
[Core Concepts](docs/arch/02-core-concepts.md), then the component deep-dives
relevant to your task. When making changes that affect architecture, update the
relevant docs in `docs/arch/`.

## Subagents

Agents in `.claude/agents/` MUST be invoked for tasks matching their expertise:
golang-code-writer (new Go code), unit-test-writer (tests), code-reviewer
(review), tech-lead-orchestrator (multi-component work), toolhive-expert
(codebase navigation), kubernetes-expert, mcp-protocol-expert, oauth-expert,
site-reliability-engineer, documentation-writer, security-advisor.
