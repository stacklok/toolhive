# CLI and API brief

Read this before assessing a PR that touches `thv` commands or the HTTP API.
You are deciding whether a script, a UI, or an API client that worked with the
previous release fails or behaves differently now.

## What counts as breaking

- CLI: a command, subcommand, or flag was removed or renamed; a flag default
  changed; output a script might parse changed (JSON fields, table columns,
  exit codes).
- API: a route, request field, or response member was removed or renamed; a
  status code changed; a request that used to succeed now fails (or the
  reverse).
- Runtime behaviour: container runtime detection order
  (`pkg/container/docker/sdk/factory.go`), environment variables such as
  `TOOLHIVE_RUNTIME` or the socket overrides, or where state and config are
  stored.

## Where to look

- CLI: `cmd/thv/app/`, generated reference under `docs/cli/`
- API: `pkg/api/`, generated OpenAPI under `docs/server/`
- User-facing behaviour pages under `docs/`

Read the diff and the affected files; don't rely on the PR description alone.

## Verdict

Return Breaking, Deprecation, or Not breaking. For Breaking, name who is
affected (CLI users, API consumers, the desktop UI), what fails, and the
migration steps.
