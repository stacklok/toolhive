---
paths:
  - "cmd/thv/app/**"
---

# CLI Command Rules

- Commands are thin wrappers: parse flags (validation in `PreRunE`), call
  `pkg/`, format output. Business logic lives in `pkg/`.
- Silent on success unless `--debug`; errors carry a hint naming the command
  that fixes them.
- Support `--format json|text` via `AddFormatFlag`; reuse `AddGroupFlag` and
  `AddAllFlag`; keep flag names consistent with existing commands; provide
  `ValidArgsFunction` for positional arguments.
- Run `task docs` after changing commands (CI `verify-docgen` checks it).
