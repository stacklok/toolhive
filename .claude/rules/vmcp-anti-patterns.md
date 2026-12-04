---
paths:
  - "pkg/vmcp/**/*.go"
  - "cmd/vmcp/**/*.go"
---

# vMCP Anti-Patterns

Flag code in `pkg/vmcp/` or `cmd/vmcp/` that introduces or expands these.

1. **Context as a data bus.** Domain data in `context.WithValue`; context is for
   trace IDs, cancellation, and deadlines. Pass parameters or hang the data
   on `MultiSession`.
2. **Re-reading the request body.** Middleware that `io.ReadAll`s and restores
   `r.Body`; parse once and extend `ParsedMCPRequest`.
3. **God structs.** 10+ fields spanning domains, 50+ line constructors; extract
   subsystems with their own lifecycle and keep the server a thin composer.
4. **Middleware for non-cross-cutting logic.** Middleware that returns early
   for most requests or only stuffs context; put behavior on domain objects.
5. **SDK leakage.** mcp-go lifecycle concepts (hooks, two-phase session
   creation) outside `adapter/`; callers see `CreateSession() (Session, error)`.
6. **Config passed everywhere.** Constructors taking the whole `*config.Config`
   to read a few fields; decompose at the composition root.
7. **Mutable state in context.** Middleware mutating a struct read from context.
8. **Abstraction for one implementation.** New interface methods, wrappers, or
   caches that serve one consumer or still make the remote call on every hit.
9. **Optimization without measurement.** Caches and pools need profiling or
   load evidence, recorded in the PR.
10. **Mutex-guarded mutable domain objects.** Prefer rebuilding from the source
    of truth and swapping the reference; otherwise synchronize at one layer.
