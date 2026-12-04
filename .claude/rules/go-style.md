---
paths:
  - "**/*.go"
---

# Go Judgment Rules

`task lint` and `task test` enforce the mechanical rules (formatting, SPDX
headers, go.mod patch pin, JSON-RPC envelope encoding, operator write paths).
These are the ones a check cannot make for you.

## Design

- Reuse before writing: search this repo, then the stdlib, then maintained
  libraries. Build from scratch only for a gap none of them fills.
- Interfaces stay minimal: no method that duplicates an existing one's
  semantics, and no silent no-op that breaks callers relying on it — narrow
  the interface or add a capability interface instead.
- Options are compile-time safe: a `func(*Concrete)` option or a config field,
  never a type assertion against an anonymous interface inside the option (#4638).
- No parallel config/data types mirroring an existing one; embed or reuse it.
- Packages expose interfaces, result types, and constructors. Add an
  intermediate config type only when runtime shape differs from input; put
  implementation detail under `internal/`.
- Constructors reject invalid input loudly (nil deps, out-of-range numbers,
  unknown enum strings). Zero must not silently mean "unlimited".
- An exported function whose behavior depends on injected infrastructure
  documents what the injection solves, what it does not (e.g. cross-replica
  delivery), and what the caller must do.

## Correctness

- A nil parse error means the input was syntactically acceptable, not that it
  meets the call site's needs; validate the parsed value.
- Never mutate caller-owned maps, slices, or pointees (including values from
  context or a cache); clone first, deep-copy when elements are references.
- Every acquired resource has a release on every path: goroutines can exit,
  caches are bounded, tickers stop, handles close.
- Drain a response body (`io.Copy(io.Discard, resp.Body)`) before closing it
  on early-exit paths.
- Write the durable store first, then in-memory state, and only on success.
- One synchronization primitive per data set; outgrow `sync.Map` into a
  mutex-guarded map rather than mixing the two.

## Errors and logging

- Return errors; a deliberately ignored error gets a comment saying why.
  Either log a failure or return it, never both (#6284).
- No credentials, tokens, or keys in errors or logs.
- Successful operations are silent at INFO and above. DEBUG for diagnostics,
  WARN for non-fatal problems.
- A line an unauthenticated caller can trigger at request rate stays at DEBUG
  (add a metric if operators need the signal); the exception is a deliberate
  WARN for a request-shape rejection, which names what was rejected (#6283, #6709).
- Log startup conditions once, after defaults and merges are applied, keyed on
  server-minted identifiers (#6283).

## Comments

- A comment that contradicts the code is a bug: update every comment that
  describes behavior you change, especially concurrency claims.
- A doc comment is a contract. Before relying on a documented promise, confirm
  every implementation honors it (#6284, #6490).
- Only claim a lock is held, or that something would deadlock, after checking.
  Put locking invariants in the function's doc comment.
- `//nolint` only for a confirmed false positive, with the reason.
