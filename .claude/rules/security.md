---
paths:
  - "**/*.go"
---

# Security Rules

Applies to all Go files in the project.

## Session Ownership

Reuse the common issuer+subject session binding and ownership middleware across proxy families. Bind at creation before atomic publication; validate every session-bearing request after authentication and before routing, restoration, or other side effects. Reject foreign or unowned sessions without disclosing metadata or destroying the owner's session; malformed identities must never downgrade to unauthenticated access.

## Don't Store Internal Addressing in Shared State

Never persist internal infrastructure addresses (hostnames, IPs, service URLs, pod names) into shared or external state stores (databases, caches, config passed to clients).

Internal addresses stored externally:
- Leak topology to anyone who can read the store
- May allow callers to bypass security middleware by using the stored address directly
- Couple your routing logic to volatile infrastructure state that changes independently

**Instead**: derive routing from stable, non-sensitive inputs (e.g. a session ID, a content hash, a logical name). If you must store a target, store a logical identifier and resolve it at use time through a path that enforces security controls.

## Route Through Security-Enforcing Components

Always route traffic through the component responsible for auth, rate limiting, or policy enforcement — never optimize past it.

A direct path that skips middleware is a vulnerability, not a performance improvement. If you find yourself type-asserting, casting, or reaching into an internal field to get a "more direct" address, stop and ask whether the shortcut bypasses any security boundary.

When multiple routing options exist (e.g. a proxy vs. a raw address), choose the one where security controls are guaranteed to be in the critical path.

## Prefer Stateless Routing Over Stored Routing

When routing can be derived deterministically from stable request properties, compute it on every request rather than storing it.

Storing routing decisions:
- Creates state that must be recovered correctly after restarts
- Introduces a window where stored state is stale or wrong
- Expands the attack surface of the state store

If the same input always maps to the same destination (consistent hashing, modular arithmetic, content addressing), there is no need to store the mapping. Remove the stored state and eliminate the recovery problem entirely.

## Own the Fix for a Reported Security Advisory

Verify the reported bug yourself, then derive the fix from this codebase's existing
answer for the same shape. Read the advisory's "Recommended remediation" section
only afterwards, as a cross-check — never as the design input.

Reporters do not know our invariants, and two ToolHive advisories have shipped
unsafe remediation advice:

- **GHSA-8rgq-f53x-rcp6** advised preserving the full `completion/complete` params
  as authorization context. Doing so introduced a *new* bypass: Cedar namespaces
  arguments as `arg_*`, and the parser hands that method its entire params map, so
  a caller could forge `arg_env` and satisfy a policy condition the real
  `prompts/get` could never satisfy.
- **GHSA-5jfr-jf2r-pcfj** advised installing a private-IP deny on vmcp backends,
  which resolve to RFC 1918 pod IPs — it would have broken every in-cluster
  deployment on the first request.

When fixing one:

1. Reproduce the bug independently; do not rely on the reporter's PoC.
2. Find the codebase's precedent for the same shape and let that drive the design.
3. Check `git log` for a deliberate PR behind the claimed defect — intended,
   documented behavior is not a vulnerability.
4. Name the behavior the fix changes for existing deployments (requests that
   previously succeeded, forward-compatibility breaks, new amplification) and treat
   each as an explicit decision. Prefer fail-closed *with* an operator-visible
   signal — log request-shape rejections at WARN — over silent breakage.

## Credit oss-scanner Findings in the Fix Commit

A commit that fixes an advisory reported by oss-scanner (Anthropic's OSS scanner)
names each finding it fixes with a trailer line just above `Co-Authored-By`:

```
Fixes: ANT-2026-EG8D9O9P
```

Anthropic tracks whether enrolled projects act on its findings by these IDs.

- Take the `ANT-…` ID from the advisory description. When a scanner advisory was
  closed as a duplicate into a maintainer-authored one, the ID is on the closed
  duplicate.
- Add one line per finding the commit actually fixes. Leave out findings it only
  touches or leaves open.
- Advisory-fork merges are squashed, so repeat the same lines in the fork PR body.

Precedent: `5d2fd9a27` (GHSA-q656).

## Score Advisory Severity Against Published Precedent

Score a report's CVSS 3.1 vector against ToolHive's published advisories of the
same class, not a strict reading of the CVSS user guide. Using the guide alone,
for example raising AC to L because an opt-in feature is "the vulnerable
configuration", inflates scores past what the project has published for the same
kind of flaw.

| Class | Anchor vector | Score | Precedent |
|---|---|---|---|
| Pre-auth memory or CPU exhaustion in the auth server or vMCP | `AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H` | 5.9 | GHSA-9g36, GHSA-5qvc, GHSA-w35h, GHSA-wj8j |
| Cedar tool-annotation (hint) bypass that stays within the caller's own session | `AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N` | 3.1 | GHSA-f3jp |
| Container reaching services on the host | `AV:A/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 5.2 | GHSA-v7q7 |
| Needs a malicious backend or MCP server the operator chose to run, and the flaw lies outside ToolHive's isolation boundary | low, or a public hardening issue | — | #7538 |

- The DoS anchor uses AC:H because these services already fall to a plain flood of
  large headers. Such a bug makes an outage cheaper; it does not make one possible.
- When a score departs from its class anchor, say why in the advisory.
- When citing precedent outside the private advisory, use only published advisories.
- A report that defeats any control ToolHive enforces (container isolation, network or
  egress policy, authentication, authorization, secret or credential handling, audit
  logging, or the memory and CPU bounds applied to backend-supplied data) is never a
  public hardening issue, even when it needs a malicious MCP server. A backend that
  exhausts a shared vMCP process is such a case (GHSA-2f8h).
  Keep it in the private advisory flow. Score it against the closest class anchor above,
  or from the CVSS guide when none fits, and say why in the advisory.

## Preserve Access Across Security Migrations

Security migrations may be automatic, but must preserve access for supported
consumers, including already-running older processes and independently installed
binaries sharing persisted state. Replacing an executable does not upgrade a
running process. A confirmation prompt does not establish compatibility.

Reading the old format is not enough: verify that existing consumers can still
read and write the state produced by the new version, including after migration
and on failure paths. If they cannot, classify the change as breaking rather than
claiming backward compatibility. Preserve access without silently downgrading
existing protection, and document recovery that retains users' data and credentials.

## All Requests Must Pass Through the Proxy Runner

Every request to a managed container (MCP server or tool) must flow through the proxy runner (`pkg/runner/proxy`). Bypassing it is a vulnerability, not an optimization.

The proxy runner is the single enforcement point for:
- Authentication and authorization checks
- Secret injection and credential management
- Network policy and egress controls
- Audit logging

Any code that constructs a direct connection to a container — by using a raw host:port, reaching past the proxy interface, or type-asserting to an underlying transport — skips these controls entirely.

**If you find a code path that contacts a container without going through the proxy runner, treat it as a security bug and fix it.**

## Guard JWTs Before go-jose v3 Parses Them

Never hand an untrusted JWT to go-jose v3 or fosite's `token/jwt` package, directly or through a new fosite route or handler, without first refusing it with `fositejose.IsUnsafeJWS`: go-jose v3 decodes JSON with no nesting limit (GHSA-vvm8-gf78-28g4), and the `restrict_go_jose_v3` depguard list in `.golangci.yml` only catches new imports, not new parsing in files already on it.
