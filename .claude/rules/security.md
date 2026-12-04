---
paths:
  - "**/*.go"
---

# Security Judgment Rules

- Never optimize past the component that enforces auth, authorization, rate
  limits, or policy. Type-asserting or reaching into an internal field to get
  a "more direct" address to a workload is a vulnerability, not a shortcut.
- Proxy families share one issuer+subject session binding and ownership check:
  bind at creation before publishing the session; validate every
  session-bearing request after authentication and before routing,
  restoration, or other side effects; reject foreign or unowned sessions
  without leaking metadata or destroying the owner's session; malformed
  identities never downgrade to unauthenticated access.
- Do not persist internal addresses (hosts, IPs, pod names, service URLs) in
  shared stores or client-visible config; store a logical identifier and
  resolve it through the enforcing path. Prefer routing derived from the
  request over stored routing.
- go-jose v3 and fosite `token/jwt` have no JSON nesting limit
  (GHSA-vvm8-gf78-28g4). depguard only catches new imports, so new parsing in
  an already-allowlisted file must refuse `fositejose.IsUnsafeJWS` tokens first.
- Security migrations must keep existing consumers (older running processes,
  separately installed binaries sharing state) able to read and write; if they
  cannot, call the change breaking.

## Fixing a reported advisory

1. Reproduce it yourself; do not rely on the reporter's PoC.
2. Derive the fix from this codebase's precedent for the same shape. Read the
   advisory's suggested remediation only afterwards: two past suggestions
   (GHSA-8rgq-f53x-rcp6, GHSA-5jfr-jf2r-pcfj) would have added a bypass or
   broken every in-cluster deployment.
3. Check `git log` for a deliberate PR behind the claimed defect.
4. Name each behavior the fix changes for existing deployments. Prefer
   fail-closed with an operator-visible WARN over silent breakage.
5. For oss-scanner findings, add one `Fixes: ANT-…` trailer per fixed finding
   above `Co-Authored-By`, and repeat them in the fork PR body (precedent
   `5d2fd9a27`).
