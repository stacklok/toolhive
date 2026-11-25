# VirtualMCPServer Kubernetes Guide

This guide provides specialized content for migrating to Kubernetes and troubleshooting VirtualMCPServer deployments.

**For general VirtualMCPServer documentation**, see the [ToolHive Documentation Website](https://docs.stacklok.com/toolhive/):
- [Introduction to Virtual MCP Servers](https://docs.stacklok.com/toolhive/guides-vmcp/intro)
- [Configuration Guide](https://docs.stacklok.com/toolhive/guides-vmcp/configuration)
- [Authentication Patterns](https://docs.stacklok.com/toolhive/guides-vmcp/authentication)
- [Tool Aggregation](https://docs.stacklok.com/toolhive/guides-vmcp/tool-aggregation)
- [Quickstart Tutorial](https://docs.stacklok.com/toolhive/tutorials/quickstart-vmcp)

**For API field definitions**, see the [VirtualMCPServer API Reference](virtualmcpserver-api.md).

## Table of Contents

- [Migration Guide: CLI to Kubernetes](#migration-guide-cli-to-kubernetes)
- [Troubleshooting](#troubleshooting)
- [Related Resources](#related-resources)

## Migration Guide: CLI to Kubernetes

### Overview

Migrating from CLI (`thv`) to Kubernetes deployment provides several benefits:
- **Scalability**: Run multiple instances, automatic restarts
- **Multi-tenancy**: Isolate workloads by namespace
- **GitOps**: Declarative configuration management
- **High availability**: Kubernetes self-healing and scheduling

This guide covers migrating both individual MCPServers and VirtualMCPServers.

### Migrating Individual MCP Servers

#### Step 1: Export from CLI

Export your existing workload configuration:

```bash
# Export as Kubernetes YAML (recommended)
thv export my-server ./my-server.yaml --format k8s

# Or export as RunConfig JSON for manual conversion
thv export my-server ./my-server-config.json --format json
```

The `--format k8s` option automatically converts to MCPServer CRD format.

#### Step 2: Review and Adjust

Review the exported YAML and make any necessary adjustments:

```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPServer
metadata:
  name: my-server
  namespace: default  # Adjust namespace if needed
spec:
  image: ghcr.io/example/my-server:latest
  transport: streamable-http
  proxyPort: 8080
  mcpPort: 8080
  # Review and adjust these fields:
  resources:
    requests:
      cpu: "100m"
      memory: "128Mi"
    limits:
      cpu: "200m"
      memory: "256Mi"
```

**Key adjustments**:
- **Namespace**: Choose appropriate namespace
- **Resources**: Set CPU/memory limits for Kubernetes
- **Service Type**: Defaults to ClusterIP (change to LoadBalancer if needed)
- **Authentication**: OIDC configs may need URLs updated for cluster context

#### Step 3: Deploy to Kubernetes

```bash
# Install operator if not already installed
helm install toolhive-operator-crds oci://ghcr.io/stacklok/toolhive/toolhive-operator-crds
helm install toolhive-operator oci://ghcr.io/stacklok/toolhive/toolhive-operator \
  -n toolhive-system --create-namespace

# Apply the MCPServer
kubectl apply -f my-server.yaml

# Verify deployment
kubectl get mcpserver my-server
kubectl get pods -l app.kubernetes.io/name=my-server
```

#### Step 4: Update Clients

Update MCP clients to use the new Kubernetes service endpoint:

**Before (CLI)**:
```
http://localhost:8080
```

**After (Kubernetes - in cluster)**:
```
http://my-server.default.svc.cluster.local:8080
```

**After (Kubernetes - external)**:
```bash
# Option 1: Port-forward for testing
kubectl port-forward service/my-server 8080:8080

# Option 2: Use LoadBalancer
kubectl get service my-server
# Use EXTERNAL-IP from output

# Option 3: Use Ingress
https://my-server.example.com
```

#### Step 5: Decommission CLI Instance

Once verified in Kubernetes:

```bash
# Stop and remove CLI workload
thv stop my-server
thv rm my-server
```

### Migrating VirtualMCPServers

#### Understanding the Migration

A VirtualMCPServer in Kubernetes aggregates multiple backend MCPServers. The CLI equivalent would be running multiple `thv` instances with a group.

**CLI Setup Example**:
```bash
# CLI: Running multiple servers
thv run github --image ghcr.io/example/github-mcp
thv run jira --image ghcr.io/example/jira-mcp
thv run slack --image ghcr.io/example/slack-mcp

# Note: CLI grouping works differently - backends reference groups via config
```

**Kubernetes Equivalent**: VirtualMCPServer + MCPGroup + MCPServers

#### Step 1: Export Backend Servers

Export each backend server individually:

```bash
thv export github ./github.yaml --format k8s
thv export jira ./jira.yaml --format k8s
thv export slack ./slack.yaml --format k8s
```

#### Step 2: Create MCPGroup

Create an MCPGroup to organize the backends:

```yaml
# mcp-group.yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPGroup
metadata:
  name: my-services
  namespace: default
spec:
  description: Migrated from CLI group 'my-services'
```

#### Step 3: Link Backends to Group

Add `groupRef` to each exported MCPServer:

```yaml
# github.yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPServer
metadata:
  name: github
  namespace: default
spec:
  groupRef:
    name: my-services  # Add this field
  image: ghcr.io/example/github-mcp
  transport: streamable-http
  proxyPort: 8080
  mcpPort: 8080
```

Repeat for `jira.yaml` and `slack.yaml`.

#### Step 4: Create VirtualMCPServer

Create a VirtualMCPServer to aggregate the backends:

```yaml
# virtual-mcp-server.yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: VirtualMCPServer
metadata:
  name: my-vmcp
  namespace: default
spec:
  groupRef:
    name: my-services
  config: {}

  # Configure authentication (adjust from CLI if using OIDC)
  # For OIDC, use oidcConfigRef with a shared MCPOIDCConfig resource:
  #   type: oidc
  #   oidcConfigRef:
  #     name: my-oidc-config
  #     audience: my-vmcp
  incomingAuth:
    type: anonymous  # Or configure OIDC (see above)
    authzConfig:
      type: inline
      inline:
        policies:
          - 'permit(principal, action, resource);'

  # Backend authentication discovery
  outgoingAuth:
    source: discovered

  # Tool aggregation strategy
  aggregation:
    conflictResolution: prefix
    conflictResolutionConfig:
      prefixFormat: "{workload}_"
```

#### Step 5: Deploy Everything

```bash
# Deploy in order: Group → Backends → VirtualMCP
kubectl apply -f mcp-group.yaml
kubectl apply -f github.yaml
kubectl apply -f jira.yaml
kubectl apply -f slack.yaml
kubectl apply -f virtual-mcp-server.yaml

# Verify deployment
kubectl get mcpgroup my-services
kubectl get mcpserver
kubectl get virtualmcpserver my-vmcp
```

#### Step 6: Verify and Test

Check that the VirtualMCPServer discovered all backends:

```bash
# Check discovered backends
kubectl get virtualmcpserver my-vmcp -o jsonpath='{.status.discoveredBackends}' | jq

# Test connectivity
kubectl port-forward service/my-vmcp 8080:8080
# Test with MCP client at http://localhost:8080
```

#### Step 7: Update Clients and Decommission CLI

Update clients to use the VirtualMCPServer endpoint and remove CLI instances:

```bash
# Stop CLI instances
thv stop github jira slack

# Remove CLI instances
thv rm github jira slack

# Remove CLI group
thv group rm my-services
```

### Migration Checklist

Use this checklist to ensure complete migration:

**Pre-Migration**:
- [ ] Document all running CLI workloads (`thv list`)
- [ ] Export configurations for all workloads
- [ ] Note any custom authentication or middleware configurations
- [ ] Identify workload dependencies and groups
- [ ] Plan namespace strategy for Kubernetes

**During Migration**:
- [ ] Install ToolHive operator in Kubernetes
- [ ] Create namespaces if needed
- [ ] Deploy MCPGroups (if using VirtualMCPServers)
- [ ] Deploy all backend MCPServers
- [ ] Link MCPServers to MCPGroups
- [ ] Deploy VirtualMCPServers
- [ ] Verify all resources are Ready

**Post-Migration**:
- [ ] Test all MCP server endpoints
- [ ] Verify tool/resource/prompt availability
- [ ] Update client configurations
- [ ] Test authentication flows
- [ ] Monitor for errors or issues
- [ ] Decommission CLI instances
- [ ] Update documentation with new endpoints

### Common Migration Scenarios

#### Scenario 1: Simple MCP Server

**CLI**:
```bash
thv run weather --image ghcr.io/example/weather:latest
```

**Kubernetes**:
```bash
thv export weather ./weather.yaml --format k8s
kubectl apply -f weather.yaml
```

#### Scenario 2: MCP Server with OIDC

**CLI** (with local OIDC config):

```bash
thv run github \
  --image ghcr.io/example/github-mcp \
  --oidc-issuer https://auth.example.com \
  --oidc-client-id github-client
```

**Kubernetes**:

The preferred approach is to create a shared `MCPOIDCConfig` resource and reference it via `oidcConfigRef`. This lets you define OIDC provider settings once and reuse them across multiple servers.

See example configurations:

- [mcpserver_with_oidcconfig_ref.yaml](../../examples/operator/mcp-servers/mcpserver_with_oidcconfig_ref.yaml) — Shared MCPOIDCConfig (preferred)

Inline OIDC and Kubernetes SA OIDC variants were deprecated and removed; use `MCPOIDCConfig` references instead.

#### Scenario 3: Grouped Servers (CLI) → VirtualMCPServer (K8s)

**CLI**:
```bash
thv run backend1 --image ghcr.io/example/backend1
thv run backend2 --image ghcr.io/example/backend2
thv group create services
# Note: In CLI, workloads are linked to groups via their configuration
```

**Kubernetes**:
```bash
# Export backends
thv export backend1 ./backend1.yaml --format k8s
thv export backend2 ./backend2.yaml --format k8s

# Create manifests (add groupRef to each backend YAML)
cat > resources.yaml <<EOF
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPGroup
metadata:
  name: services
---
# Include backend1.yaml content with groupRef: {name: services}
# Include backend2.yaml content with groupRef: {name: services}
---
apiVersion: toolhive.stacklok.dev/v1beta1
kind: VirtualMCPServer
metadata:
  name: services-vmcp
spec:
  groupRef:
    name: services
  incomingAuth:
    type: anonymous
  outgoingAuth:
    source: discovered
  aggregation:
    conflictResolution: prefix
EOF

kubectl apply -f resources.yaml
```

### Troubleshooting Migration Issues

#### Issue: Exported YAML fails validation

**Solution**: Check for CLI-specific fields that need adjustment:
- Update URLs from `localhost` to cluster DNS names
- Add namespace to metadata
- Set appropriate resource limits
- Remove CLI-specific configurations

#### Issue: OIDC authentication not working

**Solution**: Update OIDC URLs for Kubernetes context:
- `resourceUrl` should use cluster service DNS
- `issuer` should be accessible from pods
- Verify secrets are in the same namespace
- Check RBAC permissions for service accounts

#### Issue: Backend servers not discovered by VirtualMCPServer

**Solution**:
- Verify all MCPServers have `groupRef.name` set
- Ensure all resources are in the same namespace
- Check MCPServer status: `kubectl get mcpserver`
- Review VirtualMCPServer conditions: `kubectl describe virtualmcpserver <name>`

#### Issue: Performance degradation after migration

**Solution**:
- Increase pod resources (CPU/memory)
- Adjust timeout configurations
- Check network policies aren't blocking traffic
- Monitor pod metrics: `kubectl top pod`

### Best Practices

1. **Test in Staging First**: Migrate to a staging Kubernetes cluster before production
2. **Gradual Migration**: Migrate one workload at a time, verify before proceeding
3. **Keep CLI Running**: Run CLI and K8s in parallel during testing
4. **Document Endpoints**: Maintain a mapping of old (CLI) to new (K8s) endpoints
5. **Monitor Closely**: Watch logs and metrics after migration
6. **Plan Rollback**: Keep CLI configurations as backup until migration is stable
7. **Use GitOps**: Store Kubernetes manifests in Git for versioning and rollback

### Using MCPServerEntry for Remote Backends

For remote MCP servers that don't need a dedicated proxy, use `MCPServerEntry` instead of `MCPRemoteProxy`. This avoids deploying unnecessary proxy pods.

**Before (MCPRemoteProxy — deploys a proxy pod):**
```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPRemoteProxy
metadata:
  name: context7
spec:
  remoteUrl: https://mcp.context7.com/mcp
  transport: streamable-http
  groupRef:
    name: engineering-team
  # Requires OIDC config, deploys proxy pod
```

**After (MCPServerEntry — zero infrastructure):**
```yaml
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPServerEntry
metadata:
  name: context7
spec:
  remoteUrl: https://mcp.context7.com/mcp
  transport: streamable-http
  groupRef:
    name: engineering-team
  # No pods deployed, VirtualMCPServer connects directly
```

MCPServerEntry supports `tokenExchange`, `headerInjection`, `unauthenticated`,
`awsSts`, `upstreamInject`, `obo`, and `xaa` via
`externalAuthConfigRef`, and can use `caBundleRef` for internal CA certificates.
See the [examples](../../examples/operator/mcp-server-entries/) for complete
configurations.

## Troubleshooting

### Deployment Issues

#### VirtualMCPServer Stuck in "Pending" Phase

**Symptoms**:

```bash
kubectl get virtualmcpserver my-vmcp
# NAME      PHASE     AGE
# my-vmcp   Pending   5m
```

**Common Causes and Solutions**:

**1. MCPGroup Not Found**

```bash
kubectl get virtualmcpserver my-vmcp -o yaml | grep -A 5 conditions
# Look for: GroupRefValidated: False
```

**Solution**: Verify the MCPGroup exists:

```bash
kubectl get mcpgroup <group-name>
```

Create if missing or fix `spec.groupRef.name` in VirtualMCPServer spec.

**2. No Backend MCPServers in Group**

```bash
kubectl get mcpserver -o custom-columns=NAME:.metadata.name,GROUP:.spec.groupRef.name
```

**Solution**: Create MCPServers and link them to the group:

```yaml
spec:
  groupRef:
    name: <group-name>
```

**3. Backend MCPServers Not Ready**

```bash
kubectl get mcpserver
# Check STATUS column
```

**Solution**: Check backend server logs:

```bash
kubectl logs -l app.kubernetes.io/name=<mcpserver-name>
kubectl describe mcpserver <mcpserver-name>
```

#### VirtualMCPServer in "Degraded" Phase

**Symptoms**:

```bash
kubectl get virtualmcpserver my-vmcp -o jsonpath='{.status.phase}'
# Degraded
```

**Common Causes and Solutions**:

**1. Some Backends Unhealthy**

```bash
kubectl get virtualmcpserver my-vmcp -o jsonpath='{.status.discoveredBackends}' | jq
# Check "status" field for each backend
```

**Solution**: Investigate unhealthy backends:

```bash
kubectl get mcpserver <backend-name>
kubectl logs <backend-pod-name>
kubectl describe pod <backend-pod-name>
```

**2. Partial Failure Mode Configuration**

Check your configuration:

```yaml
spec:
  operational:
    failureHandling:
      partialFailureMode: best_effort  # vs fail
```

**Solution**: If using `best_effort` mode, this is expected behavior when some backends are down. VirtualMCPServer continues serving healthy backends.

To require all backends to be healthy, use `partialFailureMode: fail`.

#### Authentication Failures

**Symptoms**:
- Clients cannot connect to VirtualMCPServer
- 401 Unauthorized errors
- 403 Forbidden errors

**Common Causes and Solutions**:

**1. Missing OIDC Client Secret**

```bash
kubectl get secret oidc-client-secret
```

**Solution**: Create the secret:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: oidc-client-secret
  namespace: default
type: Opaque
stringData:
  clientSecret: "YOUR_SECRET"
```

**2. Incorrect OIDC Configuration**

Check VirtualMCPServer events:

```bash
kubectl describe virtualmcpserver my-vmcp
```

**Solution**: Verify OIDC settings:
- `issuer`: Must match your OIDC provider URL exactly
- `clientId`: Must match the registered client in OIDC provider
- `audience`: Must match the expected audience claim
- `resourceUrl`: Must match the VirtualMCPServer's accessible URL

**3. Authorization Policy Errors**

**Solution**: Test with a permissive policy first:

```yaml
authzConfig:
  type: inline
  inline:
    policies:
      - 'permit(principal, action, resource);'
```

Then gradually add restrictions. Common Cedar policy issues:
- Check syntax is correct
- Verify attribute names match token claims
- Test policies with different user roles

**Multiple upstream IDPs**: when `spec.authServerConfig` declares more than
one `upstreamProviders` entry, Cedar evaluates claims from the first one by
default. Pin a specific provider explicitly via
`spec.authServerConfig.primaryUpstreamProvider`:

```yaml
spec:
  authServerConfig:
    issuer: https://vmcp.example.com
    primaryUpstreamProvider: okta   # must match one of the configured upstreams
    upstreamProviders:
      - name: okta
        type: oidc
        # ...
      - name: github
        type: oauth2
        # ...
  incomingAuth:
    authzConfig:
      type: inline
      inline:
        policies:
          - 'permit(principal, action, resource);'
```

**Callback URLs with multiple upstream IDPs**: each upstream provider returns
the browser to the callback route its redirect URI points at on the embedded
auth server. When `redirectUri` is not set, every provider uses
`{resourceUrl}/oauth/callback`; a provider can have a route of its own with
`redirectUri: {resourceUrl}/oauth/callback/{name}`. Register the URI at the
provider's IdP. A response that arrives on another provider's route, or whose
`iss` names another IdP, is refused with HTTP 400. Providers that share a route
can only be told apart by the RFC 9207 `iss` parameter, so give each provider
whose IdP does not send `iss` a route of its own: an OAuth 2.0 provider without
`oauth2Config.issuer` (GitHub, for example), or an OIDC provider whose IdP does
not advertise `authorization_response_iss_parameter_supported`. Set `issuer` on
an OAuth 2.0 provider only when its IdP sends `iss` in every authorization
response, exactly as the IdP sends it (no trailing slash unless the IdP sends
one). Separate routes assume each IdP matches the redirect URI exactly; an IdP
that also accepts longer URIs or paths below the registered one (GitHub does)
can answer on another provider's route, which only `iss` can then catch. The auth server logs every provider's redirect URI once at startup,
and a WARN for each provider whose responses it cannot tell apart from another
provider's, naming the redirect URI to register instead. A later release will
refuse those layouts and default every provider after the first to its own
route.

> **Upgrading a multi-provider deployment.** Defaults do not change, so no
> redirect URI needs registering again. After the upgrade:
>
> - If Google (or another IdP) is both the OIDC sign-in provider and an OAuth
>   2.0 provider, for example for Drive or Gmail scopes, the OAuth 2.0 one
>   keeps working when its `tokenEndpoint` is the token endpoint the OIDC
>   provider discovers (`https://oauth2.googleapis.com/token`). With another
>   token endpoint, set `issuer` on it to the IdP's issuer
>   (`https://accounts.google.com`); otherwise every login through it fails
>   with HTTP 400, because the IdP's `iss` names the other provider. The same
>   applies to two clients in one Keycloak realm.
> - A provider whose IdP advertises `iss` support, or an OAuth 2.0 provider
>   with `issuer` set, must send `iss`; a response without it gets HTTP 400.
> - An ingress with an exact-path `/oauth/callback` rule must pass
>   `/oauth/callback/{name}` through for providers given their own route.
> - A `redirectUri` that names a per-provider route followed by a slash (with
>   two or more providers), or an OAuth 2.0 `issuer` that is not a valid URL or has a query or fragment, puts the VirtualMCPServer in
>   phase `Failed` with an `AuthServerConfigInvalid` condition naming the
>   provider, and `Ready` turns `False`. The existing Deployment keeps running
>   on the previous configuration until the spec is fixed.
> - Act on the startup WARNs before the release that refuses those layouts.

**Optional upstreams**: by default the vMCP fails to start when any
upstream cannot be reached, because an `oidc` upstream runs discovery at
startup. A later upstream that only some users need can set `required: false`
so the vMCP starts without it and retries discovery in the background:

```yaml
spec:
  authServerConfig:
    upstreamProviders:
      - name: okta          # the first upstream must stay required
        type: oidc
        # ...
      - name: partner
        type: oidc
        required: false     # oidc with a clientId only, no dcrConfig
        oidcConfig:
          issuerUrl: https://idp.partner.example.com
          clientId: vmcp
          # ...
```

While the upstream is unavailable, a user whose chain reaches it is sent
back to the client with `error=temporarily_unavailable`, and the
VirtualMCPServer shows the condition `UpstreamDiscoveryFailed=True` naming it.
Admission rejects `required: false` on the first upstream. On an `oauth2`
upstream, with `dcrConfig`, or on the upstream named by
`primaryUpstreamProvider`, the operator rejects it instead: the
VirtualMCPServer shows `AuthServerConfigValidated=False` and phase `Failed`.
The field defaults to `true`. See
[Optional Upstreams at Startup](../arch/10-virtual-mcp-architecture.md#optional-upstreams-at-startup).

**Which token's claims a policy sees**: Cedar reads the primary upstream
provider's *access token*. Claims that token asserts always win. Providers
routinely split what they assert across their two tokens — `email` and group
membership are both commonly in the `id_token` only — so any claim the access
token does **not** carry falls back to **that same provider's `id_token`**
(captured at login and stored alongside its access token). Provenance is preserved
either way, since both tokens come from one login at one provider: `principal has
claim_email` means "this upstream asserted an email", and `principal in
THVGroup::"platform-eng"` means "this upstream put the user in that group". When a
fallback happens the proxy logs, at debug level and at most once per 30s:

```
DEBUG upstream access token omits claims the upstream ID token asserts; using the
     ID token's values for Cedar evaluation provider=okta claims="[email groups]"
```

Group and role claims are included, under whatever name the provider uses — the
well-known names, `spec.incomingAuth.authzConfig.groupClaimName`/`roleClaimName`,
and URI-style names such as `https://example.com/groups` alike. So are
`email_verified` and any other claim the provider asserts about the user or their
login (`acr`, `amr`, `auth_time`). Read the group-revocation callout below before
relying on this.

**ToolHive's client registration is authoritative for what the access token
omits.** Identity providers compute group and role claims per client or per
audience: Entra ID builds each token from its app registration's group and
app-role configuration, Okta configures group claims per authorization server and
app, Auth0 Actions set each token's claims separately, and Keycloak resolves
`realm_access`/`resource_access` through the requesting client's role scope
mappings. A group or role claim filled from the `id_token` is therefore the answer
for ToolHive's own client registration at the IdP, not the resource API's. When
the access token carries no group or role claim, configure group filters, app
roles and client scopes on that registration.

Three categories are never taken from the `id_token`, no matter what the access
token carries:

* Claims that describe the `id_token` itself rather than the user — `iss`, `aud`,
  `exp`, `nbf`, `iat`, `jti`, `nonce`, `at_hash`, `c_hash`, `s_hash`, `azp`,
  `sid`, `client_id`; the token-type, version and binding claims `typ`,
  `token_use`, `uti`, `rh`, `idtyp`, `ver`, `cnf`; the requesting client's
  `appid`, `appidacr`, `azpacr`, `cid`, `gty`, `allowed-origins`; and
  `session_state`, `xms_cc`, `acrs`. That `id_token`'s audience is ToolHive's own
  auth-server client, so a policy gating on the resource-server `aud`, on token
  lifetime, or on the requesting `client_id` would otherwise read a fact about a
  different token.
* **`scope` and `scp`**, the delegated grant, along with the RFC 8693
  delegation claims `act` and `may_act` and RFC 9396 `authorization_details`. A
  group is a fact about the *user*,
  which either token can usually report; a scope is the authority *a particular
  token* carries, and the only authority at issue is the access token's. Where a
  provider emits `scope` in an `id_token` at all (it is not a standard `id_token`
  claim) it may echo what the client *requested* rather than what the user
  *granted* — and granular or incremental consent makes those differ routinely.
  So a `claimset_scp` or `claim_scope` gate only ever matches what the access
  token asserts. Put scopes policies depend on in the access token.
* `sub`, the principal. A rule keyed on `Client::"<upstream-subject>"` keeps
  matching the upstream identity, and an access token with no `sub` is rejected
  outright rather than having a principal chosen for it. An opaque access token
  is the one case where the `id_token`'s `sub` is used — see below.

**Precedence is fill-only, not union.** A claim the access token asserts is used
verbatim and is never extended. If your provider filters group claims per
application (Okta group filters, Entra group-claim configuration) so that the
access token carries a *partial* group list and the `id_token` carries the full
one, policies see the partial list. That is deliberate: the access token's list is
the provider's answer to "which of this user's groups are relevant to this
resource server", and unioning in a list minted for a different audience would
restore groups the provider chose to withhold. If policies need the fuller list,
configure the upstream to assert it in the access token.

Fill-only has three consequences worth knowing:

* **Group and role claims come from one token.** If the access token carries a
  list under any claim ToolHive reads groups from (`groupClaimName`,
  `roleClaimName`, or one of the defaults `groups`, `roles` and
  `cognito:groups`), the `id_token` fills none of them; a null or non-list value
  does not count. So one decision never combines the access token's `groups`
  with the `id_token`'s `roles`, and an `id_token`-only `groups` cannot hide the
  access token's `roles`. A name that is not filled is also absent as a
  `claim_<name>` attribute.
* **Empty per-audience filters.** When a group filter matches none of the user's
  groups, providers typically omit the claim from the access token rather than
  emit an empty list, and the client registration's list is then filled in.
  Apply the same filter to ToolHive's client registration, have the upstream
  emit an empty claim, or keep groups out of the `id_token`.
* **Entra ID app roles.** `roles` lists the user's role assignments on the app
  the token was issued for: the resource API in the access token, ToolHive's
  auth-server client in the `id_token`. Entra omits `roles` when the user has no
  assignment on the resource, so with no group or role claim in the access token
  the client app's roles are filled in. Assign app roles on the client
  registration accordingly, or use one registration for both.

> **Warning**: how fresh `id_token`-sourced groups are depends on the provider.
>
> **Read this if your provider asserts groups in the `id_token`.** The stored
> `id_token` is used even after it expires.
>
> * An expired `id_token` triggers an upstream refresh even while the access
>   token is still valid. Entra ID, Okta, Auth0 and Keycloak return a new
>   `id_token` on refresh when `openid` was requested, so for them filled groups
>   track the provider at about the `id_token`'s lifetime. Google returns one
>   too when `openid` was granted, but does not guarantee the same claims on
>   it (see "Opaque upstream access tokens" below).
> * A provider that does not rotate the `id_token` on refresh, or a refresh that
>   fails, leaves the old one in place, and its groups keep granting for as long
>   as the session is kept alive.
>   `spec.authServerConfig.tokenLifespans.refreshTokenLifespan` is renewed on
>   every refresh, so it bounds only idle sessions.
> * Keycloak (and apparently Entra ID) omit `groups` when the user has none
>   instead of sending an empty list. After a user's **last** group is revoked,
>   the refreshed access token carries no group claim and the `id_token` is
>   consulted. Both return a new `id_token` on the same refresh, which omits
>   `groups` too, so no stale list is filled. A stale list survives only when
>   such a provider does not rotate the `id_token` or the refresh fails.
>
> Rejecting an expired `id_token` is not the remedy: it would flip policies from
> permit to deny mid-session for *every* user at once, not just a revoked one.
>
> **What to do**: if revocation must propagate at the access token's refresh
> rate even when the `id_token` is not rotated, assert groups in the **access
> token** and keep groups out of the `id_token`. On Entra ID, Microsoft
> advises against relying on an `id_token` returned by a refresh for
> authorization, so prefer group and role claims in the access token,
> configured on the resource API's registration.

What the `id_token` contributes depends on where your provider puts claims:

* **Groups and roles in the access token**: groups come from the access token.
  Other claims it omits (`email_verified`, `acr`, `amr`, custom claims) are
  filled from the `id_token`.
* **Groups or roles in the `id_token` only**: group claims are filled from the
  `id_token`, so `permit` and `forbid` rules keyed on `THVGroup` or on a
  supplemented claim can both match.

> **Migration: claims from the `id_token`**
>
> Releases v0.41.0 through v0.69.1 fill only `name` and `email` from the
> `id_token`. Later releases fill every claim not listed above, so decisions can
> change in both directions. Review `permit` and `forbid` rules before
> upgrading: a rule keyed on a group or claim the `id_token` now supplies can
> start matching, a `!(principal has claim_X)` condition or an `unless` clause
> can stop matching, and a claim arriving with an unexpected type can make a
> policy error, which denies the request.

The token the client presented — the one ToolHive's auth server issued — is not
a claim source here, even though it mirrors a `name` and `email`, so on this path a
group, role or scope claim on it grants nothing. In a multi-upstream chain those
mirrored values come from the **first** configured upstream (the identity
provider), which need not be the provider `primaryUpstreamProvider` names, so
using them could attribute one IdP's claims to another.

**Opaque upstream access tokens**: some providers (Google's `ya29.…`, GitHub's
`gho_…`) issue access tokens that are not JWTs at all, so there are no claims in
them to read. For those, that same provider's `id_token` is the whole claim
source instead: the `id_token`'s `sub` claim is the principal, so a rule keyed on
`Client::"<sub>"` matches here exactly as it does for a JWT access token. That is
the raw `sub` claim even when an `oidc` upstream's `subjectClaim` (for example
`oid`) keys users by another claim. Its other claims pass the same "never taken"
list above — so `email`, `name` and group or role claims come through, and
`iss`, `aud`, `nonce`, `scope` and `client_id` do not. These requests are labelled
`upstream:<provider>`, like the JWT path. As on that path the `id_token` is used
after it expires. A stored `id_token` that cannot be parsed denies the request
rather than falling back, since falling back would silently change the principal.

For Google, a refreshed `id_token` may not carry the same claims as the one
from login. Google returns a new `id_token` on refresh when `openid` was
granted, and that token replaces the stored one whole. Google's OpenID Connect
reference guarantees `sub` and gives `hd` for Workspace users, but calls
`name` "never guaranteed to be present" and documents `email` only for requests
with the `email` scope. So a policy relying on `claim_name` or `claim_email`
can flip from permit to deny about an hour into a session. Key Google policies
on `sub` and `hd`, and compare the DEBUG claim-key log line before and after a
refresh before relying on anything else.

When `primaryUpstreamProvider` names an upstream **other than the first**, the
principal and every `claim_*` come from the account the user signed in with on
that leg. The auth server ties only the first upstream's login to the ToolHive
user (later legs are connect-this-backend flows and may legitimately be a
different, even personal, account). A `forbid` keyed on the first upstream's
email or subject therefore does not fire. The JWT path behaves the same way.

How far that `id_token` is trusted depends on the upstream's `type`. An `oidc`
upstream verifies it (signature, issuer, audience, nonce) at login. An `oauth2`
upstream stores any `id_token` the token response happens to carry **without
validating it**, and does not compare its `sub` with the identity it resolved
from the userinfo endpoint — it is trusted only as far as it arrived over TLS
from the provider's token endpoint. If your provider supports OpenID Connect,
configure it as `type: oidc` rather than adding `openid` to an `oauth2`
upstream's scopes.

> **Upgrading: opaque upstream access tokens**
>
> Earlier releases evaluated the ToolHive-issued token on this path instead, so a
> policy written against that token's values needs re-checking against the pinned
> provider's `id_token`. This is not specific to multi-upstream
> `VirtualMCPServer`s: every workload using the embedded auth server pins an
> upstream (a single-upstream `MCPServer` or `MCPRemoteProxy` pins its only one),
> so any whose pinned upstream is an OIDC provider with opaque access tokens, such
> as Google, is affected.
>
> * the principal is now the `id_token`'s `sub` claim rather than ToolHive's
>   internal user ID, so a rule keyed on `Client::"<internal-user-id>"` stops
>   matching and one keyed on `Client::"<sub>"` starts;
> * in a multi-upstream chain `claim_email` now names the pinned provider's email
>   rather than the first configured upstream's;
> * group and role claims the `id_token` asserts now reach Cedar, so `permit` and
>   `forbid` rules keyed on `THVGroup` can start matching;
> * a stored `id_token` that cannot be parsed now denies the request instead of
>   being ignored;
> * claims that only the ToolHive-issued token carried are no longer visible:
>   `claim_client_id`, `claim_scp`, that token's own `claim_iss`, `claim_aud`,
>   `claim_exp`, `claim_iat` and `claim_jti`, and — where the subject-identifier
>   audience opt-in applies — `claim_sub_id` and
>   `claim_https://toolhive.dev/upstream_subject`. Those claims were never
>   available when the pinned upstream issued a JWT access token either, so this
>   makes the two behave alike. The presented token's client and scopes remain
>   readable as `thv_client_id` and `thv_scopes` on every path;
> * `thv_claim_source` changes from `request:upstream-opaque` to
>   `upstream:<provider>`.
>
> **Audit `forbid` rules before upgrading.** A `permit` keyed on a claim that is
> no longer visible stops matching and denies, but a `forbid` keyed on one — for
> example `when { principal has claim_client_id && principal.claim_client_id ==
> "x" }` — or on `Client::"<internal-user-id>"` stops firing, so a request that
> was denied can now be permitted. Rewrite rules keyed on `claim_client_id` as
> `principal has thv_client_id && principal.thv_client_id == "x"` and rules keyed
> on `claim_scp` as `principal has thv_scopes &&
> principal.thv_scopes.contains("x")`; both read the token the client presented,
> on every path (see [The calling client and its
> scopes](../authz.md#the-calling-client-and-its-scopes)). Rewrite rules keyed on
> the internal user ID against the `id_token`'s `sub` or a claim the upstream
> asserts.

There are two exceptions, where Cedar evaluates the ToolHive-issued token's own
claims instead:

- **Tokens that can have no upstream session at all** — those minted by the RFC
  8693 delegation grant or the RFC 7523 JWT-bearer grant. No upstream ever logged
  the subject in, so no upstream credential exists to read.
- **Upstreams whose access token is opaque and that have no stored `id_token`**
  either. That is a pure OAuth 2.0 upstream (`type: oauth2`) — a GitHub OAuth
  app is the common case. With no upstream claim source at all, evaluation
  degrades to the request token's claims, so the principal is ToolHive's internal
  user ID rather than the upstream subject.

Every request carries a `thv_claim_source` attribute naming which trust root
asserted the claims Cedar saw — `upstream:<provider>` on the normal path above,
`request:no-upstream-session` and `request:upstream-opaque` for the two cases
here — so a policy that must only act on what an upstream actually asserted can
require it:

```plain
permit(principal, action == Action::"call_tool", resource == Tool::"deploy") when {
  principal.thv_claim_source == "upstream:okta" &&
  principal has claim_email
};
```

Every request also carries `thv_client_id` and `thv_scopes`, the `client_id`
and granted scopes of the token the MCP client presented, on every path. Use
them, not `claim_client_id` or `claim_scp`, to write rules about which client
is calling; see [The calling client and its
scopes](../authz.md#the-calling-client-and-its-scopes).

On both fallback paths the token carries no upstream attributes, so policies
keyed on `groups`, `roles` or similar will not match. What `email` and `name`
hold depends on the path: on the opaque path with no `id_token` they are
mirrored from the **first** upstream in the chain, which is not necessarily the one you pinned, so
a multi-upstream chain pinned to a later leg can see another provider's email.
Session-less tokens differ by grant, and JWT-bearer tokens carry neither. See
[What the fallback claims actually
are](../authz.md#what-the-fallback-claims-actually-are) and [tokens with no
upstream login](../authz.md#tokens-with-no-upstream-login) for the full contract,
including how this affects `forbid` rules.

Everything else still fails closed: an identity that simply arrives without
upstream credentials and says nothing about why — anonymous, local, or a bearer
token from an IdP other than the pinned one — is denied, as is a session that
exists but holds no credential for the pinned provider.

An OAuth 2.0 upstream that was never asked for the `openid` scope has no stored
`id_token`. With a JWT access token, nothing is available to fall back to and the
claim stays absent. With an opaque access token there is no upstream claim source
at all, and only in that case does Cedar evaluate the claims of the token the
client presented — so the principal is ToolHive's internal user ID rather than the
upstream subject, and a rule keyed on the upstream subject will not match. Where
the provider supports OpenID Connect, configuring it as `type: oidc` fixes this
with a verified `id_token`. Where it does not — GitHub OAuth apps, such as the
`github` upstream in the example above — no configuration fixes it yet: pinning
`primaryUpstreamProvider: github` in that example gives a principal that is the
internal user ID and an `email` that is okta's, as the first upstream. Projecting
the upstream subject onto the request identity is tracked in
[#6053](https://github.com/stacklok/toolhive/issues/6053). Either way the proxy
says so once per 30s:

```
WARN no upstream ID token stored for provider; policies referencing claims the
     access token omits will deny provider=okta

WARN no upstream ID token stored for provider with an opaque access token;
     falling back to the claims of the ToolHive-issued token, so the Cedar
     principal is ToolHive's internal user ID rather than the upstream subject
     provider=github
```

If a policy references a claim that neither the access token nor the `id_token`
carries, `principal has claim_x` is false and the policy denies — author domain
and group gates defensively with `has`, and confirm the claim is present in one of
those two tokens before gating on it.

> **Migration: `primaryUpstreamProvider` location**
>
> The field used to live under
> `spec.incomingAuth.authzConfig.inline.primaryUpstreamProvider`. It has
> moved to `spec.authServerConfig.primaryUpstreamProvider` to sit next to
> the `upstreamProviders` list it selects from. The old location is read
> for one release for backward compatibility; the controller emits a
> Warning event with reason `AuthzPrimaryUpstreamProviderDeprecated`
> whenever it consumes the deprecated location. Move the value to the new
> location to clear the warning. The deprecated field is planned for
> removal one release after the deprecation cycle.

**Authorization policy errors**: misconfigured authz surfaces on the
`AuthConfigured` condition with one of:

* `AuthzConfigMapNotFound`: the ConfigMap referenced by
  `spec.incomingAuth.authzConfig.configMap` does not exist in the
  namespace. Create it before reconciling, or fix the name.
* `AuthzConfigMapInvalid`: the ConfigMap exists but the payload is
  missing the configured key, empty, malformed YAML/JSON, fails Cedar
  validation, or is a registered non-Cedar authorizer (vMCP supports
  Cedar only). Check the payload shape (see the Cedar v1 schema in the
  example above).

**Enterprise Cedar policies that deny every request**: when a policy
walks a transitive hierarchy like `Client → ClaimGroup → PlatformRole`,
both Cedar JWT-claim mapping settings and the static entity store must
agree on the entity type. The configuration fields live on
`spec.incomingAuth.authzConfig`:

* `groupClaimName` / `roleClaimName`: JWT claim keys to extract.
* `groupEntityType`: Cedar entity type used for principal parent UIDs.
  Must match the entity type used in `entitiesJson` (e.g. `ClaimGroup`
  rather than the default `THVGroup`).

For configMap-sourced authz, the same fields can be set in the
ConfigMap payload (`cedar.group_claim_name`, `cedar.role_claim_name`,
`cedar.group_entity_type`); spec-level values on `authzConfig` override
the ConfigMap when set.

**Scope policies that deny every request**: policies that test
`principal.claimset_<name>` (for example
`principal.claimset_scope.contains("weather:read")`) deny unless the
claim is listed in `spec.incomingAuth.authzConfig.multiValuedClaims` or
in the authz payload's `cedar.multi_valued_claims`. Only list claims
whose elements never contain spaces, such as OAuth scopes. Do not list
group or role claims: a string value is split on spaces, so
`"Domain Admins"` becomes `Domain` and `Admins`. See
[Multi-valued claims](../authz.md#multi-valued-claims).

### Backend Discovery Issues

#### Backends Not Discovered

**Symptoms**:

```bash
kubectl get virtualmcpserver my-vmcp -o jsonpath='{.status.discoveredBackends}' | jq
# Empty array or missing backends
```

**Common Causes and Solutions**:

**1. Backend Not in MCPGroup**

```bash
kubectl get mcpserver <backend-name> -o yaml | grep -A1 groupRef
```

**Solution**: Verify backend has correct `groupRef`:

```bash
kubectl patch mcpserver <backend-name> --type merge -p '{"spec":{"groupRef":{"name":"<group-name>"}}}'
```

**2. Namespace Mismatch**

**Solution**: Ensure VirtualMCPServer, MCPGroup, and all MCPServers are in the same namespace (security requirement):

```bash
kubectl get virtualmcpserver,mcpgroup,mcpserver -n <namespace>
```

All resources must be in the same namespace. Move resources if needed.

**3. Backend Authentication Config Not Found**

When using `outgoingAuth.source: discovered`:

Inspect the backend resource that vMCP discovered:

```bash
kubectl get mcpserver <backend-name> -o yaml
kubectl get mcpremoteproxy <backend-name> -o yaml
kubectl get mcpserverentry <backend-name> -o yaml
```

If the referenced auth type is not supported by that consumer, its validation
condition reports `Reason: UnsupportedAuthType`, and the VirtualMCPServer
reports a condition for the affected backend as well.

An MCPServer or MCPRemoteProxy that references a `headerInjection`,
`upstreamInject`, or `xaa` config reports `ExternalAuthConfigValidated: True`
with `Reason: AppliedByVirtualMCPServer`. That is expected for a backend of a
VirtualMCPServer: the backend's own proxy does not apply these types, the
VirtualMCPServer does when it calls the backend. Without a VirtualMCPServer
that discovers the backend, the config has no effect.

If an entry declared in `spec.outgoingAuth` (`default` or `backends`) has an
unsupported type, the VirtualMCPServer keeps serving the configuration it
published before and reports `Phase: Failed`, with `Ready` set to `False` and
`Reason: UnsupportedAuthType`.

**Solution**: Either:
- Create MCPExternalAuthConfig if backend requires auth
- Remove `externalAuthConfigRef` from backend if no auth required
- Select an auth type supported by that backend resource
- Use `outgoingAuth.source: inline` and configure explicitly

### Tool Conflict Issues

#### Tool Name Conflicts Not Resolved

**Symptoms**:
- Error messages about unresolved tool conflicts
- Tools missing from aggregated capabilities
- VirtualMCPServer status shows validation errors

**Common Causes and Solutions**:

**1. Priority Strategy Missing Order**

```yaml
aggregation:
  conflictResolution: priority
  # Missing: conflictResolutionConfig.priorityOrder
```

**Solution**: Add priority order with all backend names:

```yaml
aggregation:
  conflictResolution: priority
  conflictResolutionConfig:
    priorityOrder:
      - backend1
      - backend2
      - backend3
```

**2. Manual Strategy Missing Tool Configuration**

**Solution**: Add explicit tool configuration for all backends:

```yaml
aggregation:
  conflictResolution: manual
  tools:
    - workload: backend1
      filter: ["tool1", "tool2"]
    - workload: backend2
      filter: ["tool3", "tool4"]
```

**3. Invalid Tool Names in Filter**

**Solution**: Verify actual tool names from backend:

```bash
# Port-forward to backend
kubectl port-forward service/<backend-name> 8080:8080

# Query tools endpoint (method depends on transport)
# Or check backend logs during startup
kubectl logs <backend-pod-name> | grep -i tool
```

### Composite Workflow Issues

#### Workflow Validation Errors

**Symptoms**:

```bash
kubectl get virtualmcpcompositetooldefinition <name> -o jsonpath='{.status.validationStatus}'
# Invalid
```

Check validation errors:

```bash
kubectl get virtualmcpcompositetooldefinition <name> -o jsonpath='{.status.validationErrors}' | jq
```

**Common Causes and Solutions**:

**1. Circular Dependencies**

```yaml
steps:
  - id: step1
    dependsOn: [step2]
  - id: step2
    dependsOn: [step1]  # Circular!
```

**Solution**: Remove circular dependencies. Draw dependency graph if needed.

**2. Invalid Tool References**

```yaml
steps:
  - id: deploy
    tool: invalid-format  # Should be: workload.tool_name
```

**Solution**: Use correct format: `<workload>.<tool_name>`

Check available tools from the backend MCPServers directly or test the VirtualMCPServer endpoint.

**3. Missing Step Dependencies**

```yaml
steps:
  - id: step2
    dependsOn: [step1]  # step1 doesn't exist
```

**Solution**: Ensure all referenced steps exist and are defined before they're referenced.

### Performance Issues

#### Slow Tool Execution

**Common Causes and Solutions**:

**1. Backend Timeouts Too Short**

**Solution**: Increase timeouts:

```yaml
spec:
  operational:
    timeouts:
      default: 60s
      perWorkload:
        slow-backend: 120s
```

**2. Resource Constraints**

Check pod resources:

```bash
kubectl top pod -l app.kubernetes.io/name=<vmcp-name>
```

**Solution**: Increase pod resources:

```yaml
spec:
  podTemplateSpec:
    spec:
      containers:
        - name: vmcp
          resources:
            requests:
              cpu: "1000m"
              memory: "1Gi"
            limits:
              cpu: "2000m"
              memory: "2Gi"
```

**3. Too Many Backends**

**Solution**: Consider splitting into multiple VirtualMCPServers by function or team.

**4. Network Latency**

Check backend connectivity:

```bash
kubectl exec -it <vmcp-pod> -- sh
# Inside pod:
ping <backend-service-name>
curl http://<backend-service-name>:8080/health
```

### Monitoring and Debugging

#### Viewing Logs

```bash
# VirtualMCPServer proxy logs
kubectl logs -l app.kubernetes.io/name=<vmcp-name> --tail=100 -f

# Backend server logs
kubectl logs -l app.kubernetes.io/name=<backend-name> --tail=100 -f

# Operator logs (for reconciliation issues)
kubectl logs -n toolhive-system -l app.kubernetes.io/name=toolhive-operator --tail=100 -f
```

#### Checking Events

```bash
# VirtualMCPServer events
kubectl describe virtualmcpserver <name>

# All events in namespace sorted by time
kubectl get events --sort-by='.lastTimestamp' | tail -20
```

#### Status Inspection

```bash
# Full status YAML
kubectl get virtualmcpserver <name> -o yaml

# Just conditions
kubectl get virtualmcpserver <name> -o jsonpath='{.status.conditions}' | jq

# Backend health
kubectl get virtualmcpserver <name> -o jsonpath='{.status.discoveredBackends}' | jq
```

#### Testing Connectivity

```bash
# Port-forward to VirtualMCPServer
kubectl port-forward service/<vmcp-name> 8080:8080

# Test health endpoint
curl http://localhost:8080/health

# Port-forward to backend
kubectl port-forward service/<backend-name> 8080:8080
curl http://localhost:8080/health
```

#### Enable Debug Logging

```yaml
spec:
  podTemplateSpec:
    spec:
      containers:
        - name: vmcp
          env:
            - name: LOG_LEVEL
              value: "debug"
```

Apply changes and check logs for detailed information.

### Getting Help

If you continue to experience issues:

1. **Check Examples**: Review working examples in [`examples/operator/virtual-mcps/`](../../examples/operator/virtual-mcps/)
2. **GitHub Issues**: Search or create issues at [ToolHive GitHub](https://github.com/stacklok/toolhive/issues)
3. **Operator Logs**: Check operator logs for reconciliation errors
4. **Documentation**: Review:
   - [VirtualMCPServer API Reference](virtualmcpserver-api.md)
   - [Operator Architecture](../arch/09-operator-architecture.md)
   - [Deployment Modes](../arch/01-deployment-modes.md)

## Related Resources

- **API Reference**: [VirtualMCPServer API Reference](virtualmcpserver-api.md) - Complete field definitions
- **Composite Workflows**: [VirtualMCPCompositeToolDefinition Guide](virtualmcpcompositetooldefinition-guide.md)
- **Operator Setup**: [Deploying ToolHive Operator](../kind/deploying-toolhive-operator.md)
- **Architecture**: [Operator Architecture](../arch/09-operator-architecture.md)
- **Migration**: [Deployment Modes](../arch/01-deployment-modes.md#migration-paths) - CLI to Kubernetes migration
- **Examples**: [Virtual MCP Examples](../../examples/operator/virtual-mcps/) - Working configurations
