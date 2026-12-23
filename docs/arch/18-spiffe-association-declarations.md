# SPIFFE Association Declarations

**Current status: SPIFFE client authentication is enforced when the trust bundle comes from a `file` source.** A SPIFFE trust configuration whose bundle source is `file` starts and is enforced for both JWT-SVID and X.509-SVID client authentication. Only the `file` source has a loader. `bundle_endpoint` (both the `https_web` and `https_spiffe` profiles) and `workload_api` are rejected in four places: by `RunConfig.Validate()`; by the `Config`-level check (`ValidateRuntimeSPIFFEBundleSourceType` and `validateRuntimeSPIFFEBundleSources` in `pkg/authserver/config.go`); by `MCPExternalAuthConfig` validation, so the config resource is reported invalid; and by the VirtualMCPServer inline `authServerConfig` validation. A workload that references a config also fails again when it reconciles. The CRD schema still accepts them on purpose; the restriction would be lifted if loaders are ever added.

A SPIFFE-only deployment with no upstream, delegate client or trusted issuer is supported: `validateZeroUpstreamMode` counts SPIFFE associations. Each association's `grant_types` alone decides which grants it may use. RFC 8693 token exchange is enabled for an association only when that association lists the token-exchange grant; an association that grants only `client_credentials` leaves it off, and the `client_credentials` handler is registered only when some association lists that grant. For a deployment whose associations grant only `client_credentials`, and that has no delegate clients, `token_exchange` block or legacy trusted-issuer token-exchange policy, the token-exchange grant is not registered at the token endpoint, is not listed in `grant_types_supported` in `/.well-known/oauth-authorization-server`, and DCR rejects a registration that requests it. Still not supported: RFC 8705 discovery metadata (`tls_client_auth`, `mtls_endpoint_aliases` are not advertised). A SPIFFE-only VirtualMCPServer cannot set `incomingAuth.authzConfig`: `validateAuthzUpstreamAvailable` in `cmd/thv-operator/controllers/virtualmcpserver_controller.go` rejects any non-nil `authzConfig` when the embedded auth server has no upstreams, as it does for delegate-only setups. The plain `thv run` CLI has no flag for `embedded_auth_server_config`; the only CLI route is a hand-written runner RunConfig loaded with `thv run --from-config`.

The embedded authorization server carries the SPIFFE association model across the `RunConfig` boundary. `newServer` builds the configured bundle source, which loads and polls a local trust-bundle file, and passes its X.509 and JWT views to the client-authentication strategy.

## Auth-server TLS listener

X.509-SVID client authentication needs the authorization server to terminate the TLS connection itself, so it runs on a separate TLS listener at fixed port 8443. [Auth Server TLS Listener](19-auth-server-tls-listener.md) describes that listener: its configuration, the issuer rules, certificate reload, the client-certificate hint, why the listener requests but does not verify the client certificate, how the operator exposes it, and how to deploy it. Here, only what the listener means for authentication matters: `spiffe_x509` works only on that listener, and the listener asks for a client certificate only when an association enables `spiffe_x509`. See [X.509 client authentication](#x509-client-authentication).

## Model and boundaries

Configuration separates top-level trust declarations from canonical client associations:

- `spiffe_trust_domains` in `RunConfig` (`spiffeTrustDomains` in the CRD) names a canonical SPIFFE trust domain, declares the methods intended for authentication, and selects a trust-bundle source.
- `inbound_grants.spiffe_client_auth` in `RunConfig` (`inboundGrants.spiffeClientAuth` in the CRD) associates an exact SPIFFE ID or a terminal `/*` descendant `principalPattern` with one explicit OAuth `client_id`, methods, resources, and scopes. This is a sibling of `inbound_grants.token_exchange` and `inbound_grants.jwt_bearer`, not nested under either — client authentication does not by itself confer a grant.

The OAuth client ID is configured explicitly; it is never derived from the SPIFFE ID or pattern. The client ID must not be an absolute URL (a scheme followed by `://`), the same rule the CRD applies, so a hand-written RunConfig cannot set one either. Each association declares its grants in `grant_types` (`grantTypes` in the CRD). Each entry is `client_credentials` or `urn:ietf:params:oauth:grant-type:token-exchange`. The list must be non-empty, and an entry may appear only once; an empty or unknown value is rejected. There is no separate per-association `token_exchange` switch, so listing the grant is the only way to enable it. The CRD field is optional and defaults to `["urn:ietf:params:oauth:grant-type:token-exchange"]`, which is what the operator configured before the field existed, so an association that omits it keeps its previous behavior and `client_credentials` stays opt-in. It is limited to those two values and to at most two items. The operator copies it into the runtime `SPIFFEClientAuthRunConfig.GrantTypes` in `buildSPIFFEClientAuthRunConfigs` (`cmd/thv-operator/pkg/controllerutil/authserver.go`) and uses the same token-exchange default when the list is empty, which happens when the operator is upgraded without the CRDs or an object is built without the API server.

### Resources are the only target list

Each association lists the RFC 8707 `resources` its workload may ask for. Both grants use them the same way:

- `resources` is required and must be non-empty on every association, whatever its `grant_types`. Each entry must be a syntactically valid absolute HTTP(S) URI, and each must also be a member of the server's `allowed_audiences` allowlist (`RunConfig.AllowedAudiences`) — the same allowlist `DelegateClientRunConfig.Audiences` is validated against. The CRD requires a non-empty list (a CEL rule) and checks the shape of each entry (an item pattern). The operator checks allowlist membership at reconcile time, and `validateSPIFFEResources` in `pkg/authserver/spiffe_trust.go` checks all of it again at startup.
- `audiences` is deprecated and ignored. It stays in the CRD and the RunConfig as an optional field because v0.65.0 required it, so existing objects keep validating. A non-empty value is listed by the `DeprecatedInboundGrantConfiguration` status condition (the operator reports `inboundGrants.spiffeClientAuth[i].audiences`, with `...spiffeClientAuth[i].resources` as the replacement), and the auth server logs one WARN per association at startup. It never affects which tokens are issued. Remove it and list the target in `resources`.

The runtime OAuth client built for a SPIFFE association (`registration.NewSPIFFEClient`) is constructed from `grant_types`, `scopes`, and `resources`. Its `GetAudience()` is always empty; request handlers read `Resources()`.

### Token exchange requests

Clients that carry a resource list, such as SPIFFE clients, are targeted by exactly one RFC 8707 resource from their association in RFC 8693 token exchange, and `client_credentials` uses the same rule. The handler is `grantAndBoundAudiences` in `pkg/authserver/server/tokenexchange/handler.go`, which hands those clients to `GrantSingleResource` in `pkg/authserver/server/audience.go`. `client_credentials` uses the same function, so the two grants refuse the same requests with the same hints:

- The request must carry exactly one non-empty `resource`. A missing, empty or repeated `resource` is rejected with `invalid_target`. There is no default audience.
- Any `audience` parameter is rejected with `invalid_target`, even when a valid `resource` is also sent.
- The resource must be an absolute `http` or `https` URI with a host and no fragment, must be a member of the server's `allowed_audiences`, and must be an **exact** member of the association's `resources`. Otherwise the request fails with `invalid_target`.
- The granted audience must also be covered by the subject token's `aud`, as for every client. A resource outside the subject token's audience is rejected.
- A subject token that ToolHive issued to the client and that is bound only by `client_id` must also name the calling workload (see below).

**Workloads that share a client ID.** A pattern ending in `/*` gives every workload under it the same client ID, so the client ID alone does not say which workload a token belongs to. For SPIFFE clients, the following rules keep one workload from exchanging a token that another workload obtained:

- **The acting party is the SPIFFE ID.** When a SPIFFE client exchanges a token without an `actor_token`, the acting party is its verified SPIFFE ID, not its client ID. The outermost `act.sub` of the issued token is the workload's SPIFFE ID, and the `client_id` claim is still the client ID. This is the same result the client gets when it sends an `actor_token`, whose `sub` must be the caller's verified SPIFFE ID, otherwise the request fails with `invalid_request` and the hint `The actor token's subject does not match the authenticated workload.` Non-SPIFFE clients act as their client ID, with or without an `actor_token`.
- **The subject token must name the caller.** When a SPIFFE client presents a ToolHive-issued subject token whose `client_id` is the caller's client ID, the exchange continues only if the token's `sub` or its outermost `act.sub` is the caller's verified SPIFFE ID. Otherwise the exchange fails with `invalid_grant` and the hint `The subject token was issued to a different workload of this client.` Only the outermost `act` entry counts. Nested `act` entries are earlier actors, which RFC 8693 section 4.1 treats as informational only, so they never decide this check.
- **A workload keeps its own tokens.** If workload A re-exchanges its own `client_credentials` token, the result has no `act` and A stays named in `sub`. If A re-exchanges its own previously delegated token, the outermost `act.sub` of the result is A again. Either way a sibling workload cannot exchange that result. A workload cannot pass a token it obtained by exchange to a sibling for further exchange. Replicas that share one SPIFFE ID match each other.
- **No token is client-wide.** Every token ToolHive issues with the shared client ID names a workload: in `sub` (a `client_credentials` token or a self-exchanged token) or in the outermost `act.sub` (an exchanged token). When a SPIFFE workload presents a ToolHive-issued token with the shared client ID that names no workload, for example one whose `act.sub` is the client ID, the exchange fails with `invalid_grant` and the same hint.
- **`may_act` can name the client.** For a SPIFFE caller, a subject token's `may_act.sub` may name either the caller's SPIFFE ID or the client ID. A `may_act` that names the client records that the identity provider consents to any workload of that client. The issued token is still bound to the workload that performed the exchange. Tokens from an external issuer follow their own rules, as before.
- **A workload exchanging its own token adds no hop.** When a SPIFFE client exchanges a ToolHive-issued token that carries the `https://toolhive.dev/no_upstream_session` marker, whose `sub` is its own verified SPIFFE ID, whose `client_id` is its own client ID, and that has no `act` claim, for example its own `client_credentials` token, nobody acts on behalf of anyone else. The issued token gets no new `act` hop. It keeps `sub` and the marker from the subject token, so it is still a machine token and cannot be used as a user login token (for example as the subject of a refresh-token exchange). Every other exchange gets an `act` hop: a token without the marker (it could be a user login token, and dropping the hop would make the result look like one), any exchange by a client that is not a SPIFFE client, a subject token issued to a different client ID, and a subject token that already has an `act` chain, even when `sub` is the workload.

The SPIFFE-specific rules above (workload binding on self-issued subject tokens, `may_act` matching either the SPIFFE ID or client ID, and omitting `act` on self-exchange) apply only to SPIFFE clients. Non-SPIFFE clients are still affected by the two rules below: an `actor_token` must now have `sub` equal to the authenticated `client_id` (requests that previously presented an `actor_token` with a matching `client_id` and a different `sub` now fail with `invalid_request`; omit `actor_token` only when acting as the client itself is intended), and client IDs starting with `spiffe:` are rejected.

**The `spiffe:` prefix is reserved for SPIFFE clients.** An `actor_token`'s `sub` must equal the caller's own identity for every client, so a client that is not a SPIFFE client can only name its own client ID there (otherwise `invalid_request`, hint `The actor token's subject does not match the authenticated client.`). To keep a client ID from looking like a workload in `act.sub`, a client ID that starts with `spiffe:` in any case is rejected: a SPIFFE association `clientId` by `RunConfig.Validate()` and `NewSPIFFETrustConfig`, and a delegate client ID by both `RunConfig.Validate()` and `Config.Validate()`. The operator rejects both at reconcile time (`ValidateInboundGrants`), and client registration in storage refuses such an ID. A stored client that is not a SPIFFE client and whose own ID still has the prefix, for example one an embedder wrote before the rule existed, is refused at token exchange with or without an `actor_token`: the request fails with `unauthorized_client` and the server logs a warning that names the `client_id`. These are plain prefix checks, not SPIFFE ID parses.

Delegate clients and other clients (`private_key_jwt`, `client_secret`, DCR and CIMD) keep the existing rule: `audience`, `resource` or the default audience, checked against the client's own audiences.

### client_credentials requests

The `client_credentials` grant is handled by `Handler` in `pkg/authserver/server/clientcredentials/handler.go`, a thin wrapper around Authelia OAuth2's stock client-credentials handler. It adds the association policy checks and the lifetime cap below, and then lets the OAuth2 provider issue and sign the token. A request is handled as follows:

- The client must be an authenticated SPIFFE client (JWT-SVID or X.509-SVID) whose association lists `client_credentials`. Any other client, or a SPIFFE client without the grant, gets `unauthorized_client`. This check runs before the scope and resource checks, so a client without the grant learns nothing about its lists.
- The request must carry exactly one non-empty `resource`. A missing, empty or repeated `resource` is rejected with `invalid_target`. Any `audience` parameter is rejected with `invalid_target`; this grant takes `resource` only.
- The resource must be an absolute `http` or `https` URI with a host and no fragment, must be a member of the server's `allowed_audiences`, and must be an **exact** member of the association's `resources`. Otherwise the request fails with `invalid_target`.
- Token exchange for SPIFFE clients follows the same rule (see above), so neither grant falls back to a default audience.
- Each requested scope must be in the association's `scopes`, otherwise the request fails with `invalid_scope`. If no scope is requested, the token carries no scopes. Resource servers must not read a token without scopes as unrestricted.

The access token has these claims: `sub` is the verified SPIFFE ID; `client_id` is the association's client ID; `aud` is the requested resource; `scp` is the granted scopes as an array, as for the other grants (there is no space-separated `scope` string); and `https://toolhive.dev/no_upstream_session` (`claimnames.NoUpstreamSessionKey`) is `true`, marking a token that never came from an upstream IdP login. The JOSE `typ` header is `at+jwt` when the server's access-token type is `at+jwt`, as for all grants. No refresh token is issued.

The access token lives for the smaller of two periods: the server's access-token lifetime (`AccessTokenLifespan`) and the time left on the SVID that authenticated the request. For a JWT-SVID that is its `exp`. For an X.509-SVID it is the leaf certificate's `NotAfter`. Both `expires_in` and the token's `exp` follow this value. A JWT-SVID that has expired but is still inside the one-minute leeway go-spiffe accepts after `exp` passes client authentication and is then refused with `invalid_grant`. An SVID past that leeway, or an expired X.509-SVID, already fails client authentication with `invalid_client`. There is no separate setting for this lifetime.

**Revocation.** The `client_credentials` access token is not bound to the client certificate or key (RFC 8705 is not implemented), so whoever holds the token can use it until it expires. There is no revocation hook: nothing revokes the tokens of a workload by SPIFFE ID, and removing an association stops new tokens only after the pods restart with the new configuration. Keep `access_token_lifespan` short where that matters.

```console
curl -X POST https://auth.example.com/oauth/token \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode 'resource=https://mcp.example.com' \
  --data-urlencode 'scope=mcp:tools' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe' \
  --data-urlencode "client_assertion=$JWT_SVID"
```

Discovery (`grantTypesSupported` and `tokenEndpointAuthMethodsSupported` in `pkg/authserver/server/handlers/discovery.go`) lists `client_credentials` in `grant_types_supported` exactly when the handler is registered, which is when some association lists that grant. It lists `spiffe_x509` and `spiffe_jwt` in `token_endpoint_auth_methods_supported` when some association enables that method. Both are set once from the trust configuration when the server starts.

### Upgrading

Compared with v0.65.0, every association needs `resources`, and SPIFFE token exchange now uses the resource-only rule above. An association without `resources` (previously allowed for token exchange only) fails validation. `grantTypes` needs no change: the API server fills in the token-exchange default for existing associations that do not set it, including objects already stored in etcd, so they keep working as before.

`resources` is enforced by a CEL rule on the association (`resources is required`), not by the schema's required-field check, because Kubernetes does not ratchet required-field errors. The rule rejects a CR at admission when it is created, or when its `spiffeClientAuth` list is changed, without the field. The list is at `spec.embeddedAuthServer.inboundGrants.spiffeClientAuth` on MCPExternalAuthConfig and `spec.authServerConfig.inboundGrants.spiffeClientAuth` on VirtualMCPServer. On clusters with CRD validation ratcheting (the `CRDValidationRatcheting` feature, on by default since Kubernetes 1.30), an update that leaves that list unchanged is still admitted, including other edits to the auth server config and finalizer removal on delete. The MCPExternalAuthConfig's own `Valid` condition then reports the missing `resources`, and servers that consume it fail to reconcile until the field is added. An inline VirtualMCPServer configuration reports the same on its `AuthServerConfigValidated` condition. The auth server refuses to start with such a RunConfig.

Install the new CRDs and the new operator before adding `client_credentials` to any association. An operator from before this change does not know `grantTypes`: it ignores the field and always configures token exchange, so a CR that lists only `client_credentials` would still get token exchange. The `operator-crds` and `operator` Helm charts are separate releases, so nothing enforces this order.

### Trust-bundle source

Every trust domain must declare exactly one `bundle_source`, a discriminated union naming the trust-bundle source. `newServer` constructs the configured source and passes its X.509 and JWT bundle views to the authorization server.

**Supported bundle sources.** Only `file` has a loader. The other two types pass the structural checks below but are rejected by `RunConfig.Validate()`, the `Config`-level check, the `MCPExternalAuthConfig` validation and the VirtualMCPServer inline validation, so they fail at reconcile time in the operator and at startup elsewhere:

- `type: file` requires a `file` block naming a locally mounted SPIFFE JWKS trust-bundle document. The loader reads regular files (including symlinks to regular files) and polls for rotations, so a rotated bundle applies without a restart. A reload whose sequence number is missing, lower than, or conflicts with the one already observed is rejected and the last known good bundle is kept. That bundle stops authenticating once 24 hours have passed since the last successful load (not since the bundle was issued), and SPIFFE client authentication then fails closed. The server logs a WARN once when a reload is rejected for its sequence number (`SPIFFE bundle file reload rejected: sequence number rejected; retaining last known good bundle, which stops authenticating once it goes stale`), and once for any other reload failure (`SPIFFE bundle file reload failed; retaining last known good bundle`); a WARN is logged again only when the failure kind changes or after a recovery. It also logs a WARN each time the held bundle enters the stale state (`SPIFFE trust bundle is stale; SPIFFE client authentication fails closed until a fresh bundle loads`), including again after a recovery. Recovery is logged at Debug. The WARN lines carry the trust domain and file path and the Debug recovery lines only the trust domain; none carries bundle contents. Re-reading an unchanged file counts as a successful load, so staleness does not detect a publisher that stopped updating the file. On `RunConfig` this is an absolute filesystem path (`file.path`); the CRD instead names a `configMapName`/`configMapKey` pair, since the operator projects that ConfigMap key into a per-domain directory under `/etc/toolhive/authserver/spiffe-bundles/<index>/bundle.json` rather than accepting a raw path.
- `type: bundle_endpoint` requires an `endpoint` block with an absolute HTTPS URL (no userinfo, query, fragment, IP-literal, or loopback host) and a `https_web` or `https_spiffe` profile. `RunConfig.Validate` checks the URL structure through `ValidateSPIFFETrust`, but at `MCPExternalAuthConfig` validation (reconcile time, not in the API server) `ValidateSPIFFEBundleSourceTypes` rejects every non-file source first, so the endpoint URL check cannot fail on that path until a loader exists.
- `type: workload_api` selects the local SPIFFE Workload API and carries no payload. No Workload API loader exists, so it is rejected as described above.

The `file` loader polls every 30 seconds instead of using filesystem notifications, because a ConfigMap-mounted file is updated by a kubelet symlink swap that inotify on the mounted path frequently misses. It is the only source the operator can deploy.

`workload_api` and `bundle_endpoint` are declared in `SPIFFEBundleSourceType` so the configuration schema can name them, but neither has a loader and both are rejected at validation instead of being loaded later:

- `workload_api` would give the authorization-server pod its own Workload API socket. That contradicts the topology in [Supported SPIRE deployment topology](#supported-spire-deployment-topology), where the authorization server holds no socket, SVID or private key. Nothing in this repository names a deployment where SPIRE's `BundlePublisher` is unavailable and `workload_api` would be the only option.
- `bundle_endpoint` suits federation with a different trust domain. Nothing here names a partner-organization or cross-cluster use case, so there is no loader to maintain yet. The `https_spiffe` profile would also need endpoint identity and bootstrap-trust configuration that does not exist.

The server creates and initially loads every configured bundle source before it starts. A missing, invalid or authority-empty bundle for an enabled method fails server construction instead of leaving that method usable without trust material. The resulting multi-domain source is passed to both X.509-SVID and JWT-SVID verification and is closed with the server.

The following canonical operator excerpt shows a supported shape. `allowedAudiences` is intentionally absent here: it is not a configurable field on `embeddedAuthServer` — it is derived at reconcile time from the resolved incoming OIDC configuration.

```yaml
spec:
  type: embeddedAuthServer
  embeddedAuthServer:
    issuer: https://auth.example.com
    tlsListener:
      certificateSecretRef:
        name: auth-server-tls
        key: tls.crt
      privateKeySecretRef:
        name: auth-server-tls
        key: tls.key
    spiffeTrustDomains:
      - name: production
        trustDomain: example.org
        methods: [spiffe_x509, spiffe_jwt]
        bundleSource:
          type: file
          file:
            configMapName: spiffe-trust-bundle
            configMapKey: bundle.json
    inboundGrants:
      spiffeClientAuth:
        - trustDomainRef: production
          principalPattern: spiffe://example.org/workloads/reporting/*
          clientId: reporting-workloads
          methods: [spiffe_x509]
          resources: [https://mcp.example.com]
          scopes: [openid]
          grantTypes: [client_credentials]
```

An association is valid only when it references a declared domain, its `principalPattern` belongs to that domain, and its methods are enabled by that domain. A principal consisting only of a trust domain, such as `spiffe://example.org`, is invalid because it cannot match an SVID. Patterns may be exact or end in `/*`; the domain-wide `spiffe://example.org/*` wildcard remains valid. A wildcard matches descendants at a path boundary only, not its base path or a partial segment. Each pattern and client ID has one owner. Duplicate or overlapping patterns, duplicate client IDs, unknown domains, disabled methods, an unreferenced trust domain, and invalid or incomplete policies all cause validation to fail rather than relying on configuration order.

## Supported SPIRE deployment topology

The supported production topology separates public verification material from workload credentials:

- SPIRE publishes the SPIFFE JSON trust bundle to a Kubernetes ConfigMap with `format = "spiffe"`, using the `k8s_configmap` `BundlePublisher` plugin. The SPIRE end-to-end harness (`test/e2e/thv-operator/virtualmcp/helpers.go`) uses this configuration.
- The authorization server uses the `file` bundle source and mounts that ConfigMap as a read-only public file. It does not receive a Workload API socket, an SVID, or private-key access.
- Each attested client workload mounts its own local SPIRE Workload API socket and obtains its SVID through it. The socket must be available only to the workload that needs the credential.

A public bundle lets the authorization server verify credentials. It does not give a SPIFFE identity to the authorization server or to any pod that can read the bundle. Identity is established only when an attested workload presents a credential that validates against the bundle and is authorized by its configured association.

## Static OAuth client registry

At authorization-server startup, validated associations build an immutable registry and static OAuth-client overlay (`SPIFFEStorageDecorator`), installed as the outermost storage decorator — after CIMD (`decorateStorageForSPIFFE` in `pkg/authserver/server_impl.go`). Its clients are configuration-only: they are held in memory and never written to the storage backend (memory or Redis), cannot be registered or replaced dynamically through `/oauth/register`, and retain only the association's configured policy. `GetClient` checks this static map first and only falls through to the dynamic backend (CIMD, then DCR) when the requested client ID is not one of the configured associations, so a durable client can never shadow a static one. `RegisterClient` rejects a DCR registration, and `ReconcileConfiguredClient` rejects a delegate client, that targets a reserved static client ID. An unknown `spiffe://` client ID does not trigger CIMD resolution. A SPIFFE `client_id` must not equal a delegate `client_id`: `RunConfig.Validate()`, `Config.Validate()` and the operator's `MCPExternalAuthConfig` validation reject it (`ValidateSPIFFEClientIDsNotDelegates`), so the collision no longer surfaces at storage startup.

### Startup collision handling

Within one configuration, a SPIFFE client ID that equals a delegate client ID is rejected by `ValidateSPIFFEClientIDsNotDelegates` at `RunConfig.Validate`, at `Config.Validate`, at `MCPExternalAuthConfig` validation and at the VirtualMCPServer inline `authServerConfig` validation (`EmbeddedAuthServerConfig.ValidateInboundGrants`). A placeholder or delegate row that an earlier configuration left in storage is not covered by that check: `ReconcileConfiguredClient` still refuses it at startup, as described below.

Startup does not simply refuse to start whenever a client with a static ID already exists in durable storage. Each configured static client ID is durably claimed through `ReconcileConfiguredClient` (`preflightDurableCollisions` in `pkg/authserver/storage/spiffe_decorator.go`), which creates the placeholder or replaces an existing one, and refuses anything that is not a placeholder:

- If no client is stored at that ID, it creates an inert placeholder and starts normally.
- If a placeholder for the same client ID already exists, reconciliation replaces it. With an unchanged configuration (the restart case) nothing differs and nothing is logged. With a changed association (different scopes, resources, grant types, or SPIFFE identity) the server logs the `configured client replaced with a different policy` WARN, and the change takes effect on rollout.
- If the existing record is DCR-issued, or is not a reserved placeholder (for example a delegate client), reconciliation fails and the server refuses to start. A placeholder and a non-placeholder client never replace each other, in either direction.

The durably-claimed record is always an inert placeholder — a client with no grant types and no response types, so it can never itself be issued a token — never the real SPIFFE client with its configured scopes and resources. This durable claim, not just an in-process `GetClient` check, closes a cross-replica race: with Redis and multiple replicas, an older or still-rolling replica without this SPIFFE config could otherwise DCR-register the same client ID after a newer replica's read-only check passed. Claiming the ID durably makes the reservation visible to every replica immediately.

On every startup, the server reconstructs the static registry and its overlay from serialized configuration. A restart with the same configuration produces the same associations and reconciles cleanly against the previous run's placeholders. A **changed** association (different scopes, resources, grant types, principal pattern, methods, or trust-domain reference at the same client ID) replaces the stored placeholder, logs the `configured client replaced with a different policy` WARN with the old and new policy values, and takes effect when the new pods roll out. For the SPIFFE identity the WARN shows only `identity_changed=true`, not the hash or any grant value. A changed grant-type list therefore logs the WARN with `identity_changed=true` and no grant value, because the placeholder stores no grant types. On the first rollout after upgrading to this version, every SPIFFE placeholder logs one such WARN, because its stored identity hash changes now that the hash covers grant types. During a mixed-version rolling update, a replica still running the previous version writes the previous hash back, so a later replica start can log the WARN again. The placeholder row is inert: it has no grant types, is never admitted for a token, and `GetClient` serves each replica's in-process overlay, so replacing it authorizes nothing differently. Strictness remains only against non-reserved clients, so a DCR or delegate client cannot take over a SPIFFE client ID, and the reverse. Old and new replicas each serve their own configuration during a rollout, and nothing marks when it ends. A rename of the trust-domain reference counts as a change, because the reference is part of the identity hash. Edits that the placeholder does not store, such as a trust domain's bundle source, do not log the WARN.

A **removed** association's active policy does take effect on a successful restart — the in-memory overlay is rebuilt from the current configuration, so a client with no matching association is no longer served as a static client. What does *not* clean up is its durable reservation: nothing currently deletes the inert placeholder `ReconcileConfiguredClient` claimed for that client ID, so it persists in storage indefinitely, preventing the ID from being reused by DCR or a delegate client. Admission (`ClientAdmissionStorage`) never serves the placeholder, but it also never deletes it. Dynamic clients remain subject to the storage backend's own persistence, but no stale static client is restored from storage — the in-memory overlay's clients always come from the current configuration, never from a prior run's storage state.

## JWT-SVID client authentication

JWT-SVID client authentication is enforced for configured associations whose trust domain uses a `file` bundle source. The client-authentication strategy (`newSPIFFEClientAuthenticationStrategy` in `pkg/authserver/server/spiffe_client_auth.go`) picks a path in this order:

1. If any `client_assertion_type` form value is the SPIFFE JWT type and a SPIFFE resolver is configured, the SPIFFE JWT path runs and the TLS client certificate is ignored. A leaf certificate presented alongside the assertion is transport identity, not a second credential. The shared dispatcher is otherwise untouched, so an entirely non-SPIFFE request (including RFC 7523 private-key JWT) still reaches the OAuth2 provider's default strategy. Within the SPIFFE JWT path, a duplicate or otherwise ambiguous `client_assertion_type` is rejected.
2. If no SPIFFE resolver is configured, the request goes to the OAuth2 provider's default strategy unchanged.
3. If any `client_id` form value names a configured association whose methods include `spiffe_x509`, the X.509 path runs (see below).
4. Otherwise the request goes to the OAuth2 provider's default strategy and any peer certificate is ignored. A presented SVID is transport identity unless the requested client is registered for `spiffe_x509`, so JWT-SVID clients, delegate clients (`client_secret_post`, `private_key_jwt`, HTTP Basic) and public, DCR or CIMD clients keep working when their mesh presents an SVID on every outbound connection.

The server's own registration, never trial and error, picks the verifier, so exactly one runs per request. The X.509 path never falls back to the default strategy, and a failed default strategy never retries the X.509 path. A SPIFFE client cannot authenticate through the default strategy: it has no secret and is not public.

The implemented JWT-SVID assertion validator accepts a serialized client assertion, limited to 16 KiB, and validates it with go-spiffe `jwtsvid.ParseAndValidate` against the configured JWT bundle source (`AuthorizationServerParams.SPIFFEJWTBundleSource`). The validator requires the assertion's sole audience to be the configured authorization-server issuer. It does not require an `iss` claim: RFC 7519 makes `iss` OPTIONAL, and the SPIFFE JWT-SVID specification does not mandate it either, so a conformant SVID signed by a bundle-trusted key is accepted whether or not it carries one. This path reaches go-jose/v4's default one-minute claim leeway through go-spiffe (v2.10.0 at the time of writing); the leeway is inherited and not configurable in this code path. The validator rejects an assertion whose remaining validity exceeds six minutes, representing the recommended five-minute JWT-SVID issuer lifetime plus that one-minute clock-skew allowance. The JWT bundle view is the live, polled bundle, so a rotated bundle applies without a restart.

The SPIFFE issuer must therefore mint JWT-SVIDs that live about five minutes or less; the authorization server rejects a longer-lived SVID with `invalid_client`. With SPIRE, set `default_jwt_svid_ttl` on the server (the end-to-end harness uses `"5m"`) or request a short TTL for each registration entry or SVID. The SPIRE chart's default is one hour, which this check rejects.

`client_id` is optional for this authentication method. When it is omitted, the registry derives the configured OAuth client from the verified SPIFFE ID association. The draft would use the SPIFFE ID itself as the client ID in that case; ToolHive uses the association's configured client ID instead, because client IDs are never derived from the SPIFFE ID. When it is supplied, it is treated as an exact selector and must match that association's configured client ID; the server does not normalize the value. For example:

```console
curl -X POST https://auth.example.com/oauth/token \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode "subject_token=$SUBJECT_TOKEN" \
  --data-urlencode 'subject_token_type=urn:ietf:params:oauth:token-type:access_token' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe' \
  --data-urlencode "client_assertion=$JWT_SVID"
```

After validation, the authentication strategy calls the shared `SPIFFEAssociationRegistry.Resolve` path synchronously through its JWT resolver. The registry verifies the enabled JWT method and either derives the association's configured client ID or checks the supplied selector's ownership, then returns the configured static OAuth client wrapped in `registration.AuthenticatedSPIFFEClient`. Token exchange selects the single-resource rule for any client that carries a resource list, and the wrapper carries one through the client it embeds. The wrapper also carries the verified SPIFFE ID and authentication method and is what the `client_credentials` handler requires: any other client is refused with `unauthorized_client`. In production only this resolver builds it. On Redis, a request read back from storage holds the plain static client, which does not carry it. The memory backend keeps the stored client pointer, so a read-back request there still returns the `AuthenticatedSPIFFEClient` wrapper. No code relies on the wrapper from a read-back request, and the `client_credentials` handler only sees the freshly authenticated client.

After the SPIFFE JWT arm is selected, malformed request fields use generic OAuth `invalid_request` errors; validation, association, and mixed-credential failures use generic `invalid_client` errors. In that arm, an HTTP Basic authorization header or any `client_secret` form field causes client authentication to fail. Credential material is not logged or included in errors.

### Relationship to the IETF draft

The `spiffe_x509` and `spiffe_jwt` client authentication methods, and the `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe` assertion type, come from [draft-ietf-oauth-spiffe-client-auth-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-spiffe-client-auth-03) (2 November 2026). It is a working draft and may change. ToolHive differs from it in two deliberate ways:

- **X.509 requires `client_id`.** The draft makes `client_id` optional for `spiffe_x509`. ToolHive requires it (see "Request rules" under X.509 client authentication).
- **An absent `client_id` maps to the association's client ID.** When a JWT-SVID request omits `client_id`, the draft uses the SPIFFE ID as the client ID. ToolHive resolves the SPIFFE ID to an association and uses that association's configured client ID, because a client ID is never derived from a SPIFFE ID or pattern.

### Known limitation: JWT-SVID replay

A JWT-SVID is a bearer credential, and the SPIFFE path has no application-level replay protection: no `jti` persistence, nonce, or proof-of-possession binding. Its `jti` is not stored, and the replay store that the OAuth2 provider uses for `private_key_jwt` is wired only into the default strategy. A captured valid assertion can therefore be reused until its expiry, subject to these limits:

- The assertion's sole audience must be the authorization-server issuer.
- The assertion's remaining validity must not exceed six minutes when it is checked (`maxSPIFFEJWTAssertionRemainingValidity` in `pkg/authserver/server/spiffe_client_auth.go`): the five-minute issuer lifetime plus one minute of clock skew. Separately, the one-minute leeway that go-spiffe inherits from go-jose accepts an assertion for up to one minute after its `exp`. The `client_credentials` grant refuses such an assertion.

An association counts as a confidential client in the cleartext-transport check (`RunConfig.hasConfidentialClients`, `Config.hasStaticConfidentialClients` and `ValidateConfidentialClientTransport`), as delegate clients do, only when it allows `spiffe_jwt` and also grants `client_credentials`. For such an association `insecure_allow_http` is rejected, and an `http` issuer is accepted only when `insecure_allow_confidential_over_loopback_http` is set and the issuer host is loopback. The check runs in `RunConfig.Validate()` and `Config.Validate()`. An association that enables only `spiffe_x509` does not trigger it, and neither does one that allows `spiffe_jwt` for token exchange only.

Token-exchange-only JWT-SVID associations are excluded so that existing deployments keep working, not because they are safer. Token exchange over plain HTTP is still exposed. A passive observer captures the JWT-SVID and the subject token from the same request, and can exchange them again for as long as the SVID is valid. Serve the issuer over TLS. For a custom resource, the same condition applies in two places: the two CRD admission rules for `insecureAllowHTTP` and for `http` issuers (a non-loopback `http` issuer that sets the loopback opt-in passes them and is rejected only by `EmbeddedAuthServerConfig.ValidateInboundGrants` at reconcile), and that Go validation. Both match an association that has `spiffe_jwt` in `methods` and `client_credentials` in `grantTypes`. `grantTypes` is a new field, so the rule rejects no object that existed before it.

With the `client_credentials` grant, each request that presents a replayed SVID mints a new access token. One captured SVID can therefore mint any number of access tokens until it expires, not just one. Each token lives no longer than the SVID that authenticated the request (see "client_credentials requests"), so a replayed SVID mints tokens that expire within its own validity window. Tokens are not bound to the client certificate or key (RFC 8705), and that binding is not implemented. This is accepted behavior: the SPIFFE specification treats JWT-SVIDs as bearer tokens and does not require `jti`.

## X.509 client authentication

X.509-SVID client authentication is implemented in `authenticateSPIFFEX509Client` and `verifySPIFFEX509` (`pkg/authserver/server/spiffe_client_auth.go`). The strategy reads the client certificate from `r.TLS` itself. There is no separate middleware and no identity in the request context.

**When it applies.** The X.509 path is used when any `client_id` form value names a configured association that enables `spiffe_x509` and the request carries no SPIFFE JWT assertion type. It then fails closed on any error, including a missing certificate, a certificate without a `spiffe` URI SAN, or a malformed SPIFFE ID. It never falls back to another client-authentication method. Every `client_id` value is checked, so a duplicated `client_id` where one value names such an association still reaches the exact-`client_id` check and is rejected. This holds on every endpoint that authenticates clients through the OAuth2 provider's strategy and is served on the TLS listener, such as the token endpoint and the device authorization endpoint. For any other client, a presented certificate is ignored (see the routing order under JWT-SVID client authentication).

**Request rules.**

- `client_id` is required. The draft makes it optional for `spiffe_x509`; ToolHive requires it (as RFC 8705 section 2 does for `tls_client_auth`) so that the client the workload claims is always named in the request.
- No other client credential may be present: no HTTP Basic header, `client_secret`, `client_assertion` or `client_assertion_type`.

A duplicated or ambiguous `client_id` gives `invalid_request` (HTTP 400); mixed credentials, a missing or invalid certificate, a failed leaf profile or chain check, or a resolver rejection give `invalid_client` (HTTP 401).

**Verification.** The chain is re-verified on every request with go-spiffe `x509svid.Verify` against the live, polled bundle, so rotation applies without a restart. ToolHive also enforces a leaf profile on top of go-spiffe:

- a critical key-usage extension that includes `digitalSignature`;
- a basic-constraints extension that is present, with CA set to false;
- a SAN extension, which must be critical when the subject is empty;
- a non-root SPIFFE ID with a canonical path;
- if an extended-key-usage extension is present, it must contain both `serverAuth` and `clientAuth`.

A client that presents more than four certificates (the leaf plus three intermediates) is rejected with `invalid_client` before any verification, which bounds the chain-building work a client can cause. On the auth server's TLS listener such a chain already fails the handshake (see [Client certificates](19-auth-server-tls-listener.md#client-certificates) in the listener document), so the client sees a TLS error rather than `invalid_client`.

After verification, the SPIFFE ID and `client_id` are resolved through `SPIFFEAssociationRegistry.Resolve` to a configured association whose methods include `spiffe_x509`. The ID always comes from the verified leaf. The X.509 arm goes through the same resolver and also yields `registration.AuthenticatedSPIFFEClient`.

**Where it works.** In the proxy runner and vMCP, X.509 is reachable only on the auth-server TLS listener (see [Auth Server TLS Listener](19-auth-server-tls-listener.md)). The listener requests a client certificate (`tls.RequestClientCert`) and leaves chain verification to the strategy. `RunConfig.Validate()` and the operator reject `spiffe_x509` associations when `tls_listener` is not set, and when the issuer is not an `https` URL. A program that calls `authserver.New` directly must terminate TLS itself and request client certificates (see the godoc on `New` in `pkg/authserver/server.go`). Behind a TLS-terminating proxy, X.509-SVID authentication is unavailable; use JWT-SVIDs. Identity is never read from forwarded headers such as `X-Forwarded-Client-Cert`.

The authenticated client is whichever peer completes the TLS handshake, so TLS must reach the listener end to end from the workload. A proxy or gateway that opens its own TLS connection to port 8443 is authenticated as itself, not as the caller behind it. Take a gateway whose SVID matches an association's principal pattern, for example `spiffe://example.org/ns/prod/*`. An external caller who sends that association's `client_id` and no credential of its own then authenticates as that client. Token exchange still needs a valid subject token that passes the delegation consent check, which limits the damage, but the client-authentication protection against a stolen subject token is gone. For an association that grants `client_credentials`, nothing limits the damage: the impersonating caller gets an access token directly, with no subject token needed. For such an association, TLS passthrough and principal patterns that cannot match gateway identities are required, not just advisable. Use TLS passthrough to port 8443, and write principal patterns that cannot match proxy or gateway identities: exact SPIFFE IDs or per-service-account paths, not a namespace wildcard that includes the gateway's service account. The `appProtocol: https` on the Service port is a hint some gateways read to choose the backend protocol. Do not pair it with a setting that makes a gateway re-originate TLS to this port.

**Logging.** Rejections are logged at Debug level with the failing stage. The certificate and assertion are never logged.

## Diagnosing client authentication failures

A failed SPIFFE client authentication returns a generic `invalid_client` (or `invalid_request` for malformed fields) to the client. This is deliberate: a detailed error would tell an attacker which part of a credential the server rejected.

The reason is logged at Debug level instead (apart from the malformed-assertion case below), so enable debug logging on the process that runs the auth server (for example `--debug` on vMCP). The messages carry a `stage` attribute naming the failing check:

- `SPIFFE X.509 client authentication rejected`, with a stage of `ambiguous client_id`, `mixed credentials`, `certificate verification` or `resolver`.
- `SPIFFE JWT-SVID client authentication rejected`, with a stage of `missing or ambiguous client_assertion_type`, `missing or ambiguous client_assertion`, `ambiguous client_id`, `mixed credentials or oversized assertion`, `no JWT bundle source configured`, `assertion verification`, `audience claim`, `assertion lifetime exceeds limit` or `resolver`.
- A `client_assertion` that is not a compact JWS with a short JSON header, a JSON payload and no embedded key is refused before SPIFFE routing, with `invalid_client` and a WARN (not Debug) line, `rejected client assertion that is not a compact JWS ...`, which has no `stage` attribute. A malformed JWT-SVID therefore never reaches the JWT-SVID stages above.
- `SPIFFE client certificate ignored as transport identity` when a request presented a certificate with a SPIFFE URI but did not select the X.509 path.
- `auth server TLS listener ...` messages from `pkg/authserver/runner/tls_listener.go` say whether a connection presented a client certificate, and whether that certificate was unverified at that point. They separate "the certificate never arrived" from "the certificate arrived and client authentication rejected it". See [Debugging](19-auth-server-tls-listener.md#debugging).

These messages log identity fields only, such as the SPIFFE ID and client ID. Certificates, assertions and tokens are never logged. Bundle reload and staleness problems are logged at WARN, as described under "Trust-bundle source".

## Authorization parity and known gaps

SPIFFE X.509-SVID and JWT-SVID authentication have parity when they produce the same stable authorization inputs and the same authorization decisions for the same resolved association: the SPIFFE ID, the configured OAuth client ID, the association policy, the grant, the scopes and the requested resource. Parity does not require byte-for-byte identical tokens or matching volatile claims such as timestamps, expiry, token IDs or signatures. `authentication_method` (`spiffe_x509` or `spiffe_jwt`) appears only in debug logs. It is not added to the issued token.

Known gaps:

- **Mixed servers answer 401 to tokens with no upstream session.** A server that has an upstream login and also serves SPIFFE clients protects its MCP endpoint with an upstream token swap. A `client_credentials` token or a delegated token has no upstream session, so the swap answers `401` with "upstream token is no longer valid", although the token passed signature and audience checks. The open issue "Let tokens without an upstream session reach backends that need no per-user credential" covers this. Until it lands, these tokens cannot reach the protected MCP endpoint of such a server.
- **Self-issued user tokens cannot be delegated by SPIFFE clients.** A user's token from a normal login on this server is bound to the client the user logged in with and has no `may_act` naming a SPIFFE ID, so the `client_id` binding refuses it before the workload ownership check runs (`invalid_grant`, "The subject token was issued to a different client."). A SPIFFE client can exchange its own `client_credentials` token, its own delegated tokens, tokens from a trusted external issuer, and tokens whose `may_act` names its SPIFFE ID or its client ID.
- **`allowedDelegateClients: ["*"]` includes SPIFFE clients.** For an external token authorized by `allowedActors` or `actorMatcher`, the wildcard lets every ToolHive client that holds the token-exchange grant exchange it, and a SPIFFE client is one of them. The wildcard cannot be combined with `allowMayAct`. List client IDs explicitly to exclude SPIFFE clients.

## ID-JAG grant exclusion

SPIFFE association clients are included in the explicit-grant client set of the ID-JAG handler (`idJAGExplicitGrantClientIDs` in `pkg/authserver/server_impl.go`). They cannot redeem an ID-JAG through the jwt-bearer grant; the redemption fails with `unauthorized_client` and the hint `The client is not registered for the jwt-bearer grant.` Their static client holds exactly the grant types the association declares (`client_credentials`, token exchange, or both), so jwt-bearer is never among them. For the same reason, SPIFFE clients cannot use refresh-token exchange grants or mint ID-JAGs: both need a delegate client policy, and an association client ID can never be a delegate client ID.

## Security and delivery scope

Configuration and loaded bundles are not authentication by themselves. A client ID, a declared association, a request header, an unverified SPIFFE-looking URI, a client-supplied trust domain, or a loaded bundle is never workload identity. JWT-SVID validation establishes identity only after the assertion validates against configured trust material and the association registry authorizes the resulting SPIFFE ID and configured client ID.

Both client-authentication paths (JWT-SVID, [#6203](https://github.com/stacklok/toolhive/issues/6203), and X.509-SVID, [#6202](https://github.com/stacklok/toolhive/issues/6202)) are implemented and enforced for trust domains that use a `file` bundle source. `newServer` (`pkg/authserver/server_impl.go`) constructs the multi-domain bundle source and wires it into both the JWT and X.509 verification interfaces. The auth-server TLS listener (proxy runner and vMCP) is described in [Auth Server TLS Listener](19-auth-server-tls-listener.md).

The supported Kubernetes bundle-delivery path is `type: file`: SPIRE publishes its trust bundle to a ConfigMap (`k8s_configmap` `BundlePublisher`), the operator mounts it read-only, and the auth server polls the file without holding a Workload API socket or an SVID of its own. See [Supported SPIRE deployment topology](#supported-spire-deployment-topology). `bundle_endpoint` and `workload_api` remain reserved source types that fail validation; non-Kubernetes bundle-endpoint fetching and RFC 8705 `mtls_endpoint_aliases` metadata are out of scope (discovery advertises `spiffe_x509` and `spiffe_jwt` directly in `token_endpoint_auth_methods_supported`).

Both paths establish identity only from validated SVIDs and then resolve that identity through the association registry. They fail closed for missing associations, client-ID ownership mismatches, unknown trust domains, and methods not enabled by policy.

## Related documentation

- [Auth Server Storage Architecture](11-auth-server-storage.md) — dynamic storage and CIMD behavior below the static overlay
- [Kubernetes Operator Architecture](09-operator-architecture.md) — operator-to-runner configuration boundary
- [Auth Server TLS Listener](19-auth-server-tls-listener.md) — the TLS listener that X.509-SVID authentication needs
- [External Subject-Token Exchange](17-token-exchange-delegation.md) — separate RFC 8693 delegation trust model
