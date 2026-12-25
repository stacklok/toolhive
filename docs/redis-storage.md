# Redis Storage for Auth Server

This guide explains how to configure Redis as the storage backend for ToolHive's embedded authorization server, enabling horizontal scaling across multiple auth server replicas.

## Overview

By default, ToolHive's embedded auth server uses in-memory storage. This works well for single-instance deployments but does not support horizontal scaling since each replica has its own isolated state. Redis provides a shared storage backend that enables multiple auth server replicas to share OAuth 2.0 state (tokens, authorization codes, clients, and user data).

**Key design decisions:**

- **Standalone or Sentinel**: Both standalone Redis (single endpoint) and Redis Sentinel (high-availability with automatic failover) are supported. Use standalone for managed Redis services that expose a single endpoint (GCP Memorystore Basic/Standard HA, Azure Cache for Redis, AWS ElastiCache non-cluster); use Sentinel for self-managed HA clusters. Redis Cluster mode is not supported.
- **ACL or legacy authentication**: Redis ACL user authentication (Redis 6+) is supported for fine-grained access control. For managed Redis tiers that do not support ACL users (e.g. GCP Memorystore Basic/Standard HA, Azure Cache for Redis), omit the username to use legacy password-only `AUTH`.
- **Multi-tenancy via key prefixes**: Each auth server instance uses a unique key prefix (`thv:auth:{namespace:name}:`) to isolate its data, allowing multiple auth servers to share the same Redis deployment.

## Prerequisites

- A running Redis deployment accessible from the auth server pod
- Redis credentials (password, and optionally a username for ACL-based access)
- For Kubernetes: Secrets containing Redis credentials

## Configuration

> **TLS support:** TLS is supported for both standalone and Sentinel connections. To enable TLS, set `tls.caCertSecretRef` to a Secret containing the CA certificate. For managed services with private CAs (e.g. GCP Memorystore), retrieve the CA certificate first:
> ```bash
> gcloud redis instances get-server-ca-certs INSTANCE_NAME --region=REGION --format=json
> ```
> For connections without a custom CA, TLS uses the system root CAs. To skip verification (self-signed certs only, not for production), set `tls.insecureSkipVerify: true`.
>
> In Kubernetes, changing which Secret or key `caCertSecretRef` points to restarts the MCPServer, MCPRemoteProxy and VirtualMCPServer pods that use the auth server.

### Kubernetes (MCPExternalAuthConfig CRD)

When using the ToolHive operator, Redis storage is configured through the `storage` field in the embedded auth server section of `MCPExternalAuthConfig`.

#### Standalone Redis (Managed Services)

Use `addr` for single-endpoint Redis services such as GCP Memorystore, AWS ElastiCache, or Azure Cache for Redis.

```yaml
storage:
  type: redis
  redis:
    addr: "10.0.0.3:6379"   # Redis endpoint

    aclUserConfig:
      # Omit usernameSecretRef for managed Redis tiers that use password-only
      # AUTH (e.g. GCP Memorystore Basic/Standard HA, Azure Cache for Redis).
      # Include it for services that support ACL users (e.g. AWS ElastiCache
      # non-cluster with Redis 6+ RBAC).
      usernameSecretRef:         # optional
        name: redis-credentials
        key: username
      passwordSecretRef:
        name: redis-credentials
        key: password

    # Optional: TLS for managed services with private CAs (e.g. GCP Memorystore)
    tls:
      caCertSecretRef:
        name: redis-tls-ca
        key: ca.crt

    # Optional timeouts (shown with defaults)
    dialTimeout: "5s"
    readTimeout: "3s"
    writeTimeout: "3s"
```

#### DCR Client Cap and Registration Rate

`storage.maxDCRClients` caps the live clients created through Dynamic Client Registration (default 10,000; `0` removes the cap), and the sibling `registrationRateLimit` field bounds how fast `/oauth/register` accepts them. On Redis the cap is shared by every replica; the rate limit is per replica. A `registrationRateLimit` bucket with `maxTokens` B and `refillPeriod` B/R allows a burst of B and a sustained rate of R per second:

```yaml
spec:
  type: embeddedAuthServer
  embeddedAuthServer:
    # ...issuer, upstreamProviders, signing keys...
    storage:
      type: redis
      maxDCRClients: 50000   # raise above the observed live DCR client count
      redis:
        # ...as above...
    registrationRateLimit:   # 10 per minute sustained, burst of 3
      maxTokens: 3
      refillPeriod: 18s
```

`0` leaves the unauthenticated endpoint bounded only by the rate limit, so use it only temporarily; a large finite value, two to three times the observed count, keeps some protection. See [Auth Server Storage](arch/11-auth-server-storage.md#dcr-client-cap) for sizing.

#### Redis Sentinel

Use `sentinelConfig` for self-managed Redis deployments with Sentinel-based high availability.

```yaml
storage:
  type: redis
  redis:
    sentinelConfig:
      masterName: mymaster
      # Option 1: Direct Sentinel addresses
      sentinelAddrs:
        - "redis-sentinel-0.redis-sentinel:26379"
        - "redis-sentinel-1.redis-sentinel:26379"
        - "redis-sentinel-2.redis-sentinel:26379"
      db: 0

    aclUserConfig:
      usernameSecretRef:
        name: redis-credentials
        key: username
      passwordSecretRef:
        name: redis-credentials
        key: password

    # Optional timeouts (shown with defaults)
    dialTimeout: "5s"
    readTimeout: "3s"
    writeTimeout: "3s"
```

#### Sentinel Authentication

If your Sentinels require a password (`requirepass` or ACL users on the Sentinel instances), set `sentinelConfig.sentinelAuth`. It uses the same shape as `aclUserConfig` but applies only to Sentinel connections; `aclUserConfig` keeps authenticating the Redis data nodes.

```yaml
storage:
  type: redis
  redis:
    sentinelConfig:
      masterName: mymaster
      sentinelAddrs:
        - "redis-sentinel-0.redis-sentinel:26379"
      sentinelAuth:
        usernameSecretRef:          # optional; omit for password-only AUTH
          name: redis-sentinel-credentials
          key: username
        passwordSecretRef:
          name: redis-sentinel-credentials
          key: password
    aclUserConfig:
      passwordSecretRef:
        name: redis-credentials
        key: password
```

- **Before:** the auth server never authenticated to Sentinels, so Sentinels had to accept unauthenticated clients. A Sentinel that requires a password rejected the connection with `NOAUTH`.
- **After:** with `sentinelAuth`, the auth server authenticates to every Sentinel with these credentials. Without it, nothing changes.
- The operator passes the credentials as environment variables from the Secret. A changed Secret takes effect after the pods restart.
- Without `sentinelTls`, the configured Sentinels receive the password in plaintext; without `tls`, so do Sentinels discovered at runtime.
- The Redis client also connects to Sentinels it discovers at runtime (from `SENTINEL SENTINELS`), under the address they announce. Those connections use the `tls` settings of the data nodes, not `sentinelTls`, so their certificates must validate against `tls` for that address, and they receive the `tls` client certificate, if any. For this reason the API server rejects `sentinelAuth` with `sentinelTls` but without `tls`, and with a verifying `sentinelTls` but `tls.insecureSkipVerify: true`.

#### Sentinel Service Discovery

Instead of listing Sentinel addresses directly, you can reference a Kubernetes Service. The operator resolves the Service's Endpoints to discover Sentinel instances automatically.

```yaml
storage:
  type: redis
  redis:
    sentinelConfig:
      masterName: mymaster
      # Option 2: Kubernetes Service discovery
      sentinelService:
        name: rfs-redis-sentinel
        namespace: redis    # defaults to same namespace if omitted
        port: 26379         # defaults to 26379 if omitted
      db: 0

    aclUserConfig:
      usernameSecretRef:
        name: redis-credentials
        key: username
      passwordSecretRef:
        name: redis-credentials
        key: password
```

> **Note:** `sentinelAddrs` and `sentinelService` are mutually exclusive. Specify one or the other.

#### Redis Credentials Secret

Create a Kubernetes Secret containing the Redis password (and optionally a username for ACL-based access):

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: redis-credentials
  namespace: default
type: Opaque
stringData:
  username: toolhive-auth   # omit for password-only AUTH
  password: "<your-secure-password>"
```

### RunConfig (Process Boundary Configuration)

When the auth server configuration is serialized for passing across process boundaries (e.g., from operator to proxy-runner), it uses the `RunConfig` format.

**Sentinel example:**
```json
{
  "type": "redis",
  "redisConfig": {
    "sentinelConfig": {
      "masterName": "mymaster",
      "sentinelAddrs": [
        "redis-sentinel-0:26379",
        "redis-sentinel-1:26379",
        "redis-sentinel-2:26379"
      ],
      "db": 0
    },
    "authType": "aclUser",
    "aclUserConfig": {
      "usernameEnvVar": "TOOLHIVE_AS_REDIS_USERNAME",
      "passwordEnvVar": "TOOLHIVE_AS_REDIS_PASSWORD"
    },
    "keyPrefix": "thv:auth:{default:my-auth-config}:",
    "dialTimeout": "5s",
    "readTimeout": "3s",
    "writeTimeout": "3s"
  }
}
```

**Standalone with password-only AUTH (no username):**
```json
{
  "type": "redis",
  "redisConfig": {
    "addr": "10.0.0.3:6379",
    "authType": "aclUser",
    "aclUserConfig": {
      "passwordEnvVar": "TOOLHIVE_AS_REDIS_PASSWORD"
    },
    "keyPrefix": "thv:auth:{default:my-auth-config}:"
  }
}
```

In RunConfig format, credentials are referenced via environment variables rather than Kubernetes Secrets. The operator handles the translation from Secret references to environment variables when constructing the proxy-runner pod. When `usernameSecretRef` is omitted from the CRD, `usernameEnvVar` is omitted from the RunConfig and go-redis uses the legacy `AUTH <password>` form.

#### Azure Managed Redis (Microsoft Entra ID)

Azure Managed Redis has no static ACL users: per-identity permissions exist only for Entra identities, which authenticate with a short-lived token. Set `auth_type: azureEntra` in the run config so the auth server authenticates with workload identity instead of a password. The credential is resolved through the Azure SDK default credential chain and refreshed whenever a connection opens; connections are recycled every 45 minutes, below the token lifetime.

> **Not available through the operator yet.** The `MCPExternalAuthConfig` CRD has no `azureEntra` option: it still requires `aclUserConfig` and always uses `aclUser`. Use this auth type only where you provide the run config directly.

Requirements:

- **TLS is required.** Configure the `tls` block; the auth type is rejected without it.
- **Port 10000.** Azure Managed Redis listens for TLS connections on port 10000, for example `my-cache.<region>.redis.azure.net:10000`.
- **Access policy assignment.** Assign a Redis access policy (for example Data Contributor) to the workload's Entra identity on the cache.
- **No `aclUserConfig`.** The auth type is rejected together with `acl_user_config`.

The optional `azure_entra_config.username` overrides the Redis username, which otherwise defaults to the identity's object ID (`oid` claim).

```yaml
auth_type: azureEntra
addr: "my-cache.eastus.redis.azure.net:10000"
tls: {}                  # presence enables TLS with the system root CAs
azure_entra_config:      # optional
  username: "<object-id>"
```

## Deploying Redis with the Spotahome Redis Operator

The [Spotahome Redis Operator](https://github.com/spotahome/redis-operator) provides a Kubernetes-native way to deploy and manage Redis Sentinel clusters. This section walks through deploying a Redis Sentinel cluster suitable for ToolHive's auth server storage.

### Step 1: Install the Redis Operator

```bash
# Using Helm
helm repo add redis-operator https://spotahome.github.io/redis-operator
helm repo update

helm install redis-operator redis-operator/redis-operator \
  --namespace redis-operator \
  --create-namespace
```

### Step 2: Create the Redis Failover Resource

The `RedisFailover` CRD deploys a Redis master-replica set with Sentinel monitoring:

```yaml
apiVersion: databases.spotahome.com/v1
kind: RedisFailover
metadata:
  name: redis
  namespace: redis
spec:
  sentinel:
    replicas: 3
    resources:
      requests:
        cpu: 100m
        memory: 128Mi
      limits:
        cpu: 200m
        memory: 256Mi
  redis:
    replicas: 3
    resources:
      requests:
        cpu: 100m
        memory: 256Mi
      limits:
        cpu: 500m
        memory: 512Mi
    customConfig:
      - "aclfile /data/users.acl"
    storage:
      persistentVolumeClaim:
        metadata:
          name: redis-data
        spec:
          accessModes:
            - ReadWriteOnce
          resources:
            requests:
              storage: 1Gi
```

### Step 3: Configure Redis ACL Users

Create a ConfigMap or init container to provision the ACL file. The ACL user needs permissions on the key prefix used by ToolHive:

```
# /data/users.acl
user toolhive-auth on ><your-secure-password> ~thv:auth:* &* +@read +@write +@keyspace +@scripting +@transaction +@connection
```

This ACL entry:
- `on` — Enables the user
- `><your-secure-password>` — Sets the password
- `~thv:auth:*` — Allows access to all keys with the `thv:auth:` prefix
- `&*` — Allows access to all Pub/Sub channels; required by the go-redis Sentinel client to receive `+switch-master` failover notifications. In a multi-tenant Redis deployment, consider restricting this to specific channels if your Redis version supports it.
- `+@read +@write +@keyspace +@scripting +@transaction +@connection` — Grants command categories used by the ToolHive auth server

> **Development / quick-start only:** You can replace the category grants with `+@all` to allow all commands, but this is not recommended for production environments.

> **Security note:** The auth server uses commands from the `@read`, `@write`, `@keyspace`, `@scripting`, `@transaction`, and `@connection` categories. These categories cover the specific commands the server needs (`GET`, `SET`, `DEL`, `EXPIRE`, `EVAL`, `MULTI`/`EXEC`, `PING`, etc.) while following the principle of least privilege at the category level.

### Step 4: Create the ToolHive Auth Config

With the Redis Sentinel cluster running, configure ToolHive to use it:

```yaml
# Redis credentials Secret
apiVersion: v1
kind: Secret
metadata:
  name: redis-credentials
  namespace: default
type: Opaque
stringData:
  username: toolhive-auth
  password: "<your-secure-password>"
---
# MCPExternalAuthConfig with Redis storage
apiVersion: toolhive.stacklok.dev/v1beta1
kind: MCPExternalAuthConfig
metadata:
  name: my-auth-config
  namespace: default
spec:
  type: embeddedAuthServer
  embeddedAuthServer:
    issuer: "https://auth.example.com"
    upstreamProviders:
      - name: my-idp
        type: oidc
        oidcConfig:
          issuerUrl: https://accounts.google.com
          clientId: "my-client-id"
          clientSecretRef:
            name: idp-client-secret
            key: client-secret
    storage:
      type: redis
      redis:
        sentinelConfig:
          masterName: mymaster
          sentinelService:
            name: rfs-redis-sentinel
            namespace: redis
        aclUserConfig:
          usernameSecretRef:
            name: redis-credentials
            key: username
          passwordSecretRef:
            name: redis-credentials
            key: password
```

## Data Model

### Key Schema

All keys use the prefix `thv:auth:{namespace:name}:` where `{namespace:name}` is a Redis hash tag ensuring all keys for a single auth server land in the same hash slot.

| Key Pattern | Purpose | TTL |
|---|---|---|
| `{prefix}access:{signature}` | Access token data | 1 hour (default) |
| `{prefix}refresh:{signature}` | Refresh token data | 30 days (default) |
| `{prefix}rotated_refresh:{signature}` | Tombstone of a rotated refresh token. Holds `request_id`, `client_id` and `rotated_at_ms`, the rotation time in Unix milliseconds (about 300 bytes or more with the key, depending on the `client_id` length; CIMD client IDs are URLs). Presenting the token again is refresh token reuse | Remaining TTL of the rotated `refresh:` key, or 30 days if it had none. The 30 days applies only when the session carries no expiry; the configured refresh lifespan defaults to 7 days |
| `{prefix}revoked_grant:{request_id}` | Marker, value `1` (about 100 bytes with the key). Written when reuse is detected. A live refresh token of a marked grant is refused on first use, and the reuse warning logs once per grant | 30 days and 1 hour: the longest refresh token lifespan the server accepts (30 days) plus one hour |
| `{prefix}authcode:{code}` | Authorization code | 10 minutes |
| `{prefix}pkce:{signature}` | PKCE challenge data | 10 minutes |
| `{prefix}pkce:challenge:{digest}` | Marker that a PKCE challenge was already used. `digest` is the SHA-256 of the length-prefixed `(client_id, code_challenge)` pair (`SetPKCEChallengeUsed`, `KeyTypePKCEChallenge`) | Authorization code lifespan (10 minutes by default) |
| `{prefix}client:{client_id}` | OAuth client registration | DCR-issued: 24 hours until first token exchange, then 30 days sliding, renewed on use / none (pre-provisioned) |
| `{prefix}client-idx` | Sorted set of DCR-issued client IDs counted against the DCR client cap, scored by expiry (Unix ms) | None; entries are trimmed as their score passes |
| `{prefix}user:{user_id}` | User account | None |
| `{prefix}provider:{len}:{provider_id}:{subject}` | Provider identity linkage (JSON: `user_id`, `provider_id`, `provider_subject`, `linked_at`, `last_used_at`, plus optional `issuer` and `subject_claim` binding members) | None |
| `{prefix}upstream:{session_id}:{provider}` | Upstream IDP tokens, one key per provider | Access token expiry + 30 days; session expiry + 30 days if the token has no expiry; none if neither is set |
| `{prefix}pending:{handle_or_state}` | Browser-bound consent handle or upstream callback state | Remaining time until the initial `CreatedAt` + 10 minutes; deadline checked before consent/callback consumption |
| `{prefix}consent:session:{digest}` | SHA-256 digest of the browser session cookie secret (never the raw secret) | Remaining fixed lifetime, at most 7 days |
| `{prefix}consent:approval:{pair_hash}` | One approval per user/client; `pair_hash` is SHA-256 of the JSON-encoded `[userID, clientID]` pair | Remaining fixed lifetime, at most 30 days |
| `{prefix}invalidated:{code}` | Replay detection for auth codes | 30 minutes |
| `{prefix}jwt:{digest}` | Client assertion JWT replay prevention. `digest` is the SHA-256 of the length-prefixed `(client_id, jti)` pair | Deadline set by the server: JWT `exp` plus 60 seconds of clock skew and a 5 second grace |
| `{prefix}jwt:{jti}` | Legacy unscoped replay marker, kept only for rolling upgrades. Older replicas write `1`; current replicas refuse a `jti` found with `1` and mirror their own marker here | Same as the client-scoped marker |
| `{prefix}xgrant:{signature}` | HASH holding one exchange grant, the record behind a refresh token issued through token exchange. Field `data` is the immutable JSON record; field `rev_ms` (Unix ms) appears only after revocation | Grant `ExpiresAt`; revoke does not change it |
| `{prefix}assertion-jwt:{digest}` | Replay marker. For JWT-bearer assertions it is kept until the assertion's `exp`. For an exchange grant it records the subject access token's `(issuer, jti)`, holds the grant signature, and is written only for a top-level grant | JWT-bearer: assertion `exp`. Exchange grant: access token `exp` plus 1 minute |

With the embedder option `UserKeyedUpstreamStorage`, `{session_id}` is `user:{URL-escaped user ID}`, so one user's logins from several clients share the same keys. See [User-keyed upstream storage](arch/11-auth-server-storage.md#user-keyed-upstream-storage).

Exchange grant keys need AOF persistence to survive a restart. Without AOF, or after a failover to a replica that had not received the latest writes, replay markers and revocations can be lost: a lost marker allows a second exchange of the same access token, and a lost revocation makes a grant usable again until it expires. See [Auth Server Storage](arch/11-auth-server-storage.md#exchange-grant-storage).

For how configured (delegate and SPIFFE) client rows behave across restarts and rollbacks, see [Configured clients across restarts](arch/11-auth-server-storage.md#configured-clients-across-restarts).

A delegate client removed from config stops being served after the next restart. It gets `invalid_client` at the token endpoint. Its row is not deleted, and access tokens already issued to it stay valid until they expire. To delete the row, run `DEL {prefix}client:{client_id}`. A newly added delegate gets `invalid_client` on any replica that runs client admission but still has the old config. See "Client admission" in [Configured clients across restarts](arch/11-auth-server-storage.md#configured-clients-across-restarts).

A pending consent or upstream callback for a removed client also gets `invalid_client`, and the device verification page refuses it. The same happens to any client whose lookup ends in not-found, including a CIMD client whose metadata document fetch fails transiently with no servable cache entry; storage and transport failures answer HTTP 500.

When upgrading to the release that adds the DCR client cap, see the upgrade notes in [Auth Server Storage](arch/11-auth-server-storage.md#dcr-client-cap): a deployment already holding more than `max_dcr_clients` (default 10,000) live DCR clients rejects new registrations until the count drains, so raise the cap before upgrading. Backfilled rows keep their existing TTL of up to 30 days. With the operator, `storage.maxDCRClients` exists only in the new CRDs, so upgrade in this order:

1. Upgrade the `operator-crds` chart.
2. Set `storage.maxDCRClients` on each Redis-backed `MCPExternalAuthConfig` and `VirtualMCPServer` `authServerConfig`.
3. Upgrade the `operator` chart.

With the older CRDs the API server drops the field, and an older operator ignores it; upgrading the operator first enforces the default cap before you can raise it.

When upgrading to the release that adds the 60 second clock margin for `private_key_jwt` client assertions, replicas on the older version keep the `{prefix}jwt:{jti}` marker only until the assertion `exp`. An assertion first used on an older replica can be used again on an upgraded replica until 60 seconds after its `exp`. Wait more than 6 minutes after the last older replica stops before relying on replay protection for that window. See [Secretless DCR delegate flow](arch/17-token-exchange-delegation.md#secretless-dcr-delegate-flow).

When upgrading to the release that adds upstream subject identifiers (`sub_id` and the `https://toolhive.dev/upstream_subject` claim), see [Storage and upgrades](arch/11-auth-server-storage.md#storage-and-upgrades): replicas running an older version drop the stored upstream identity during a rolling upgrade or after a rollback, and can issue a stored `sub_id` or upstream subject claim again without checking the disclosure setting.

When upgrading to the release that binds provider-identity rows to `issuer` and `subject_claim`:

- Both JSON members use `omitempty`, so pre-upgrade rows without them still decode and older replicas ignore them (including across `UpdateProviderIdentityLastUsed` Lua updates, which preserve unknown JSON members).
- Pre-upgrade unstamped rows match on first use and are stamped atomically in place at an interactive sign-in (logging once per resolver at `WARN` without user or subject PII; there is one resolver per server instance). Rows of users who have not signed in stay unstamped, so do the upgrade and any change to an upstream's `issuer` or `subject_claim` in separate rollouts. See [Migrating Identity Providers or Subject Claims](#migrating-identity-providers-or-subject-claims).

The DCR client cap registers a client with one Lua script that touches both `{prefix}client:{client_id}` and `{prefix}client-idx`, and provider-identity linking and compare-and-swap touch `{prefix}user:{user_id}`, `{prefix}provider:...`, and `{prefix}user:providers:{user_id}` (both old and new user sets on replacement) in one Lua script. On Redis Cluster the key prefix must therefore contain a `{...}` hash tag; a prefix without one fails every DCR registration and every first login or binding replacement with `CROSSSLOT`. Refresh token handling needs the tag too: the refresh token read (`MGET` of two keys) and the rotation script each touch several keys that must share one slot. The operator's `DeriveKeyPrefix` always includes one. `{prefix}client-idx` has no TTL, so under an `allkeys-lru` or `allkeys-random` `maxmemory-policy` Redis may evict it, which resets the cap count and the `toolhive_authserver_dcr_clients` gauge to zero until new registrations rebuild it or a restart reruns the backfill. Use `noeviction` or a `volatile-*` policy.

### Refresh Token Reuse Detection

Rotating a refresh token leaves a tombstone under `rotated_refresh:{signature}`. When a rotated token is presented more than 5 seconds after its rotation, the auth server treats it as stolen or replayed and revokes the grant (the client must authorize again). Detected reuse revokes every refresh token of the grant and deletes its stored access-token rows, but access tokens (JWTs) already issued stay valid at resource servers until they expire. Reuse handling does not check which client presents the rotated token, the same as the OAuth2 provider, which runs reuse handling before its client check, so any client presenting a rotated token after the window revokes the grant. Detected reuse also writes `revoked_grant:{request_id}`. When that marker is new, one `refresh token reuse detected` warning is logged with `client_id` and `request_id`; later replays, also of other rotated tokens of the same grant, log at debug. Reading a live refresh token costs one extra `EXISTS` for the marker. A token of a marked grant is refused on its first use, with the warning `refresh token of a revoked grant refused` (`request_id` and `client_id`), and the grant is revoked again. A failed marker read returns HTTP 500 and issues no tokens. If the marker cannot be written (for example Redis is out of memory), the revocation goes ahead anyway. The server then checks whether the marker already exists. If it does, the replay logs at debug. If not, it logs `refresh token reuse detected; failed to record revoked grant`, at most once a minute per process, and the rest log at debug. So an operator can see two warnings: `refresh token reuse detected` and `refresh token of a revoked grant refused`.

The 5 seconds are measured from the rotation time. The rotation time in the tombstone comes from the clock of the replica that rotated the token. It is compared with the clock of the replica that later reads the tombstone. If the rotating replica's clock is behind the reader's by d, the window that reader sees shrinks by d. When d reaches the 5 second window, a parallel refresh that lands on the other replica right after the rotation is treated as reuse, and the grant is revoked. If the rotating replica's clock is ahead, detection is delayed by up to that amount. Replicas must therefore keep their clocks synchronised, for example with NTP. Normal NTP accuracy (milliseconds) is far inside the window.

Inside the 5 seconds after a rotation nothing is revoked, so parallel refreshes from one client do not sign the user out:

- A concurrent request that read the token before the rotation finished gets 400 `invalid_request` ("multiple concurrent requests... Please retry").
- A request that presents the token after the rotation, still inside the window, gets 400 `invalid_grant`.

A race loser cannot succeed by retrying the same token. The OAuth2 provider tells it "Please retry" (`invalid_request`), but the winner has already committed, so the retry finds the tombstone. Inside the 5 seconds it gets `invalid_grant`. After the window it counts as reuse and revokes the grant, including the winner's new token. A client must use the winner's new token, or authorize again. Some clients keep their stored tokens when they get `invalid_request` (for example the MCP TypeScript SDK), so a client that runs several processes with separate copies of one refresh token can be signed out.

Limits to know about:

- On Redis OSS, Valkey and ElastiCache, single-winner rotation and the tombstones are best-effort across a failover: replication is asynchronous, so a failover can lose the last rotation or tombstone. A failover can also lose the `revoked_grant` marker, which can reopen the successor gap described below. MemoryDB is not affected: it acknowledges a write only after its transaction log commits.
- go-redis retries a command after a dropped connection. If the rotation script ran but its reply was lost, the retry finds no live row, and the client gets the concurrent-request error (`invalid_request`). It must authorize again. Nothing is issued wrongly.
- go-redis can also retry the marker write when its reply was lost. The retry finds the marker it just wrote and reports it as existing, so the `refresh token reuse detected` warning may be logged at debug only. Revocation is not affected.
- During a rolling deploy, only replicas that run a version with rotation tombstones detect reuse. An older replica deletes the row on rotation and leaves no tombstone.
- If the owner presents the old token within 5 seconds of a thief's rotation, the reuse is not detected.
- A replay that lands between the winner's rotation and its storing of the successor revokes before the successor exists. The successor is refused on its first use and the grant is revoked again. The same holds for a refresh token that a failed delete left behind.
- An owner who returns after the old token would have expired anyway is not recognised.
- A thief's still-valid access token can be exchanged (RFC 8693) for a refresh token under a new request ID, and reuse revocation does not reach it. Token exchange policy already limits this, and it is the same as any stolen access token.

**Storage growth.** Each rotation leaves a tombstone of about 300 bytes or more, depending on the `client_id` length (CIMD client IDs are URLs), kept until the old token's expiry: up to the configured refresh token lifespan, which defaults to 7 days. A grant therefore holds about as many tombstones as it made rotations in one lifespan, and a client that refreshes in a tight loop grows storage at its request rate. The auth server has no rate limit on the token endpoint, so:

- Rate limit `POST /oauth/token` at the ingress, gateway or mesh in front of the auth server.
- Monitor Redis memory against `maxmemory`.
- Use `noeviction` and keep memory headroom. With `noeviction`, nothing is evicted, and once `maxmemory` is reached rotation fails before it writes anything (HTTP 500, no tokens issued), while reads and deletes still work, so reuse revocation is never blocked.
- Reuse detection requires `noeviction` with memory headroom. With an eviction policy that removes keys that have a TTL (`volatile-*`, or `allkeys-*`), Redis may evict a tombstone under memory pressure, and a later reuse of that token may go undetected. Eviction never revokes a grant by mistake.
- Eviction of the `reqid:refresh:{request_id}` index set or of the `revoked_grant` marker weakens revocation the same way: revocation can miss live refresh tokens of the grant, or a successor stored in the gap, or left by a failed delete, is not refused on first use. Eviction of the marker also makes the warning log again on the next reuse.
- Monitor memory and rate limit the token endpoint either way.
- Managed defaults differ: the default ElastiCache parameter group uses `volatile-lru` (a custom parameter group is needed to change it), and MemoryDB defaults to `noeviction`.

### Secondary Indexes

Redis Sets are used as secondary indexes for efficient lookups:

| Set Key Pattern | Purpose |
|---|---|
| `{prefix}reqid:access:{request_id}` | Request ID → access token signatures |
| `{prefix}reqid:refresh:{request_id}` | Request ID → refresh token signatures |
| `{prefix}upstream:idx:{session_id}` | Session → that session's upstream token row keys (full keys), one per provider. Its TTL is extended to outlive its longest-lived member; if any member never expires, the index has no TTL |
| `{prefix}user:upstream:{user_id}` | User → upstream token row keys (full keys), one per session and provider (for example `{prefix}upstream:{session_id}:{provider}`). With user-keyed upstream storage the keys look like `{prefix}upstream:user:{URL-escaped user ID}:{provider}` |
| `{prefix}user:providers:{user_id}` | User → provider identity keys |

These indexes enable grant-wide operations like token revocation (finding all tokens for a request ID) and user-scoped queries (finding all upstream tokens for a user).

### Atomicity and Consistency

The storage implementation uses different strategies depending on the consistency requirements of each operation:

- **Lua scripts** for strict atomicity: upstream token storage with user reverse-index cleanup, last-used timestamp updates, provider identity linking (user check, set-if-absent link, and reverse-index entry), provider identity compare-and-swap (stamping unstamped rows in place or replacing mismatched rows while moving the reverse-index entry), and ownership-checked provider identity cleanup during `DeleteUser`
- **Pipelines** (`MULTI`/`EXEC`) for batched operations: authorization code invalidation, token session creation with secondary index updates
- **Lua scripts** also move a refresh token to its tombstone on rotation: one script reads the live row, writes the tombstone with the rotation time, deletes the live row and removes the signature from `reqid:refresh:{request_id}`. Only the first of several concurrent rotations finds the row; the others get a retryable error and write nothing. A Redis error in this step fails the refresh (HTTP 500) instead of issuing tokens
- **Individual commands** with best-effort cleanup: token revocation, and deletion of the access tokens of a rotated refresh token. These operations use `SMEMBERS` + individual `DEL` calls, meaning partial failures are possible but safe (orphaned keys expire via TTL)

Secondary index cleanup is best-effort: stale entries may remain temporarily but are cleaned up on the next write or by TTL expiration.

## Migrating Identity Providers or Subject Claims

Provider-identity rows record the upstream `issuer` and `subject_claim` that created them. For plain OAuth 2.0 upstreams the stamped issuer is `oauth2:<mode>:sha256:<hex>`, a hash of the lower-cased host of the identity endpoint (plus the port when it is not the scheme's default), and the stamped claim is the subject extraction rule. No endpoint address is stored. If you change an upstream's identity provider (`issuer`) or `subject_claim` while keeping the same upstream name and Redis store:

- **Rows from before the upgrade.** A row written before the upgrade stays unstamped until its user signs in interactively; stamping never finishes by itself, and the auth server offers no way to see progress. If the issuer or subject claim changes while such rows remain, the first person at the new configuration with the same subject value takes over that account, through both sign-in and, once enabled, ID-JAG resolution. Do the upgrade and any repoint in separate rollouts, with enough time between them for users to sign in. If old accounts must not carry over at all, use a fresh Redis store.
- **Stamped rows give new local accounts.** For rows stamped under the old configuration, the user's next sign-in creates a new local account and replaces the `(provider, subject)` link, and the previous account stays untouched in Redis. ID-JAG resolution returns `subject_unknown` for them until the user signs in.
- **Downstream connections must be re-established.** Upstream tokens and connections stored under the previous local account are not moved to the new account.
- **Existing tokens keep the old account.** Access and refresh tokens already issued keep the old account. Refresh grants keep working until the upstream rejects the refresh, which may never happen after a claim-only change, and a stored upstream refresh token can also be sent to the new identity provider. Revoke existing sessions before repointing an upstream. See the issue "Refresh tokens are sent to a repointed upstream's new IdP" (#7333).
- **Remembered consent.** A browser with a remembered consent session receives one `access_denied`. The server deletes the remembered consent session, so the next attempt shows the consent screen.
- **ID-JAG resolution.** Once delegated access is turned on (`subject_mode: resolve` is refused earlier, before the resolver runs, until then), assertions for the new issuer or claim return `subject_unknown` until each user signs in once under the new configuration. A row that is still unstamped is accepted read-only. That is logged once per resolver.
- **In-flight flows.** A device confirmation or browser authorization that starts before a cutover and finishes after it completes for the user it resolved when it started.

**Recommended cutover steps:**

1. Upgrade all auth-server replicas in one rollout, and change `issuer` or `subject_claim` in a later one, after users have had time to sign in.
2. Verify the exact `iss` string (including any trailing slash) and `subject_claim` on a token from the target IdP. Switching between an omitted `subject_claim` and explicit `"sub"` is a no-op; switching between two different claims (for example `"sub"` to `"oid"`) re-keys users even if the claim values are identical. For a plain OAuth 2.0 upstream, these edits re-key users: the host of the identity endpoint (or its port when it is not the scheme's default), the mode, `subject_path`, and the `subject_fields` list or its order (including adding a fallback field). A change to the path, query string or trailing slash of an endpoint, the case of its host, a written-out default port, or a scheme change on an endpoint with no explicit port does not.
3. Revoke existing sessions before repointing the upstream.
4. Stop all replicas before repointing an upstream, rather than running old-config and new-config replicas side by side against the same Redis prefix. Mixed configurations serving concurrent traffic repeatedly replace the same `(provider, subject)` row and create extra accounts. This orphans users and drops their upstream connections; it does not let one person take over another's account. Stop all replicas, change the upstream configuration, then start them with the new one. For an operator-managed deployment, set `spec.replicas` to `0` on the `MCPServer`, `VirtualMCPServer` or `MCPRemoteProxy` that serves the auth server (pause any HPA that manages the replicas first), wait for the pods to terminate, change the configuration, then set `spec.replicas` back.
5. Renaming the upstream does not isolate old accounts. At every startup the legacy-data migration copies rows stored under the old protocol-name keys (`oidc`, `oauth2`) to each upstream's current name, unstamped, so a new name can still inherit old accounts. If you need hard isolation, use a fresh Redis store. A new `keyPrefix` also isolates, but only with a hand-written RunConfig; operator-managed workloads cannot set it.

## Troubleshooting

### Connection Failures

**Symptom:** Auth server fails to start with Redis connection errors.

**Checks:**
1. Verify Sentinel addresses are reachable from the auth server pod:
   ```bash
   kubectl exec -it <pod> -- nc -zv <sentinel-host> 26379
   ```
2. Verify the master name matches the Sentinel configuration:
   ```bash
   redis-cli -h <sentinel-host> -p 26379 SENTINEL get-master-addr-by-name mymaster
   ```
3. Check that the ACL user credentials are correct:
   ```bash
   redis-cli -h <redis-host> -p 6379 --user toolhive-auth --pass <password> PING
   ```

### Authentication Errors

**Symptom:** `WRONGPASS` or `NOAUTH` errors in logs.

**Checks:**
1. Verify the Secret exists and contains the correct keys:
   ```bash
   kubectl get secret redis-credentials -o jsonpath='{.data.username}' | base64 -d
   kubectl get secret redis-credentials -o jsonpath='{.data.password}' | base64 -d
   ```
2. Verify the ACL user exists on Redis:
   ```bash
   redis-cli -h <redis-host> -p 6379 ACL LIST
   ```

### Key Permission Errors

**Symptom:** `NOPERM` errors when accessing keys.

**Checks:**
1. Verify the ACL user has the correct key pattern permissions:
   ```bash
   redis-cli -h <redis-host> -p 6379 ACL GETUSER toolhive-auth
   ```
2. Ensure the key pattern includes the `thv:auth:` prefix:
   ```
   user toolhive-auth on ><password> ~thv:auth:* &* +@all
   ```

### Failover Issues

**Symptom:** Requests fail during Redis master failover.

**Notes:**
- The Redis client library handles Sentinel failover automatically. During a failover (typically a few seconds), requests may briefly fail and retry.
- Ensure at least 3 Sentinel instances for quorum-based failover.
- Monitor Sentinel logs for failover events:
  ```bash
  kubectl logs <sentinel-pod> | grep "failover"
  ```

## Configuration Reference

### AuthServerStorageConfig (CRD)

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `type` | `string` | No | `memory` | Storage backend type: `memory` or `redis` |
| `redis` | `RedisStorageConfig` | When type=redis | — | Redis configuration |
| `maxDCRClients` | `int32` | No | `10000` | Cap on live DCR-created clients; `0` means unlimited |

### RedisStorageConfig (CRD)

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `addr` | `string` | One of addr/sentinelConfig | — | Standalone Redis endpoint (`host:port`). Use for managed single-endpoint Redis services (GCP Memorystore Basic/Standard HA, Azure Cache for Redis, AWS ElastiCache non-cluster). |
| `sentinelConfig` | `RedisSentinelConfig` | One of addr/sentinelConfig | — | Sentinel connection settings for high-availability Redis. |
| `aclUserConfig` | `RedisACLUserConfig` | Yes | — | Authentication credentials |
| `tls` | `RedisTLSConfig` | No | — | TLS for the Redis master connection |
| `sentinelTLS` | `RedisTLSConfig` | No | — | TLS for Sentinel connections (Sentinel mode only) |
| `dialTimeout` | `string` | No | `5s` | Connection establishment timeout |
| `readTimeout` | `string` | No | `3s` | Socket read timeout |
| `writeTimeout` | `string` | No | `3s` | Socket write timeout |

### RedisSentinelConfig (CRD)

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `masterName` | `string` | Yes | — | Redis master name monitored by Sentinel |
| `sentinelAddrs` | `[]string` | One of addrs/service | — | Direct Sentinel host:port addresses |
| `sentinelService` | `SentinelServiceRef` | One of addrs/service | — | Kubernetes Service for Sentinel discovery |
| `db` | `int32` | No | `0` | Redis database number |
| `sentinelAuth` | `RedisACLUserConfig` | No | — | Credentials for Sentinel connections, separate from `aclUserConfig`. See [Sentinel Authentication](#sentinel-authentication). |

### SentinelServiceRef (CRD)

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `name` | `string` | Yes | — | Name of the Kubernetes Service |
| `namespace` | `string` | No | Same namespace | Namespace of the Service |
| `port` | `int32` | No | `26379` | Port of the Sentinel service |

### RedisACLUserConfig (CRD)

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `usernameSecretRef` | `SecretKeyRef` | No | — | Secret reference for Redis username. Omit for managed tiers that use password-only AUTH (GCP Memorystore Basic/Standard HA, Azure Cache for Redis). |
| `passwordSecretRef` | `SecretKeyRef` | Yes | — | Secret reference for Redis password |

### RedisTLSConfig (CRD)

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `caCertSecretRef` | `SecretKeyRef` | No | — | Secret containing a PEM-encoded CA certificate. When absent, system root CAs are used. |
| `insecureSkipVerify` | `bool` | No | `false` | Skip certificate verification. For self-signed certs only; do not use in production. |

## Related Documentation

- [Architecture Overview](arch/00-overview.md)
- [Operator Architecture](arch/09-operator-architecture.md)
- [Auth Server Storage Architecture](arch/11-auth-server-storage.md)
