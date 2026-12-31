# ToolHive Remote MCP Server Authentication Analysis

This document analyzes how ToolHive handles remote MCP server authentication and its compliance with the [MCP Authorization Specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization).

## Executive Summary

ToolHive is **highly compliant** with the MCP authorization specification, implementing all required features including RFC 9728 (Protected Resource Metadata), RFC 8414 (Authorization Server Metadata), RFC 7591 (Dynamic Client Registration), and PKCE support.

## Specification Compliance

### ✅ Fully Compliant Features

#### 1. WWW-Authenticate Header Handling
- **Location**: [`pkg/auth/discovery/discovery.go:159-233`](../pkg/auth/discovery/discovery.go#L159)
- Correctly parses `Bearer` authentication scheme
- Extracts `realm` and `resource_metadata` parameters as per RFC 9728
- Handles error and error_description parameters

#### 2. Protected Resource Metadata Discovery (RFC 9728 & MCP Specification)

ToolHive implements BOTH discovery mechanisms required by the MCP specification:

**Method 1: WWW-Authenticate Header (Primary)**
- **Location**: [`pkg/auth/discovery/discovery.go:148-156`](../pkg/auth/discovery/discovery.go#L148)
- Extracts `resource_metadata` parameter from `Bearer` scheme in WWW-Authenticate header
- Takes precedence when present (most efficient path)

**Method 2: Well-Known URI Fallback (MCP Specification Requirement)**
- **Location**: [`pkg/auth/discovery/discovery.go:176-254`](../pkg/auth/discovery/discovery.go#L176)
- **Specification**: [MCP Protected Resource Metadata Discovery Requirements](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#protected-resource-metadata-discovery-requirements)
- Triggers when no WWW-Authenticate header present
- Tries endpoint-specific URI: `/.well-known/oauth-protected-resource/{path}`
- Falls back to root-level URI: `/.well-known/oauth-protected-resource`
- Uses HTTP GET per RFC 9728 requirement

**Metadata Processing (Common to Both Methods)**
- **Location**: [`pkg/auth/discovery/discovery.go:575-637`](../pkg/auth/discovery/discovery.go#L575)
- Validates HTTPS requirement (with localhost exception for development)
- Verifies required `resource` field presence
- Extracts and processes `authorization_servers` array
- Enables automatic discovery for servers that only implement well-known URIs

#### 3. Authorization Server Discovery (RFC 8414)
- **Location**: [`pkg/auth/discovery/discovery.go:595-621`](../pkg/auth/discovery/discovery.go#L595)
- Validates each authorization server in metadata
- Discovers actual issuer via OIDC/.well-known endpoints
- Handles issuer mismatch cases where metadata URL differs from actual issuer
- Accepts the authoritative issuer from well-known endpoints per RFC 8414

#### 4. Dynamic Client Registration (RFC 7591)
- **Location**: [`pkg/oauthproto/dcr.go`](../pkg/oauthproto/dcr.go)
- Automatically registers OAuth clients when no credentials provided
- Uses PKCE flow with `token_endpoint_auth_method: "none"`
- Supports both manual client configuration and automatic registration

#### 5. PKCE Support
- **Location**: [`pkg/oauthproto/dcr.go`](../pkg/oauthproto/dcr.go)
- Enabled by default for enhanced security
- Required for public clients as per OAuth 2.1

## Authentication Flow

### Initial Detection
When ToolHive connects to a remote MCP server ([`pkg/auth/remote/handler.go`](../pkg/auth/remote/handler.go)):

1. Makes test request to the remote server (GET, then optionally POST)
2. Checks for 401 Unauthorized response with WWW-Authenticate header
3. **If WWW-Authenticate header found:** Parses authentication requirements from the header
4. **If no WWW-Authenticate header:** Falls back to RFC 9728 well-known URI discovery:
   - Tries `{baseURL}/.well-known/oauth-protected-resource/{path}` (endpoint-specific)
   - Falls back to `{baseURL}/.well-known/oauth-protected-resource` (root-level)

### Discovery Priority Chain
The remote auth handler (`thv run`, [`pkg/auth/remote/handler.go`](../pkg/auth/remote/handler.go)) follows this priority order for discovering the OAuth issuer (`thv proxy` auto-detection in `cmd/thv/app/proxy.go` still passes `WWW-Authenticate` `realm` directly):

**Phase 1: WWW-Authenticate Header Detection**
1. **Configured Issuer**: Uses `--remote-auth-issuer` flag if provided (highest priority)
2. **WWW-Authenticate Header**: Checks for `Bearer` scheme in RFC 9728 / MCP order:
   - **Resource Metadata (Preferred)**: Fetches from `resource_metadata` URL (RFC 9728) and validates that its `resource` field is present and matches the target remote URL (or `--remote-auth-resource` if configured) per RFC 9728 §3.3; a missing or mismatched `resource` fails hard rather than falling back to `realm`
   - **Realm-Derived (Fallback)**: Derives from `realm` parameter (RFC 8414) only when `resource_metadata` is absent or discovery fails

**Scope Discovery**
When `--remote-auth-scopes` is not explicitly configured:
1. When `--remote-auth-issuer` is configured, ToolHive keeps scopes empty (rather than adopting `WWW-Authenticate` `scope` values from the remote server).
2. Otherwise uses the `scope` parameter from the `WWW-Authenticate` challenge when present.
3. Otherwise uses `scopes_supported` from RFC 9728 Protected Resource Metadata when present.
4. Otherwise leaves scopes empty (or uses `openid profile` on the well-known fallback path; note that static clients falling through to OIDC discovery in `pkg/auth/oauth/oidc.go` still default empty scopes to `openid profile email`), never requesting the authorization server's full `scopes_supported` list.
5. On fresh interactive authorization (never on cached refresh-token renewal), when non-empty base scopes were resolved above, no pre-registered client credentials are configured (`--remote-auth-client-id` / `--remote-auth-client-secret`), and the authorization server advertises `offline_access` in `scopes_supported` with `refresh_token` in `grant_types_supported` (or omits `grant_types_supported`, treated as a deliberate lenient heuristic since RFC 8414 §2 defaults an omitted list to `["authorization_code", "implicit"]`), ToolHive appends `offline_access` so long-lived proxies request offline access. (Strict OIDC Core §11 servers may also require `prompt=consent`, which can be set via `oauth_config.oauth_params` in the registry or `oauth_params` in the API when endpoints are configured or discovered from metadata/DCR — there is no CLI flag for `oauth_params` today, and the OIDC-discovery fallback in `CreateOAuthConfigFromOIDC` does not forward `OAuthParams`. If a DCR server returns a non-empty `scope` in its RFC 7591 §3.2.1 response that omits the auto-added `offline_access`, ToolHive drops only `offline_access` while preserving all other requested scopes.) When no base scopes are available, ToolHive leaves the `scope` parameter omitted rather than sending `offline_access` alone.
6. Explicitly configured `--remote-auth-scopes` are preserved verbatim without modification.

**Phase 2: Well-Known URI Fallback (MCP Specification Requirement)**
When no WWW-Authenticate header is present, tries RFC 9728 well-known URIs:
3. **Endpoint-Specific Well-Known URI**: `{baseURL}/.well-known/oauth-protected-resource/{path}`
4. **Root-Level Well-Known URI**: `{baseURL}/.well-known/oauth-protected-resource`
5. **Authorization Server Discovery**: Validates each server in metadata via OIDC discovery
6. **Issuer Mismatch Handling**: Accepts authoritative issuer from well-known endpoints per RFC 8414

**Phase 3: Fallback Discovery**
7. **URL-Derived**: Falls back to deriving from the remote URL (last resort)

### Authentication Branches

```mermaid
graph TD
    A[Remote MCP Server Request] --> B{401 Response?}
    B -->|No| C[No Authentication Required]
    B -->|Yes| D{WWW-Authenticate Header?}
    D -->|Yes| F{Parse Header}

    %% NEW: Well-known URI fallback when no WWW-Authenticate
    D -->|No| WK1[Try Well-Known URI Discovery]
    WK1 --> WK2{Try Endpoint-Specific URI}
    WK2 -->|Found| WK4[Extract Auth Info]
    WK2 -->|404| WK3{Try Root-Level URI}
    WK3 -->|Found| WK4
    WK3 -->|404| E[No Authentication Required]
    WK4 --> K[Fetch Resource Metadata]

    F --> J{Has resource_metadata?}
    J -->|Yes| K
    K --> L[Validate Auth Servers]
    L --> M[Use First Valid Server]

    J -->|No / Failed| G{Has Realm URL?}
    G -->|Yes| H[Derive Issuer from Realm]
    H --> I[OIDC Discovery]

    G -->|No| T[Probe Well-Known Endpoints]
    T --> U{Found Valid Issuer?}
    U -->|Yes| V[Use Discovered Issuer]
    U -->|No| W[Derive from URL]

    I --> N{Client Credentials?}
    M --> N
    V --> N
    W --> N
    N -->|No| O[Dynamic Registration]
    N -->|Yes| P[OAuth Flow]
    O --> P

    P --> Q[Get Access Token]
    Q --> R[Authenticated Request]
```

## Realm Handling

When the server advertises a realm ([`pkg/auth/discovery/discovery.go:316-345`](../pkg/auth/discovery/discovery.go#L316)):

1. Validates realm as HTTPS URL (RFC 8414 requirement)
2. Strips query and fragment components to create valid issuer
3. Uses as OAuth issuer for endpoint discovery

Example:
- Realm: `https://auth.example.com/realm/mcp?param=value#fragment`
- Derived Issuer: `https://auth.example.com/realm/mcp`

## Resource Metadata Processing

When `resource_metadata` URL is provided:

1. **Fetch Metadata**: GET request to the URL with JSON accept header
2. **Validate Response**: Ensures HTTPS, checks content-type, validates `resource` field
3. **Process Authorization Servers**: 
   - Iterates through `authorization_servers` array
   - Validates each server via OIDC discovery
   - Uses first valid server found
4. **Handle Issuer Mismatch**: Supports cases where metadata URL differs from actual issuer

## Well-Known URI Discovery (RFC 9728 & MCP Specification)

ToolHive implements the MCP specification's **Protected Resource Metadata Discovery Requirements**, which mandates trying well-known URIs when no WWW-Authenticate header is present.

### Discovery Process

**When to Trigger:**
- Server returns 401 Unauthorized
- No WWW-Authenticate header in response
- No manual `--remote-auth-issuer` configured

**Discovery Sequence** ([`pkg/auth/discovery/discovery.go:222-254`](../pkg/auth/discovery/discovery.go#L222)):

Per MCP spec priority, ToolHive tries well-known URIs in this order:

1. **Endpoint-Specific URI**: `{baseURL}/.well-known/oauth-protected-resource/{original-path}`
   - Example: For `https://mcp.example.com/api/v1/mcp`
   - Tries: `https://mcp.example.com/.well-known/oauth-protected-resource/api/v1/mcp`

2. **Root-Level URI**: `{baseURL}/.well-known/oauth-protected-resource`
   - Example: For `https://mcp.example.com/api/v1/mcp`
   - Falls back to: `https://mcp.example.com/.well-known/oauth-protected-resource`

**HTTP Method:**
- Uses `GET` requests per RFC 9728 requirement
- Sets `Accept: application/json` header
- Validates `Content-Type: application/json` header in response
- Returns on first successful response (200 OK only - metadata must be publicly accessible)

**Response Processing:**
- Extracts `authorization_servers` array from metadata
- Validates each authorization server via OIDC discovery
- Uses first valid server found
- Accepts authoritative issuer from well-known response per RFC 8414

**Example: Server with Well-Known URI Only**

Some MCP servers implement RFC 9728 well-known URI but don't send WWW-Authenticate headers:

```bash
# Request to MCP endpoint
GET https://mcp.example.com/api/v1/mcp
→ 401 Unauthorized (no WWW-Authenticate header)

# Well-known URI fallback (root-level)
GET https://mcp.example.com/.well-known/oauth-protected-resource
→ 200 OK

# Response
{
  "resource": "https://mcp.example.com",
  "authorization_servers": ["https://auth.example.com"],
  "bearer_methods_supported": ["header"]
}

# Result
ToolHive automatically discovers and authenticates without manual configuration
```

This approach handles cases where servers implement RFC 9728 well-known URI discovery but don't send WWW-Authenticate headers, making authentication completely automatic.

## Dynamic Client Registration Flow

When no client credentials are provided ([`pkg/oauthproto/dcr.go`](../pkg/oauthproto/dcr.go)):

1. **Discover Registration Endpoint**: Via OIDC discovery or resource metadata
2. **Create Registration Request**:
   ```json
   {
     "client_name": "ToolHive MCP Client",
     "redirect_uris": ["http://localhost:8765/callback"],
     "token_endpoint_auth_method": "none",
     "grant_types": ["authorization_code"],
     "response_types": ["code"]
   }
   ```
3. **Register Client**: POST to registration endpoint. Non-200/201 responses return `*oauthproto.RegistrationError`, allowing callers using `errors.As` (including through `dcr.ResolveCredentials`) to inspect `StatusCode`, the sanitized RFC 7591 `ErrorCode`, and `Unsupported` (true for HTTP 404, 405, and 501) without parsing raw upstream response bodies.
4. **Store Credentials**: Use returned client_id (and client_secret if provided)
5. **Proceed with OAuth Flow**: Using registered credentials

## Resource Parameter (RFC 8707) Implementation

ToolHive implements the OAuth 2.0 Resource Indicators (RFC 8707) as required by the MCP specification:

**Location**: [`getRemoteAuthFromRunFlags`](../cmd/thv/app/run_flags.go) in `cmd/thv/app/run_flags.go` and [`DefaultResourceIndicator`](../pkg/auth/remote/config.go) in `pkg/auth/remote/config.go`

### Resource Selection
The `resource` parameter is **not** sent by default. It is only sent when:
1. `--remote-auth-resource` is set explicitly (for both direct URL and registry server runs)
2. For registry servers, the registry metadata provides a `resource` value
3. For direct URL runs, `--resource-url` is set, in which case the resource parameter is derived from the remote server URL

When derived from the remote URL, the URI is validated according to MCP specification requirements and normalized (lowercase scheme/host, strips fragments, preserves trailing slashes). If the resource parameter cannot be derived, then it will not be sent.

### Validation Rules
The resource parameter must conform to MCP canonical URI requirements:
- **Must** include a scheme (http/https)
- **Must** include a host
- **Must not** contain fragments (#)

When the resource parameter is **derived** from the remote URL (only with `--resource-url`):
- Scheme and host are normalized to lowercase
- Fragments are stripped (not allowed in resource indicators per spec)
- Trailing slashes are preserved (we cannot determine semantic significance)

When configured, the resource parameter is **explicitly provided** by the user:
- Value is validated but **not modified**
- Returns an error if the value is invalid
- User must provide a properly formatted canonical URI

### Examples
```bash
# No resource parameter is sent by default
thv run https://MCP.Example.COM/api#section
# No resource is sent unless --remote-auth-resource or --resource-url is given
# (with --resource-url, the resource is derived and normalized from the remote URL)

# Explicit resource parameter (not modified, must be valid)
thv run https://mcp.example.com/api \
  --remote-auth-resource https://mcp.example.com

# Invalid explicit resource parameter with fragment (returns error)
thv run https://mcp.example.com/api \
  --remote-auth-resource https://mcp.example.com#fragment
# Error: invalid resource parameter: resource URI must not contain fragments

# Invalid explicit resource parameter without scheme (returns error)
thv run https://mcp.example.com/api \
  --remote-auth-resource mcp.example.com
# Error: invalid resource parameter: resource URI must include a scheme
```

The validated and normalized resource parameter is sent in both:
- Authorization requests (as `resource` query parameter)
- Token exchange requests (as `resource` parameter)

## Security Features

### Private Network Targets

Discovery fetches named by the remote server (the realm issuer,
`resource_metadata`, `authorization_servers`, well-known metadata, dynamic
client registration) and RFC 7592 client secret renewal refuse to connect to
private, loopback and link-local addresses, unless the operator pointed
ToolHive at an internal server. ToolHive treats the remote server as internal
when:

- the remote URL's host is `localhost` or a private, loopback or link-local IP
  literal, or
- the host name resolves only to such addresses, and the detection request
  that received the `401` also connected to one. A name that resolves to any
  public address, or a server that answered from a public address, does not
  count, so a public server cannot opt in through its own DNS records.
  This includes dual-stack hosts: an internal name with a private `A` record
  and a global `AAAA` record is treated as public.

Teredo addresses (`2001::/32`) and NAT64 local-use addresses outside
`64:ff9b:1::/96` never make a remote internal. ToolHive cannot tell which IPv4
address they stand for, so it refuses to dial them as private but does not
trust them as internal either.

**Internal identity providers need `--remote-auth-issuer`.** The exception
above covers discovery, registration and renewal, but not the token
exchange and refresh. Those requests may reach a private, loopback or
link-local token endpoint only when the operator named its host, through
`--remote-auth-issuer` (or the registry `oauth_config.issuer`) or
`--remote-auth-token-url`. An internal MCP server whose internal identity
provider is only auto-discovered therefore gets through discovery and the
browser login, then fails at the code exchange. Set `--remote-auth-issuer`
to that identity provider's issuer.

An internal remote that no longer counts as internal under the rules above (a
name with any public address, including a global `AAAA` record) needs one of
these workarounds:

- With `thv run`, set `--remote-auth-issuer` as above: the
  operator-configured issuer's metadata discovery and token exchange are not
  guarded. Dynamic client registration against an issuer on a private (not
  loopback) address still follows the remote's classification, so in that
  case also configure a pre-registered client with `--remote-auth-client-id`.
- With `thv proxy --remote-auth`, the issuer's metadata discovery follows the
  remote's classification, so `--remote-auth-issuer` does not help. Pin both
  `--remote-auth-authorize-url` and `--remote-auth-token-url` instead, with a
  pre-registered `--remote-auth-client-id`; no discovery runs then.
- With either command, use the remote's private IP address as the remote URL.

Secret renewal is also allowed to reach a private address when the operator
configured an issuer (`--remote-auth-issuer` or the registry
`oauth_config.issuer`) that is itself internal. The issuer named in discovered
metadata is never used for this decision. Renewal sends the registration
access token only to a `registration_client_uri` on the host of the
authorization server the session is bound to (or of the operator-configured
issuer). If the stored URI is on another host, renewal fails, and once the
secret has expired ToolHive starts a new login.

### HTTPS Enforcement
- OAuth endpoints must have a hostname and use HTTPS by default. HTTP is also accepted on loopback hosts for local development.
- An explicit development opt-out (such as `INSECURE_DISABLE_URL_VALIDATION=true`) skips endpoint validation so remote HTTP endpoints can be used in development. Callers that need structural checks, such as the JWT bearer and XAA token-endpoint validators, still apply them after the opt-out.
- Before ToolHive opens an authorization link or prints it for headless login, the link must be `http` or `https` with a hostname. This check does not depend on the opt-out.

### Trust in Discovered Endpoints and Client Secrets

The remote MCP server controls discovery: the `WWW-Authenticate` realm, the
`resource_metadata` URL, its `authorization_servers` list, and its own
well-known metadata. ToolHive therefore limits what that metadata can decide:

- **A client secret goes only to an operator-chosen token endpoint.** A
  static client secret (`--remote-auth-client-secret`,
  `--remote-auth-client-secret-file`, or the
  `TOOLHIVE_REMOTE_OAUTH_CLIENT_SECRET` environment variable of `thv proxy`)
  requires either an issuer or a token URL from the operator. Without one,
  `thv run` refuses to authenticate and `thv proxy` auto-detection refuses to
  start the OAuth flow, and the error names the flags and fields to set.
- **Pinned endpoints win.** `--remote-auth-authorize-url` and
  `--remote-auth-token-url` are used as given, even when only one is set,
  including during dynamic client registration. With one pinned, the other
  is discovered from the issuer's metadata and, if no scopes are configured
  or advertised, ToolHive requests `openid profile email` as it always has
  for that configuration. This applies to every client type. With only
  `--remote-auth-token-url` pinned, the authorization endpoint may still come
  from the remote server's metadata, but the secret, the authorization code,
  and the PKCE verifier are posted only to the pinned token endpoint, which
  may be on a different host from the issuer (as with Google).
- **Registry entries count as operator configuration.** The `issuer`,
  `authorize_url` and `token_url` of a registry entry's `oauth_config` are
  treated as pinned, exactly like the flags. A workload created from a
  registry entry therefore sends your static client secret to the token
  endpoint that entry names, directly or through its issuer. That is a trust decision about the registry,
  not about the remote server: whoever writes the entry already chooses the
  remote URL. Use registries you trust, or override the values with the
  flags.
- **Public clients are unchanged.** A client ID without a secret, dynamic
  client registration, or CIMD follow the discovered endpoints as before, so
  providers that split their endpoints across hosts, such as Google or AWS
  Cognito, keep working without extra configuration.

**Migrating a configuration that stops working:** if a workload has a client
ID and secret but no issuer, set the issuer of the authorization server the
client is registered with (`--remote-auth-issuer`, `oauth_config.issuer` in
the API), or pin its token endpoint (`--remote-auth-token-url`,
`oauth_config.token_url`). Flags cannot be added to an existing workload:
remove it with `thv rm` and run it again with the flag; API users can edit
the workload instead. For example, with a GitHub OAuth app:

```bash
thv run https://api.githubcopilot.com/mcp/ \
  --remote-auth-client-id <client-id> \
  --remote-auth-client-secret-file <file> \
  --remote-auth-token-url https://github.com/login/oauth/access_token
```

Pinning the token URL keeps the scopes advertised in the server's resource
metadata. With `--remote-auth-issuer` instead, ToolHive requests only the
scopes set with `--remote-auth-scopes`.

With `thv proxy`, use `--remote-auth` with `--remote-auth-issuer` (or both
endpoint URLs). Adding `--remote-auth-token-url` to the auto-detection command
also passes the check, but auto-detection can only discover the authorization
endpoint from a `realm` in the server's `WWW-Authenticate` header, not from
`resource_metadata`. A public client (client ID without a secret) needs no
change.

### PKCE by Default
- Automatically enabled for all OAuth flows
- Required for public clients (no client_secret)
- Provides protection against authorization code interception

### Authorization Server Mix-Up Defense (RFC 9207)

A remote MCP server picks the authorization server, and with a client ID metadata document ToolHive presents the same `client_id` and redirect URI to every one of them. A hostile server could therefore name itself as the authorization server, send the browser on to a different, genuine authorization server with ToolHive's own request, and receive that server's authorization code and PKCE verifier at its token endpoint. To prevent this, the OAuth callback checks the `iss` parameter (RFC 9207) of every authorization response, error responses included, before it acts on it.

Which issuer a response must name:

- **Endpoints discovered from metadata the remote MCP server pointed at.** The expected issuer is the metadata's `issuer` when that issuer is the URL the metadata was discovered at, so the document came from the issuer's own well-known location. When the metadata names another issuer, ToolHive fetches that issuer's own metadata, which must name the same issuer (RFC 8414 section 3.3), and expects the claimed issuer only if one of its documents (OpenID Connect or OAuth) lists exactly the same authorization and token endpoints. This is the case for servers that republish their authorization server's metadata on their own origin. Whether `iss` is required then follows the issuer's own metadata, not the copy. Otherwise, or if that fetch fails, the expected issuer is the URL the metadata was discovered at. The extra fetch follows the same HTTPS, redirect and private-address rules as the rest of discovery. At most five entries of the protected resource metadata's `authorization_servers` list are tried.
- **Metadata of a `--remote-auth-issuer` you configured.** The metadata's `issuer`, as published. No other server is contacted to check it.
- **Only one of `--remote-auth-authorize-url` and `--remote-auth-token-url` set.** The other endpoint is discovered from the metadata of the issuer (the configured issuer if one is set, otherwise the one the remote server names), fetched from that issuer and required to name it, and responses are checked against that issuer. `iss` is required when that metadata advertises support, unless the configured endpoint is the authorization endpoint, because it may front another server. The configured endpoint may be on another host than that issuer (for example a token endpoint on `oauth2.googleapis.com` next to the issuer `accounts.google.com`).
- **Both endpoints configured.** `iss` is compared only when an issuer is configured as well, and is never required. Otherwise it is not checked.

An issuer next to configured endpoints comes from `oauth_config.issuer` in the registry or the API: on `thv run` and `thv proxy`, `--remote-auth-issuer` cannot be combined with `--remote-auth-authorize-url` or `--remote-auth-token-url`.

The browser sign-in of `thv registry login` and `thv llm` checks `iss` the same way: responses must name the configured issuer, as its verified metadata names it, and `iss` is required when that metadata advertises support.

How the response is checked:

- If `iss` is present it must equal the expected issuer. Comparison is exact, except that an issuer with no path may differ by a trailing slash. Otherwise the sign-in fails, the code is not sent anywhere, the browser shows a generic error, and ToolHive logs a warning naming the expected issuer. The received value is not logged.
- If the metadata advertises `authorization_response_iss_parameter_supported: true`, in either the OpenID Connect or the OAuth document of the same issuer, a response without `iss` is refused too. With both endpoints configured, `iss` is never required.

Limits: the `iss` check only detects a mix-up when the authorization server sends `iss`. ToolHive cannot tell which server answered when a server omits it. Many widely used authorization servers do not send it, so for them this is a partial mitigation. Metadata that names another issuer whose own metadata cannot be fetched or lists different endpoints still works with a server that omits `iss`, but fails with one that sends it. The same applies to metadata that claims a genuine server's issuer and points at that server's real endpoints with extra request parameters (such as `resource`) in their query: it does not match the issuer's own metadata, so it is refused only when that server sends `iss`. Configure `--remote-auth-issuer` for servers you rely on.

### Token Handling
- Secure token storage in memory
- Automatic token refresh support
- Token passed via Authorization header to remote server

### Configurable Timeouts
- Authentication detection: 10 seconds default
- OAuth flow: 5 minutes default
- HTTP operations: 30 seconds default

## Configuration Options

### CLI Flags for Remote Authentication

```bash
# Automatic discovery (recommended)
thv run https://remote-mcp-server.com

# Manual OAuth configuration
thv run https://remote-mcp-server.com \
  --remote-auth-issuer https://auth.example.com \
  --remote-auth-client-id my-client-id \
  --remote-auth-client-secret my-secret \
  --remote-auth-scopes "openid,profile,mcp"

# Skip browser for headless environments
thv run https://remote-mcp-server.com \
  --remote-auth-skip-browser \
  --remote-auth-timeout 2m
```

With `--remote-auth-skip-browser`, detached `thv run` and `thv restart` print the login URL to standard error.
The command waits up to 30 seconds for the URL, or less if the authentication timeout is shorter.
If the workload starts without a login, nothing is printed. If no URL arrives, check the log path printed by the command. Pressing Ctrl-C during this wait leaves the workload running.

### Registry Configuration

Remote servers can be configured in the registry with OAuth settings:

```json
{
  "version": "1.0.0",
  "last_updated": "2025-01-12T00:00:00Z",
  "remote_servers": {
    "example-remote": {
      "url": "https://remote-mcp-server.com",
      "description": "Remote MCP server with OAuth authentication",
      "tier": "community",
      "status": "active",
      "transport": "sse",
      "tools": ["tool1", "tool2"],
      "tags": ["remote", "oauth"],
      "headers": [
        {
          "name": "X-API-Key",
          "description": "API key for authentication",
          "required": true,
          "secret": true
        }
      ],
      "oauth_config": {
        "issuer": "https://auth.example.com",
        "client_id": "optional-client-id",
        "scopes": ["openid", "profile", "mcp"],
        "callback_port": 8765,
        "use_pkce": true,
        "oauth_params": {
          "prompt": "consent"
        }
      }
    }
  }
}
```

The `oauth_config` section supports:
- `issuer`: OIDC issuer URL for discovery
- `authorize_url` & `token_url`: Manual OAuth endpoints (when not using OIDC). Either one can be set on its own; the other is then discovered. A client secret requires `issuer` or `token_url`
- `client_id`: Pre-configured client ID (optional, will use dynamic registration if not provided)
- `scopes`: OAuth scopes to request
- `callback_port`: Specific port for OAuth callback
- `use_pkce`: Enable PKCE (defaults to true)
- `oauth_params`: Additional OAuth parameters

## Implementation Details

### Key Components

1. **RemoteAuthHandler** ([`pkg/auth/remote/handler.go`](../pkg/auth/remote/handler.go))
   - Main entry point for remote authentication
   - Coordinates discovery and OAuth flow

2. **Discovery Package** ([`pkg/auth/discovery/`](../pkg/auth/discovery/))
   - WWW-Authenticate parsing
   - Resource metadata fetching
   - Authorization server validation

3. **OAuth Package** ([`pkg/auth/oauth/`](../pkg/auth/oauth/))
   - OIDC discovery
   - Dynamic client registration
   - OAuth flow execution with PKCE

### Error Handling

- Graceful fallback through discovery chain
- Clear error messages for debugging
- Retry logic for transient failures
- Timeout protection for all operations

## Compliance Summary

| Specification | Status | Implementation |
|--------------|--------|----------------|
| RFC 9728 (Protected Resource Metadata) | ✅ Fully Compliant | WWW-Authenticate + well-known URI fallback |
| MCP Well-Known URI Fallback | ✅ Compliant | Tries endpoint-specific and root-level URIs per spec |
| RFC 8414 (Authorization Server Metadata) | ✅ Compliant | Accepts authoritative issuer from well-known endpoints |
| RFC 7591 (Dynamic Client Registration) | ✅ Compliant | Automatic registration when needed |
| OAuth 2.1 PKCE | ✅ Compliant | Enabled by default |
| WWW-Authenticate Parsing | ✅ Compliant | Supports Bearer with realm/resource_metadata |
| Multiple Auth Servers | ✅ Compliant | Iterates and validates all servers |
| Resource Parameter (RFC 8707) | ✅ Compliant | Sent when set explicitly, via registry metadata, or derived from the remote URL with `--resource-url`; validated and normalized |
| Token Audience Validation | ⚠️ Partial | Server-side validation support ready |



## Future Enhancements

While ToolHive is highly compliant with the current MCP specification, potential improvements include:

1. **Token Audience Validation**: Enhanced client-side validation of token audience claims
2. **Refresh Token Rotation**: Implement automatic refresh token rotation for long-lived sessions
3. **Client Credential Caching**: Persist dynamically registered clients across sessions

## Conclusion

ToolHive's remote MCP server authentication implementation is comprehensive and standards-compliant, providing:

- Full support for the MCP authorization specification
- Automatic discovery and configuration
- Dynamic client registration for zero-configuration setup
- Strong security defaults with PKCE and HTTPS enforcement
- Flexible configuration for various deployment scenarios

The implementation correctly handles all specified authentication flows and provides a robust foundation for secure MCP server communication.