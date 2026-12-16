// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package cedar provides authorization utilities using Cedar policies.
package cedar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/golang-jwt/jwt/v5"

	"github.com/stacklok/toolhive/pkg/auth"
	authclaims "github.com/stacklok/toolhive/pkg/auth/claims"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	"github.com/stacklok/toolhive/pkg/syncutil"
)

// ConfigType is the configuration type identifier for Cedar authorization.
const ConfigType = "cedarv1"

func init() {
	// Register the Cedar authorizer factory with the authorizers registry.
	authorizers.Register(ConfigType, &Factory{})
}

// Config represents the complete authorization configuration file structure
// for Cedar authorization. This includes the common version/type fields plus
// the Cedar-specific "cedar" field. This maintains backwards compatibility
// with the v1.0 configuration schema.
type Config struct {
	Version string         `json:"version"`
	Type    string         `json:"type"`
	Options *ConfigOptions `json:"cedar"`
}

// ExtractConfig extracts the Cedar configuration from an authorizers.Config.
// This is useful for tests and other code that needs to inspect the Cedar configuration
// after it has been loaded into the generic Config structure.
// To access the Cedar-specific options (policies, entities), use the returned Config's Cedar field.
func ExtractConfig(authzConfig *authorizers.Config) (*Config, error) {
	if authzConfig == nil {
		return nil, fmt.Errorf("config is nil")
	}
	rawConfig := authzConfig.RawConfig()
	if len(rawConfig) == 0 {
		return nil, fmt.Errorf("config has no raw data")
	}

	var config Config
	if err := json.Unmarshal(rawConfig, &config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}
	if config.Options == nil {
		return nil, fmt.Errorf("cedar config is nil")
	}
	return &config, nil
}

// InjectUpstreamProvider returns a new authorizers.Config that is identical to
// src except that the Cedar options' PrimaryUpstreamProvider field is set to
// providerName. Any existing PrimaryUpstreamProvider value is overwritten; if
// the Cedar config file already contains a non-empty PrimaryUpstreamProvider
// that differs from providerName, the file value is silently replaced. This is
// intentional: the embedded auth server config is the authoritative source of
// the upstream provider name at runtime. This is used by the runner middleware
// when the embedded auth server is active to wire the upstream provider into
// Cedar evaluation.
//
// If src is not a Cedar config, providerName is empty, or src is nil, src is
// returned unchanged with a nil error. This makes the function safe to call
// unconditionally whenever the embedded auth server is active.
func InjectUpstreamProvider(src *authorizers.Config, providerName string) (*authorizers.Config, error) {
	if src == nil || providerName == "" {
		return src, nil
	}

	cedarCfg, err := ExtractConfig(src)
	if err != nil {
		// src is not a Cedar config (e.g. a future HTTP authorizer); treat as a
		// no-op so callers can apply this unconditionally without needing to
		// know the authorizer type ahead of time.
		slog.Debug("skipping upstream provider injection for non-Cedar config",
			"provider", providerName, "type", src.Type)
		return src, nil
	}

	cedarCfg.Options.PrimaryUpstreamProvider = providerName
	return authorizers.NewConfig(cedarCfg)
}

// Factory implements the authorizers.AuthorizerFactory interface for Cedar.
type Factory struct{}

// ConfigKey returns the JSON key for Cedar-specific configuration ("cedar").
func (*Factory) ConfigKey() string { return "cedar" }

// ValidateConfig validates the Cedar-specific configuration.
// It receives the full raw config and extracts the Cedar-specific portion.
func (*Factory) ValidateConfig(rawConfig json.RawMessage) error {
	var config Config
	if err := json.Unmarshal(rawConfig, &config); err != nil {
		return fmt.Errorf("failed to parse configuration: %w", err)
	}

	if config.Options == nil {
		return fmt.Errorf("cedar configuration is required (missing 'cedar' field)")
	}

	if len(config.Options.Policies) == 0 {
		return fmt.Errorf("at least one policy is required for Cedar authorization")
	}

	return nil
}

// CreateAuthorizer creates a Cedar Authorizer from the configuration.
// It receives the full raw config and extracts the Cedar-specific portion.
func (*Factory) CreateAuthorizer(rawConfig json.RawMessage, serverName string) (authorizers.Authorizer, error) {
	var config Config
	if err := json.Unmarshal(rawConfig, &config); err != nil {
		return nil, fmt.Errorf("failed to parse configuration: %w", err)
	}

	if config.Options == nil {
		return nil, fmt.Errorf("cedar configuration is required (missing 'cedar' field)")
	}

	return NewCedarAuthorizer(*config.Options, serverName)
}

// Common errors for Cedar authorization
var (
	ErrNoPolicies           = errors.New("no policies loaded")
	ErrInvalidPolicy        = errors.New("invalid policy")
	ErrUnauthorized         = errors.New("unauthorized")
	ErrMissingPrincipal     = errors.New("missing principal")
	ErrMissingAction        = errors.New("missing action")
	ErrMissingResource      = errors.New("missing resource")
	ErrFailedToLoadEntities = errors.New("failed to load entities")
)

// ClientIDContextKey is the key used to store client ID in the context.
type ClientIDContextKey struct{}

// claimPrefix namespaces every JWT claim in the Cedar context/principal
// attributes. claimSetPrefix namespaces the synthetic multi-valued-claim Sets.
// They are deliberately disjoint: because every JWT claim is emitted under
// claimPrefix, a token can never produce a claimSetPrefix key, so the synthetic
// Sets cannot be shadowed or spoofed by claim content.
const (
	claimPrefix    = "claim_"
	claimSetPrefix = "claimset_"
)

// claimSourceAttr is the principal attribute and context key naming which trust
// root asserted the claims this request was evaluated against. Policies read it
// to require upstream provenance, e.g.
//
//	when { principal.thv_claim_source == "upstream:github" }
//
// The name deliberately does not start with claimPrefix or claimSetPrefix: every
// JWT claim is emitted under claimPrefix, so a token cannot produce this key and
// cannot spoof its own provenance. It is written after preprocessClaims for the
// same reason.
const claimSourceAttr = "thv_claim_source"

// presentedClientIDAttr and presentedScopesAttr are principal attributes and
// context keys holding the client identity and granted scopes of the token the
// client PRESENTED — the one TokenValidator validated, Identity.Claims — on
// every path, whatever claimSourceAttr says. presentedClientIDAttr is that
// token's `client_id` as a Cedar String; presentedScopesAttr is its granted
// scopes as a Cedar Set of Strings (see presentedScopes for how `scope` and
// `scp` are read). Each is absent when the token does not carry it in a usable
// form, so a `principal has thv_client_id` guard fails as authored.
//
// They exist because the claim_* attributes cannot answer "which MCP client is
// calling" once a provider is pinned. Under primaryUpstreamProvider the claim_*
// attributes come from the pinned upstream's tokens, which never carry the
// ToolHive-issued token's `client_id` (session.New in
// pkg/authserver/server/session) or its `scp` claim, so a
// `forbid ... when { principal has claim_client_id && ... }` silently stops
// firing and lifts the restriction. Worse, on the JWT branch claim_client_id
// can be present with a different meaning: the upstream access token's own
// `client_id` is the auth server's registration at that upstream, not the MCP
// client. These attributes give policies one name that means the same thing on
// every path.
//
// Like claimSourceAttr, the names do not start with claimPrefix or
// claimSetPrefix and are written after preprocessClaims, so no claim in either
// the presented or an upstream token can produce or overwrite them; arguments
// are namespaced under "arg_", so they cannot collide in the context either.
//
// Trust caveat: the values are whatever the validated presented token asserts.
// Under the embedded auth server that is ToolHive's own token and `client_id`
// is the registered MCP client. On the default (unpinned) path the presented
// token may be a third-party IdP's, so `client_id` is that IdP's notion of the
// client, under that IdP's naming — some IdPs put it in `azp` or `cid`, in which
// case thv_client_id is absent.
const (
	presentedClientIDAttr = "thv_client_id"
	presentedScopesAttr   = "thv_scopes"
)

// Claim-source values. Each names the trust root behind the claims Cedar saw, so
// a policy can tell an upstream assertion from the request token's own word for
// it. The upstream case carries the provider name, since which upstream asserted
// a claim is exactly what a pinned deployment cares about.
//
// The three request-token values are not collapsed into one: they answer
// different questions. claimSourceRequest means no provenance was ever demanded.
// claimSourceNoUpstreamSession means one was demanded and the token affirmatively
// said it has none. claimSourceUpstreamOpaque means one was demanded, a
// credential exists, but it cannot be read and the provider has no stored
// id_token to read instead — a degradation that until now no policy could see.
// An opaque access token whose provider does have one is labelled
// claimSourceUpstreamPrefix + provider, since the upstream is then the trust root.
const (
	claimSourceRequest           = "request"
	claimSourceNoUpstreamSession = "request:no-upstream-session"
	claimSourceUpstreamOpaque    = "request:upstream-opaque"
	claimSourceUpstreamPrefix    = "upstream:"
)

// Authorizer authorizes MCP operations using Cedar policies.
type Authorizer struct {
	// Cedar policy set
	policySet *cedar.PolicySet
	// readSet holds only the policies that name Action::"read_tool" in their action
	// scope. It decides tool:read visibility (see authorizeToolRead).
	readSet *cedar.PolicySet
	// permitErrWarned holds the policy IDs whose call_tool permit error was already logged
	// at Warn. It is cleared by UpdatePolicies, so each error is logged once per policy set.
	permitErrWarned sync.Map
	// Cedar entities
	entities cedar.EntityMap
	// Entity factory for creating entities
	entityFactory *EntityFactory
	// Mutex for thread safety
	mu sync.RWMutex
	// primaryUpstreamProvider names the upstream IDP provider whose access token
	// is the primary source of JWT claims for Cedar evaluation, supplemented from
	// the same provider's id_token — or, when that access token is opaque, replaced
	// by it — as described in resolveClaims.
	// When empty, claims from the token on the original client request are used,
	// which may be a ToolHive-issued token or any other bearer token.
	primaryUpstreamProvider string
	// groupClaimName is the JWT claim key that contains group membership.
	// When empty, the well-known defaults are checked ("groups", "roles", etc.).
	groupClaimName string
	// roleClaimName is the JWT claim key that contains role membership.
	// When empty, no role extraction is performed (backward compatible).
	roleClaimName string
	// serverName is the identity of the MCP server this authorizer is scoped to.
	// Used by downstream enterprise features for server-scoped Cedar policies
	// (e.g. resource in MCP::"<server>"). When empty (standalone Cedar usage
	// with no enterprise controller), the authorizer behaves identically to
	// the unscoped case.
	serverName string
	// claimKeyLog rate-limits the diagnostic log of resolved JWT claim keys
	// so it emits at most once per 30 seconds instead of once per authorization check.
	claimKeyLog *syncutil.AtMost
	// supplementLog rate-limits the debug line that the upstream access token omitted
	// claims its id_token asserts. It is deliberately separate from claimKeyLog: a shared
	// timer would let whichever fires first suppress the other for the rest of
	// the window, hiding the claim-key dump on exactly the deployments that need it.
	supplementLog *syncutil.AtMost
	// missingIDTokenLog rate-limits the warning that the primary provider has no
	// usable stored id_token — meaning either that no claim can be supplemented
	// (JWT access token) or, when none is stored at all, that there is no upstream
	// claim source (opaque access token, where an unparsable id_token denies).
	// Separate from supplementLog because the two are mutually exclusive per
	// request and describe opposite conditions.
	missingIDTokenLog *syncutil.AtMost
	// noSessionLog rate-limits the warning that a request has no upstream session
	// and Cedar is using request-token claims instead. It is separate from
	// claimKeyLog so the warning does not suppress the claim-key diagnostic.
	noSessionLog *syncutil.AtMost
	// multiValuedClaims lists JWT claim names normalized to a canonical unpadded
	// space-delimited string, plus a companion Cedar Set, before Cedar evaluation.
	// See ConfigOptions.MultiValuedClaims.
	multiValuedClaims []string
}

// ConfigOptions represents the Cedar-specific authorization configuration options.
type ConfigOptions struct {
	// Policies is a list of Cedar policy strings
	Policies []string `json:"policies" yaml:"policies"`

	// EntitiesJSON is the JSON string representing Cedar entities
	EntitiesJSON string `json:"entities_json" yaml:"entities_json"`

	// PrimaryUpstreamProvider names the upstream IDP provider whose access
	// token is the primary source of JWT claims for Cedar evaluation.
	// When empty, claims from the original client-request token are used, whether
	// it is ToolHive-issued or another bearer token.
	// When set, a non-nil identity.UpstreamTokens map must contain a non-empty
	// token for this provider; otherwise authorization fails closed. The sole
	// exception is a nil map with identity.SessionlessGrant set by AdmissionPolicy.Identity
	// for a token signed by the embedded authorization server's in-process key and
	// minted for the configured audience; then request-token claims are used.
	//
	// Any claim that access token omits falls back to the SAME provider's id_token,
	// apart from those named in idTokenClaimsNeverSupplemented (token-describing
	// claims, the delegated grant such as `scope`/`scp`, and `sub`). Providers
	// routinely split what they assert across the two tokens, so this is what makes
	// `principal has claim_email` and `principal in THVGroup::"..."` mean "this
	// upstream asserted it" rather than "this upstream asserted it in one particular
	// token". Precedence is fill-only: a claim the access token asserts is never
	// overwritten or extended. See resolveClaims for the rationale and its limits.
	//
	// The sole nil-map exception uses only request-token claims because no upstream
	// provider credential exists, never as a substitute for another provider's
	// credentials.
	//
	// Separately from that exception: when the provider's access token is present
	// but opaque rather than JWT-shaped (Google's ya29.*, GitHub's gho_*), it has no
	// claims to read, so the same provider's id_token is the whole claim source —
	// its `sub` is the principal and its other claims pass the same deny-list, and
	// a stored id_token that does not parse fails closed. Only a provider with no
	// stored id_token at all (a pure OAuth 2.0 upstream) degrades to the request
	// token's claims, labelled claimSourceUpstreamOpaque.
	// That is a fallback, not an exception to the fail-closed rule above — the
	// credential is there, it just cannot be read. Outside those two labelled paths
	// the ToolHive-issued token the client presented is never a claim source, so a
	// group, role or scope claim on it grants nothing. See resolveClaims for the
	// full contract.
	PrimaryUpstreamProvider string `json:"primary_upstream_provider,omitempty" yaml:"primary_upstream_provider,omitempty"`

	// GroupClaimName is the JWT claim key that contains group membership for the
	// principal. When set, it takes priority over the well-known defaults
	// ("groups", "roles", "cognito:groups"). Use this for IDPs that place groups
	// under a URI-style claim (e.g. "https://example.com/groups" in Auth0/Okta).
	// When empty, only the well-known claim names are checked.
	GroupClaimName string `json:"group_claim_name,omitempty" yaml:"group_claim_name,omitempty"`

	// RoleClaimName is the JWT claim key that contains role membership for the
	// principal. When set, the claim is extracted separately from GroupClaimName
	// and both are mapped to the configured group entity type (default "THVGroup").
	// When empty, no role extraction is performed (backward compatible).
	RoleClaimName string `json:"role_claim_name,omitempty" yaml:"role_claim_name,omitempty"`

	// GroupEntityType is the Cedar entity type name used for Client parent UIDs
	// synthesised from JWT group/role claims. Defaults to "THVGroup" when empty,
	// preserving the original behaviour. Must be a valid Cedar identifier — namespaced
	// names (e.g. "Platform::Group") are not yet supported and are rejected at
	// construction. See issue #5072.
	GroupEntityType string `json:"group_entity_type,omitempty" yaml:"group_entity_type,omitempty"`

	// MultiValuedClaims lists JWT claim NAMES (bare, e.g. "scp" or "scope") whose
	// value is exposed to Cedar in two normalized forms, regardless of whether the
	// IdP emits the claim as a space-delimited string (Entra `scp`, Keycloak `scope`)
	// or a JSON array (Okta `scp`):
	//
	//  1. "claim_<name>" (both principal attribute and context) is a space-delimited
	//     string: an array is joined with single spaces; a string value is passed
	//     through VERBATIM — its spacing and order are preserved, not
	//     re-canonicalized. Use this with `like`/`==` string policies.
	//  2. "claimset_<name>" (bare key, both principal attribute and context) is a Cedar
	//     Set of the claim's elements. Use this with `.contains`/`.containsAll`/
	//     `.containsAny` for exact-element matching that cannot be fooled by a
	//     substring (e.g. "Mail.Read" will not match "Mail.ReadWrite"). The "claimset_"
	//     prefix is reserved and never collides with a JWT claim, since all JWT
	//     claims are surfaced under the "claim_" prefix.
	//
	// Only for claims whose ELEMENTS are space-free (OAuth scopes, per RFC 6749 §3.3).
	// Do NOT list group/role claims or any claim whose elements can contain spaces
	// (e.g. group display names) — element boundaries would become ambiguous.
	//
	// Backward compatibility: opt-in. When empty (default), "claim_<name>" is
	// byte-identical to today and no "claimset_<name>" key is added. Listing a claim
	// leaves OTHER claims untouched.
	//
	// Migration hazard: listing a claim that an IdP emits as an ARRAY changes its
	// "claim_<name>" form from a Cedar Set to a String. A pre-existing policy that
	// tested it with `like`/substring — which errored on the Set and so failed
	// closed (deny) — will then match against the joined string and can
	// substring-match (e.g. `context.claim_scp like "*Mail.Read*"` also matches
	// "Mail.ReadWrite"), an unintended grant. Audit existing `like` policies on a
	// claim before listing it, and prefer "claimset_<name>" with `.contains`/
	// `.containsAll`/`.containsAny` for exact-element membership.
	//
	// Note: this unifies claim SHAPE, not NAME — `scp` and `scope` remain distinct
	// claim names, so a policy still references one specific name.
	MultiValuedClaims []string `json:"multi_valued_claims,omitempty" yaml:"multi_valued_claims,omitempty"`
}

// validateGroupEntityType validates a GroupEntityType value. Empty string is
// valid — it means "use the default" and is resolved by NewEntityFactory.
// Non-empty values must:
//   - not contain Cedar's "::" namespace separator (out of scope per #5072), and
//   - parse cleanly as a Cedar identifier when used as an entity type in a
//     synthetic policy. We delegate the identifier-grammar check to cedar-go's
//     policy parser so that future grammar refinements in upstream cedar-go are
//     picked up automatically — this is the source of truth for Cedar identifier
//     validity. Hand-rolling the grammar (reserved words, ANYIDENT regex,
//     __cedar prefix) duplicates rules cedar-go already enforces.
func validateGroupEntityType(s string) error {
	if s == "" {
		return nil
	}

	// Check for namespace separator first: namespaced types are out of scope.
	// This must run before the cedar-go round-trip because the Cedar parser
	// accepts "Foo::Bar" as a valid namespaced type, but we reject it for
	// project-specific reasons.
	if strings.Contains(s, "::") {
		return fmt.Errorf("group_entity_type %q contains \"::\": namespaced entity types are not yet supported", s)
	}

	// Round-trip through cedar-go's policy parser. If the synthesized policy
	// text fails to parse, the type name violates Cedar's identifier grammar
	// (reserved word, invalid character, leading digit, etc.).
	synth := fmt.Sprintf(`permit(principal in %s::"x", action, resource);`, s)
	var p cedar.Policy
	if err := p.UnmarshalCedar([]byte(synth)); err != nil {
		return fmt.Errorf("group_entity_type %q is not a valid Cedar identifier: %w", s, err)
	}
	return nil
}

// NewCedarAuthorizer creates a new Cedar authorizer.
// serverName is a runtime-injected value (not user-authored config) that
// identifies which MCP server this authorizer is scoped to.
// If a second runtime-injected value is needed, bundle both into a
// RuntimeContext struct to keep the factory interface stable.
func NewCedarAuthorizer(options ConfigOptions, serverName string) (authorizers.Authorizer, error) {
	if err := validateGroupEntityType(options.GroupEntityType); err != nil {
		return nil, err
	}

	authorizer := &Authorizer{
		policySet:               cedar.NewPolicySet(),
		entities:                cedar.EntityMap{},
		entityFactory:           NewEntityFactory(cedar.EntityType(options.GroupEntityType)),
		primaryUpstreamProvider: options.PrimaryUpstreamProvider,
		groupClaimName:          options.GroupClaimName,
		roleClaimName:           options.RoleClaimName,
		serverName:              serverName,
		claimKeyLog:             syncutil.NewAtMost(30 * time.Second),
		supplementLog:           syncutil.NewAtMost(30 * time.Second),
		missingIDTokenLog:       syncutil.NewAtMost(30 * time.Second),
		noSessionLog:            syncutil.NewAtMost(30 * time.Second),
		multiValuedClaims:       options.MultiValuedClaims,
	}

	policySet, err := parsePolicySet(options.Policies)
	if err != nil {
		return nil, err
	}
	authorizer.policySet = policySet
	authorizer.readSet = readToolPolicySet(policySet)

	// Load entities if provided
	if options.EntitiesJSON != "" {
		if err := json.Unmarshal([]byte(options.EntitiesJSON), &authorizer.entities); err != nil {
			return nil, fmt.Errorf("failed to parse entities JSON: %w", err)
		}

		// Warn once if entities_json contains stale THVGroup entities while
		// GroupEntityType is configured to a different type. Cedar's `in` operator
		// compares entity UIDs by type name, so the pre-loaded THVGroup entities will
		// never match the synthesised parents and any policy referencing them will
		// silently deny every request.
		if options.GroupEntityType != "" && options.GroupEntityType != string(EntityTypeTHVGroup) {
			for uid := range authorizer.entities {
				if uid.Type == EntityTypeTHVGroup {
					slog.Warn("Cedar entities_json contains THVGroup entities but GroupEntityType is set to a different value; "+
						"synthesised group parents will not match these pre-loaded entities and policies that reference them will silently deny",
						"configured_group_entity_type", options.GroupEntityType,
						"stale_entity_uid", uid.String())
					break
				}
			}
		}
	}

	return authorizer, nil
}

// parsePolicySet parses and compiles a slice of single-statement Cedar policy
// entries into a PolicySet. Each entry is parsed via PolicyList.UnmarshalCedar
// rather than Policy.UnmarshalCedar because Policy.UnmarshalCedar stops at the
// first semicolon and ignores any trailing statements or tokens.
func parsePolicySet(policies []string) (*cedar.PolicySet, error) {
	if len(policies) == 0 {
		return nil, ErrNoPolicies
	}

	policySet := cedar.NewPolicySet()
	for i, policyStr := range policies {
		policy, err := parseSinglePolicy(policyStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse policy %d: %w", i, err)
		}

		policyID := cedar.PolicyID(fmt.Sprintf("policy%d", i))
		policySet.Add(policyID, policy)
	}
	return policySet, nil
}

func parseSinglePolicy(policyStr string) (*cedar.Policy, error) {
	var list cedar.PolicyList
	if err := list.UnmarshalCedar([]byte(policyStr)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
	}
	switch len(list) {
	case 0:
		return nil, fmt.Errorf("%w: policy entry contains no statements", ErrInvalidPolicy)
	case 1:
		return list[0], nil
	default:
		return nil, fmt.Errorf(
			"%w: policy entry contains %d statements, expected 1",
			ErrInvalidPolicy, len(list),
		)
	}
}

// UpdatePolicies updates the Cedar policies.
func (a *Authorizer) UpdatePolicies(policies []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	newPolicySet, err := parsePolicySet(policies)
	if err != nil {
		return err
	}

	a.policySet = newPolicySet
	a.readSet = readToolPolicySet(newPolicySet)
	a.permitErrWarned.Range(func(k, _ any) bool {
		a.permitErrWarned.Delete(k)
		return true
	})
	return nil
}

// UpdateEntities updates the Cedar entities.
func (a *Authorizer) UpdateEntities(entitiesJSON string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	var newEntities cedar.EntityMap
	if err := json.Unmarshal([]byte(entitiesJSON), &newEntities); err != nil {
		return fmt.Errorf("failed to parse entities JSON: %w", err)
	}

	a.entities = newEntities
	return nil
}

// AddEntity adds or updates an entity in the authorizer's entity store.
func (a *Authorizer) AddEntity(entity cedar.Entity) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.entities[entity.UID] = entity
}

// RemoveEntity removes an entity from the authorizer's entity store.
func (a *Authorizer) RemoveEntity(uid cedar.EntityUID) {
	a.mu.Lock()
	defer a.mu.Unlock()

	delete(a.entities, uid)
}

// GetEntity retrieves an entity from the authorizer's entity store.
func (a *Authorizer) GetEntity(uid cedar.EntityUID) (cedar.Entity, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	entity, found := a.entities[uid]
	return entity, found
}

// GetEntityFactory returns the entity factory associated with this authorizer.
func (a *Authorizer) GetEntityFactory() *EntityFactory {
	return a.entityFactory
}

// IsAuthorized checks if a request is authorized.
// This is the core authorization method that all other authorization methods use.
// It takes:
// - principal: The entity making the request (e.g., "Client::vscode_extension_123")
// - action: The operation being performed (e.g., "Action::call_tool")
// - resource: The object being accessed (e.g., "Tool::weather")
// - context: Additional information about the request
//
// Note: group-based Cedar policies (e.g. "principal in THVGroup::\"eng\"" with the
// default group entity type — see ConfigOptions.GroupEntityType) require that
// group parent entities are included in the entity map. See #4768 for the group
// parent wiring that will set these up via CreatePrincipalEntity.
// - entities: Optional Cedar entity map with attributes. It is merged with the
// configured entities: for a UID present in both, the parents are unioned and
// a configured attribute or tag wins over a request one with the same key.
func (a *Authorizer) IsAuthorized(
	principal, action, resource string,
	contextMap map[string]interface{},
	entities ...cedar.EntityMap,
) (bool, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	decision, diagnostic, err := a.evaluate(a.policySet, principal, action, resource, contextMap, entities...)
	if err != nil {
		return false, err
	}

	// Check if the Diagnostic contains any errors
	if len(diagnostic.Errors) > 0 {
		return false, fmt.Errorf("authorization error: %v", diagnostic.Errors)
	}
	return decision == cedar.Allow, nil
}

// evaluate runs one Cedar request against ps and returns the raw decision and
// diagnostic. The caller must hold a.mu (read or write). Errors reported by Cedar
// are returned in the diagnostic, not as an error, so callers decide how to treat them.
func (a *Authorizer) evaluate(
	ps *cedar.PolicySet,
	principal, action, resource string,
	contextMap map[string]interface{},
	entities ...cedar.EntityMap,
) (cedar.Decision, cedar.Diagnostic, error) {
	if principal == "" {
		return cedar.Deny, cedar.Diagnostic{}, ErrMissingPrincipal
	}

	if action == "" {
		return cedar.Deny, cedar.Diagnostic{}, ErrMissingAction
	}

	if resource == "" {
		return cedar.Deny, cedar.Diagnostic{}, ErrMissingResource
	}

	// Parse principal, action, and resource
	principalType, principalID, err := parseCedarEntityID(principal)
	if err != nil {
		return cedar.Deny, cedar.Diagnostic{}, err
	}

	actionType, actionID, err := parseCedarEntityID(action)
	if err != nil {
		return cedar.Deny, cedar.Diagnostic{}, err
	}

	resourceType, resourceID, err := parseCedarEntityID(resource)
	if err != nil {
		return cedar.Deny, cedar.Diagnostic{}, err
	}

	// Create context record
	contextRecord := convertMapToCedarRecord(contextMap)

	// Create Cedar request
	req := cedar.Request{
		Principal: cedar.NewEntityUID(cedar.EntityType(principalType), cedar.String(principalID)),
		Action:    cedar.NewEntityUID(cedar.EntityType(actionType), cedar.String(actionID)),
		Resource:  cedar.NewEntityUID(cedar.EntityType(resourceType), cedar.String(resourceID)),
		Context:   contextRecord,
	}

	// Use the provided entities if available, otherwise use the default entities.
	// Request entities are merged into the configured ones (see mergeEntities), so
	// an entity defined in entities_json keeps its attributes and parents when the
	// request builds an entity with the same UID.
	entityMap := a.entities
	if len(entities) > 0 && entities[0] != nil {
		entityMap = mergeEntities(a.entities, entities[0])
	}

	// Debug logging for authorization
	slog.Debug("cedar authorization check",
		"principal", req.Principal, "action", req.Action, "resource", req.Resource)
	slog.Debug("cedar context", "context", req.Context)

	decision, diagnostic := cedar.Authorize(ps, entityMap, req)

	// Log the decision
	slog.Debug("cedar decision", "decision", decision, "diagnostic", diagnostic)
	return decision, diagnostic, nil
}

// resolveClaims determines which JWT claims to use for Cedar policy evaluation,
// and returns alongside them the claim-source label naming the trust root that
// asserted them (see claimSourceAttr and the claimSource* values). Every path
// that returns claims returns a label, so a policy can always tell whether it is
// looking at an upstream assertion or the request token's own word.
//
// When primaryUpstreamProvider is empty (the default), the claims of the token on
// the original client request are used as-is. That may be a ToolHive-issued token
// or any other bearer token.
//
// When primaryUpstreamProvider is set (the embedded auth server path), the claim
// source is that provider's upstream credentials — and only that provider's. Its
// access token is primary; every claim the access token does not carry falls back
// to the same provider's id_token, apart from the narrow set named in
// idTokenClaimsNeverSupplemented. Providers routinely split what they assert
// across the two tokens, and reading only the access token was a deny-all trap
// twice over: for `email`, asserted in the id_token only by many OIDC providers
// (#5916), and for group membership, likewise asserted in the id_token only where
// groups are a profile-scope claim (#6049).
//
// Both tokens belong to the same upstream provider and session: the auth
// middleware splits a single credential bundle into Identity.UpstreamTokens and
// Identity.UpstreamIDTokens (see TokenValidator.Middleware in pkg/auth/token.go),
// so a given key denotes the same provider and session in both maps. That is what
// makes a supplemented claim carry the same provenance as one read from the access
// token: `principal has claim_email` means "this upstream asserted an email". (The
// two maps' key SETS may differ — a provider can have an access token but no
// id_token, which is why the fallback is conditional. That is not a case of one key
// meaning two different identities.)
//
// The sole exception is a session-less grant proven by
// Identity.SessionlessGrant. AdmissionPolicy.Identity sets that internal
// runtime fact only for a token signed with the embedded authorization server's
// in-process key for the configured issuer and audience. Any non-nil map
// without a non-empty token for the configured provider, including an empty
// map or a map for another provider, remains an error so request claims never
// substitute for a missing provider's credentials.
//
// The ToolHive-issued token the client presented is otherwise deliberately NOT a
// claim source here, even though it mirrors a name/email — in a multi-upstream chain
// those belong to the first configured upstream, which need not be the pinned
// provider, so using them could attribute one IdP's email to another. The one
// other exception is the last-resort opaque case below. (AuthorizeWithJWTClaims
// does read that token's `client_id` and scopes, but only into the separately
// named presentedClientIDAttr and presentedScopesAttr, never as claim_*.)
//
// # Opaque access tokens
//
// When the pinned provider's access token is opaque rather than JWT-shaped
// (Google's ya29.*, GitHub's gho_*) it carries no claims to read, so the same
// provider's id_token is the whole claim source (claimsForOpaqueUpstreamToken):
// its `sub` is the Cedar principal and its other claims pass the same deny-list
// as the supplement below, labelled claimSourceUpstreamPrefix + provider. This
// keeps the principal on the upstream subject and every claim attributed to the
// pinned provider, which the two branches used to disagree about (#6048).
//
// A deliberate trade-off: the claims only the ToolHive-issued token carries are no
// longer visible to policies on this path. Those are `client_id` (session.New in
// pkg/authserver/server/session), the OAuth2 provider's `scp` (the granted scopes) and its
// `iss`/`aud`/`exp`/`iat`/`jti`, and — when the subject-identifier audience
// opt-in applies (applySubjectIdentifier in pkg/authserver/server/handlers) —
// `sub_id` and `https://toolhive.dev/upstream_subject`. (`tsid` never reached
// Cedar: AdmissionPolicy.Identity strips it. `authorization_details` appears only on
// token-exchange and ID-JAG grants, which carry no token session and so never take
// this path.) That matches the JWT branch, which never had those either: neither
// upstream token carries this auth server's client_id, and any `client_id` an
// upstream access token asserts is the auth server's own registration at that
// upstream, not the calling MCP client.
//
// The loss does NOT uniformly fail toward deny. A permit gated on one of those
// claims stops matching, which denies. But a forbid gated on one — `forbid ...
// when { principal has claim_client_id && principal.claim_client_id == "x" }` —
// or a `forbid(principal == Client::"<internal-user-id>", ...)` stops firing, so
// a request that used to be denied can now be permitted. Pinned by
// TestAuthorizeWithJWTClaims_OpaqueIDTokenPathDropsRequestOnlyClaims. The
// migration path is presentedClientIDAttr and presentedScopesAttr
// (thv_client_id, thv_scopes), which carry the presented token's client and
// scopes on every path, this one included; rewrite such a forbid against them.
//
// A stored id_token that does not parse denies, just as a JWT-shaped access token
// that does not parse does, since falling back would change the principal.
//
// A pinned provider whose access token is opaque AND that has no stored id_token
// has no upstream claim source at all. That is a pure OAuth 2.0 upstream
// (pkg/authserver/upstream/oauth2.go) never asked for `openid`, whose identity is
// resolved from a userinfo endpoint and never lands in an id_token; an OIDC
// upstream always has one. For that configuration ALONE the request token's
// claims are used, labelled claimSourceUpstreamOpaque, exactly as before #6048 —
// so the Cedar principal is ToolHive's internal user ID and the profile claims
// are the auth server's mirror of the FIRST configured upstream. Failing closed
// instead would deny every request on those deployments with nothing an operator
// could configure to recover, which is the deny-all trap #5916 was; the weaker
// attribution is the lesser harm, and a rate-limited WARN names the provider.
// This leaves #6048's own multi-upstream example unresolved: with
// upstreamProviders [okta, github] and github pinned as a `type: oauth2`
// upstream, the mirrored name/email are okta's and the principal is the internal
// user ID. Fixing that needs the upstream subject projected onto Identity (#6053).
//
// # Why the supplement is a deny-list, and why group and role claims are admitted
//
// The id_token may supply any claim except those in idTokenClaimsNeverSupplemented,
// so `groups` and `roles` are admitted and `scope` is not.
//
// For facts about the user (email, name, tenant, object ID) the two tokens agree,
// but group and role claims are not facts about the user alone: every major IdP
// computes them per client or per audience. Entra builds the access token from the
// resource API's registration and the id_token from the client's
// (groupMembershipClaims, app roles and optional claims are all per registration);
// Okta configures group claims per token type, authorization server and app; Auth0
// Actions set each token's claims separately; Keycloak resolves
// realm_access/resource_access through the requesting client's role scope
// mappings. So a group or role claim filled from the id_token is the answer for
// ToolHive's own client registration, not the resource API's. That is the model:
// when the access token carries no group or role claim, ToolHive's client
// registration at the IdP is authoritative for them, and group filters, app roles
// and client scopes are configured there. groupClaimsToWithhold keeps the two
// registrations' answers from being combined in one decision.
//
// Three further points:
//
//   - Provenance does not distinguish the two tokens. They are projections of one
//     credential bundle from one authentication event at one provider (see above),
//     so `groups` read from the id_token is asserted by exactly the same IdP as
//     `groups` read from the access token. The objection that ruled this out in
//     #5916 was that claims must not come from the ToolHive-ISSUED token; that
//     still holds and is still enforced — the issued token is not read here at all.
//   - An allow-list cannot express the requirement, so it is not merely narrower,
//     it is wrong. The claim carrying group membership is named by the deployment,
//     not by ToolHive: GroupClaimName and RoleClaimName are user-configured, and
//     Auth0/Okta put it under URI-style names such as
//     "https://example.com/groups". No fixed list can enumerate names ToolHive
//     does not choose, and every name missing from one denies silently — the
//     defect shape of both #5916 and #6049. The rule instead names the claims
//     that must NEVER be read (idTokenClaimsNeverSupplemented) and
//     admits the rest.
//   - The deny-list is not empty because some claims describe a token or the
//     authority it carries rather than the user; idTokenClaimsNeverSupplemented
//     explains each entry, including why a scope is not symmetric between the
//     tokens.
//
// # Precedence is fill-only, deliberately not union
//
// A claim the access token asserts is used verbatim and is never overwritten or
// extended, set-valued claims included. So a provider asserting a PARTIAL `groups`
// list in its access token and the full list in its id_token keeps the partial
// one. That is intentional: per-application claim filtering (Okta group filters,
// Entra group-claim configuration) is applied when the token is minted for a
// given audience, so the access token's list is the provider's answer to "which
// of this user's groups are relevant to this resource server". Unioning in the
// id_token's list — minted for ToolHive's own auth-server client — would restore
// groups the provider chose to withhold from this audience. A deployment wanting
// the fuller list should have the upstream assert it in the access token.
//
// Fill-only does not contradict or extend a claim the access token asserts,
// but it does supply one the access token leaves out, and that has three
// consequences:
//
//   - Group and role claims are filled as a unit (groupClaimsToWithhold): if
//     the access token asserts any claim group extraction reads, the id_token
//     fills none of them. Per-claim filling would let one decision combine the
//     access token's `groups` with the id_token's `roles`, and a filled default
//     name could win the first-match default loop over the one the access
//     token asserted.
//   - When a per-audience filter matches none of the user's groups, providers
//     typically omit the claim rather than emit an empty list, and the client
//     registration's list is then filled in. A deployment relying on such a
//     filter to withhold group membership from this resource server should apply
//     the same filter to ToolHive's client registration, have the upstream emit
//     an empty claim, or keep groups out of the id_token.
//   - App roles follow the same rule. In Entra ID, `roles` lists the user's
//     assignments on the app the token was minted for: the resource API in the
//     access token, ToolHive's auth-server client in the id_token. Entra omits
//     `roles` when the user has none on the resource, so with no group or role
//     claim in the access token the client app's roles are filled in. Assign app
//     roles on the client registration with that in mind, or use one
//     registration for both.
//
// A claim absent from both tokens stays absent, so `has`-guarded policies still
// fail closed.
//
// # Freshness
//
// The id_token is used without checking `exp`, deliberately: it is read as a
// record of what the upstream asserted at login, not presented as a
// credential, and rejecting it once expired would flip a policy from permit to
// deny mid-session. See Identity.UpstreamIDTokens for that contract and its two
// consumers.
//
// Group claims filled from the id_token are therefore only as fresh as the stored
// id_token. An expired one triggers an upstream refresh even while the access
// token is valid (upstreamtoken.InProcessService), and Entra, Okta, Auth0 and
// Keycloak return a new id_token on refresh when `openid` was requested, so for
// them the filled groups track the provider at about the id_token's lifetime.
// A provider that does not rotate the id_token on refresh, or a refresh that
// fails, leaves the old one in place, and its groups keep granting for as long
// as the session is kept alive: RefreshTokenLifespan is renewed on every
// refresh, so it bounds only idle sessions. Enforcing `exp` is not the remedy —
// it would flip permit to deny mid-session for every user rather than only the
// revoked one.
//
// Revoking a user's last group interacts with this. Keycloak (and apparently
// Entra) omit `groups` when the user has none instead of sending an empty list,
// so the refreshed access token then carries no group claim and the id_token is
// consulted. Both providers return a new id_token on that same refresh, and it
// omits `groups` too, so nothing stale is filled. A stale list survives only
// where such a provider does not rotate the id_token or the refresh fails;
// keeping groups out of the id_token closes that case. Microsoft also advises
// against relying on an id_token returned by a refresh for authorization, so on
// Entra prefer group and role claims in the access token, configured on the
// resource API's registration.
func (a *Authorizer) resolveClaims(identity *auth.Identity) (jwt.MapClaims, string, error) {
	requestClaims := jwt.MapClaims(identity.Claims)

	if a.primaryUpstreamProvider == "" {
		// Default path: use claims from the original client request's token.
		a.logClaimKeys(claimSourceRequest, requestClaims)
		return requestClaims, claimSourceRequest, nil
	}

	// Embedded auth server path: the upstream IDP token is the primary claim source.
	if identity.UpstreamTokens == nil && identity.SessionlessGrant {
		// SessionlessGrant proves this token was minted without an upstream login,
		// so no upstream credential can exist for it. Evaluate its own claims.
		a.noSessionLog.Do(func() {
			slog.Info("token minted without an upstream session; using request-token claims for Cedar evaluation",
				"provider", a.primaryUpstreamProvider)
		})
		a.logClaimKeys(claimSourceNoUpstreamSession, requestClaims)
		return requestClaims, claimSourceNoUpstreamSession, nil
	}

	if identity.UpstreamTokens == nil {
		// Nil without the validator-established fact: this identity was never
		// enriched with upstream credentials, and nothing authorizes a fallback.
		// It may be anonymous, local, or validated for another issuer.
		return nil, "", fmt.Errorf("no upstream credentials for provider %q and no session-less grant provenance",
			a.primaryUpstreamProvider)
	}

	upstreamToken, tokenFound := identity.UpstreamTokens[a.primaryUpstreamProvider]
	if !tokenFound || upstreamToken == "" {
		// A session exists but lacks credentials for the configured provider.
		// Do not substitute request claims for another provider's credentials.
		return nil, "", fmt.Errorf("upstream token for provider %q not found in identity",
			a.primaryUpstreamProvider)
	}

	upstreamClaims, err := parseUpstreamJWTClaims(upstreamToken)
	if err != nil {
		// Distinguish "not JWT-shaped" (opaque OAuth 2.0 access token —
		// Google's ya29.*, GitHub's gho_*, etc.) from "JWT-shaped but
		// malformed/tampered" (a JWT with three segments that fails to
		// parse). Only the former reads another claim source (the
		// provider's id_token, else the request token); preserve the deny
		// for the latter so a tampered upstream JWT cannot bypass policy.
		if !looksLikeJWT(upstreamToken) {
			return a.claimsForOpaqueUpstreamToken(identity, requestClaims)
		}
		return nil, "", fmt.Errorf("failed to parse upstream token for provider %q: %w",
			a.primaryUpstreamProvider, err)
	}

	merged := a.supplementFromIDToken(identity, upstreamClaims)
	source := claimSourceUpstreamPrefix + a.primaryUpstreamProvider
	a.logClaimKeys(source, merged)
	return merged, source, nil
}

// claimsForOpaqueUpstreamToken returns the claim set to evaluate, and its
// claim-source label, when the pinned provider's access token is opaque and so
// carries no claims of its own.
//
// The same provider's id_token is then the whole claim source. Its claims pass
// through mergeIDTokenClaims over an empty access-token claim set — the same
// deny-list the JWT branch's supplement applies, so both branches admit the same
// claim names, and with no access-token claims groupClaimsToWithhold has nothing
// to withhold. `sub` is then copied in explicitly: idTokenClaimsNeverSupplemented
// names it because it must never supplement an access token's `sub`, and here
// there is none to override — the id_token is the only claim source, for the
// same provider and session.
//
// `exp` is not checked, as elsewhere in this file — see Identity.UpstreamIDTokens.
//
// A stored id_token that does not parse is an error, so the request is denied.
// Falling back would silently switch the principal to ToolHive's internal user
// ID, so a `forbid(principal == Client::"<upstream-subject>", ...)` would stop
// matching and a broad permit would apply — the same reason resolveClaims denies
// a JWT-shaped access token that does not parse. Only a provider with no stored
// id_token at all falls back to requestClaims; resolveClaims explains why.
//
// What the id_token is trusted for: an OIDC upstream verified it at login
// (upstream/oidc.go). A pure OAuth 2.0 upstream stores whatever id_token the token
// response carried (convertOAuth2Token in pkg/authserver/upstream/oauth2.go)
// without checking its signature, `iss`, `aud` or nonce, and its `sub` is never
// compared with the subject resolved from userinfo. It arrived on the same TLS
// token-endpoint response as the access token, so it is trusted exactly as far as
// the unverified claims of a JWT access token already are on the JWT branch
// (parseUpstreamJWTClaims); an operator who wants a verified id_token configures
// the provider as an OIDC upstream. Cross-checking `sub` against the session's
// recorded upstream subject needs that subject on Identity (#6053).
func (a *Authorizer) claimsForOpaqueUpstreamToken(
	identity *auth.Identity, requestClaims jwt.MapClaims,
) (jwt.MapClaims, string, error) {
	idToken := identity.UpstreamIDTokens[a.primaryUpstreamProvider] // nil map safe in Go
	if idToken == "" {
		// Shares missingIDTokenLog with supplementFromIDToken: both report that the
		// provider has no stored id_token, and a request takes only one of the two
		// paths, so neither starves the other.
		a.missingIDTokenLog.Do(func() {
			slog.Warn("no upstream ID token stored for provider with an opaque access token; "+
				"falling back to the claims of the ToolHive-issued token, so the Cedar principal is "+
				"ToolHive's internal user ID rather than the upstream subject",
				"provider", a.primaryUpstreamProvider)
		})
		a.logClaimKeys(claimSourceUpstreamOpaque, requestClaims)
		return requestClaims, claimSourceUpstreamOpaque, nil
	}

	idTokenClaims, err := parseUpstreamJWTClaims(idToken)
	if err != nil {
		return nil, "", fmt.Errorf("failed to parse upstream ID token for provider %q: %w",
			a.primaryUpstreamProvider, err)
	}

	claims, _ := mergeIDTokenClaims(jwt.MapClaims{}, idTokenClaims, nil)
	// An id_token without `sub` violates OIDC Core 1.0 §2, and leaving the key
	// absent makes AuthorizeWithJWTClaims fail closed with ErrMissingPrincipal
	// rather than pick a principal from the ToolHive-issued token.
	if sub, ok := idTokenClaims["sub"]; ok {
		claims["sub"] = sub
	}

	source := claimSourceUpstreamPrefix + a.primaryUpstreamProvider
	a.logClaimKeys(source, claims)
	return claims, source, nil
}

// supplementFromIDToken returns upstreamClaims with the claims it lacks filled in
// from the primary provider's stored id_token, logging what it did.
// idTokenClaimsNeverSupplemented is withheld. upstreamClaims is not mutated.
//
// A provider with no stored id_token (an OAuth 2.0 upstream that was never asked
// for `openid`, so nothing was captured at login) yields no supplement: the claims
// stay absent and `has`-guarded policies deny. OIDC upstreams always have one —
// the provider rejects a login without it (upstream/oidc.go) and a refresh that
// omits a rotated id_token carries the original forward (upstreamtoken/service.go),
// so it does not vanish mid-session.
func (a *Authorizer) supplementFromIDToken(identity *auth.Identity, upstreamClaims jwt.MapClaims) jwt.MapClaims {
	idToken := identity.UpstreamIDTokens[a.primaryUpstreamProvider] // nil map safe in Go
	if idToken == "" {
		a.missingIDTokenLog.Do(func() {
			slog.Warn("no upstream ID token stored for provider; policies referencing claims "+
				"the access token omits will deny",
				"provider", a.primaryUpstreamProvider)
		})
		return upstreamClaims
	}

	idTokenClaims, err := parseUpstreamJWTClaims(idToken)
	if err != nil {
		// Do not fail the request: the access token parsed, so policies that only
		// reference its claims must keep working. An unparsable id_token means no
		// supplement, which denies exactly the policies that needed it.
		a.missingIDTokenLog.Do(func() {
			slog.Warn("upstream ID token for provider is not a parsable JWT; not supplementing claims from it",
				"provider", a.primaryUpstreamProvider,
				"error", err)
		})
		return upstreamClaims
	}

	merged, filled := mergeIDTokenClaims(upstreamClaims, idTokenClaims,
		a.groupClaimsToWithhold(upstreamClaims))
	if len(filled) > 0 {
		// DEBUG because filling from the id_token is the designed path, and
		// nearly every OIDC id_token carries profile claims the access token omits.
		// Rate-limited on its own timer, not claimKeyLog: sharing one would let
		// this line consume the window and permanently starve the claim-key dump
		// in resolveClaims, which is what you want when debugging a denying policy.
		//
		// Claim keys only — never claim values, which hold user PII (and, for a
		// group claim, the user's organizational placement).
		a.supplementLog.Do(func() {
			slog.Debug("upstream access token omits claims the upstream ID token asserts; using the "+
				"ID token's values for Cedar evaluation",
				"provider", a.primaryUpstreamProvider,
				"claims", filled)
		})
	}
	return merged
}

// groupClaimsToWithhold returns the claim names the id_token must not fill for
// this access token: every claim group extraction reads, or none of them.
//
// Group and role claims come from one token as a unit. When the access token
// asserts any claim group extraction would use (GroupClaimName, RoleClaimName or
// one of defaultGroupClaimNames, holding a recognized array — the same test
// extractGroups applies), none of them is filled from the id_token. Filling
// them per claim would let one decision combine the resource API's answer with
// ToolHive's client registration's: the access token's `groups` with the
// id_token's `roles`, or, with GroupClaimName set, the id_token's list replacing
// the access token's `roles` as the group set. It would also let a filled default
// name win the first-match default loop and hide the claim the access token
// asserted. When the access token asserts none of them, the id_token supplies
// them all, which is the #6049 case.
//
// A null or scalar value is skipped by extraction, so it does not count as an
// assertion. For a dot-separated name such as "realm_access.roles", the
// top-level container is withheld too, since that is the key a fill would
// supply. A withheld name is also absent as a claim_<name> attribute.
func (a *Authorizer) groupClaimsToWithhold(accessTokenClaims jwt.MapClaims) []string {
	names := a.groupClaimNames()
	asserted := slices.ContainsFunc(names, func(name string) bool {
		v := resolveNestedClaim(accessTokenClaims, name)
		if v == nil {
			return false
		}
		groups, recognized := authclaims.DecodeStringArrayLenient(v)
		return recognized && groups != nil
	})
	if !asserted {
		return nil
	}
	withheld := slices.Clone(names)
	for _, name := range names {
		if head, _, nested := strings.Cut(name, "."); nested {
			withheld = append(withheld, head)
		}
	}
	return withheld
}

// groupClaimNames returns every claim name group extraction reads: the
// configured GroupClaimName and RoleClaimName, then defaultGroupClaimNames.
func (a *Authorizer) groupClaimNames() []string {
	names := make([]string, 0, len(defaultGroupClaimNames)+2)
	for _, name := range []string{a.groupClaimName, a.roleClaimName} {
		if name != "" {
			names = append(names, name)
		}
	}
	return append(names, defaultGroupClaimNames...)
}

// idTokenClaimsNeverSupplemented names the claims that are never read out of the
// primary provider's id_token, whatever the access token does or does not carry.
// Everything else that id_token asserts is admitted — resolveClaims explains why
// the rule is a deny-list rather than an allow-list, and why that admits
// group/role claims. These are wire names fixed by the RFCs, OIDC Core 1.0 and
// the providers that emit them, not names ToolHive chooses, so they are spelled
// literally here rather than borrowed from an authorization-server constant:
// anchoring them to a ToolHive constant would let renaming it silently change
// which claim Cedar reads out of a third party's token. Because the list is a
// deny-list, a token-describing claim missing from it is filled silently, so it
// covers the provider-specific ones Entra ID, Okta, Auth0 and Keycloak emit, not
// only the standardized names.
//
// Exactly three categories belong here, and the list is meant to stay closed:
//
//   - Claims describing the id_token itself, or the request that minted it, rather
//     than the user or their login. Their subject is a token whose audience is
//     ToolHive's own auth-server client, so filling one would answer a policy's
//     question about the presented access token with a fact about a different
//     token. `aud` and `exp` are the sharp cases — a gate on the resource-server
//     audience, or on token lifetime, would silently read the id_token's — and
//     `client_id`/`azp` the subtle ones, since they would report ToolHive's own
//     client rather than the one that made the request. Token-type and
//     token-binding claims belong here for the same reason.
//   - The delegated grant. `scope` and `scp` are the one place where the
//     deny-list is doing real work rather than avoiding confusion, so the
//     distinction from a group claim matters. A group claim is the provider's
//     answer about the USER for one client registration, and resolveClaims
//     explains when ToolHive's registration is the one that answers. A scope is
//     the AUTHORITY THIS TOKEN CARRIES, and the only token whose authority is at
//     issue is the access token that was presented. Providers do not emit
//     `scope` in an id_token per spec, but where one appears it can reflect what
//     was REQUESTED rather than what was granted — and requested-minus-granted
//     is routine, not theoretical, since granular/incremental consent lets a
//     user approve a subset of the scopes the client asked for. Supplementing it
//     would then match a `claimset_scp.containsAny(...)` gate on authority the
//     access token does not actually carry. Never infer authority from a token
//     that is not the one bearing it. Unlike a group claim name, these two are
//     standardized names (RFC 8693/9068 `scope`, Entra `scp`), so excluding them
//     by name is an effective control rather than a cosmetic one — the reason an
//     allow-list had to go for groups does not transfer here. RFC 8693's
//     `act`/`may_act` and RFC 9396's `authorization_details` are excluded on the
//     same grounds: they describe delegation or authority a token carries.
//   - `sub`, because it becomes the Cedar principal entity ID rather than an
//     attribute, and Cedar has no `has`-style guard in the principal position. An
//     access token without `sub` violates RFC 9068; failing closed with
//     ErrMissingPrincipal beats silently choosing a principal. Pinned by
//     TestAuthorizeWithJWTClaims_PrincipalStaysUpstreamSourced. An opaque access
//     token is a different case, not an exception: it asserts nothing, so there
//     is no access-token `sub` to override, and claimsForOpaqueUpstreamToken
//     takes `sub` from the id_token as the subject of the only claim source.
//
// Claims describing the LOGIN rather than the token — `auth_time`, `acr`, `amr` —
// are deliberately absent: both tokens come out of one authentication event, so
// the id_token's values describe the same login the access token's would, and none
// of them asserts an authority the way a scope does.
var idTokenClaimsNeverSupplemented = map[string]struct{}{
	// RFC 7519 §4.1 registered claims.
	"iss": {}, "aud": {}, "exp": {}, "nbf": {}, "iat": {}, "jti": {},
	// OIDC Core 1.0 §2 and §3.3.2.11 id_token claims, plus RFC 9068 §2.2's
	// `client_id` and OIDC front/back-channel logout's `sid`.
	"nonce": {}, "at_hash": {}, "c_hash": {}, "s_hash": {}, "azp": {},
	"sid": {}, "client_id": {},
	// Token-type, token-version and token-binding claims: JWT `typ`, Cognito
	// `token_use`, Entra `uti`/`rh`/`idtyp`, Entra and Okta `ver`, and RFC 7800
	// `cnf`.
	"typ": {}, "token_use": {}, "uti": {}, "rh": {}, "idtyp": {}, "ver": {}, "cnf": {},
	// The requesting client and how it authenticated, relatives of `azp` and
	// `client_id`: Entra v1 `appid`/`appidacr` and v2 `azpacr`, Okta `cid`, Auth0
	// `gty`, and Keycloak `allowed-origins` (client configuration).
	"appid": {}, "appidacr": {}, "azpacr": {}, "cid": {}, "gty": {}, "allowed-origins": {},
	// Session and capability claims about the token: Keycloak `session_state` (the
	// same value as `sid`), and Entra `xms_cc`/`acrs`, whose presence the
	// resource server controls.
	"session_state": {}, "xms_cc": {}, "acrs": {},
	// The delegated grant: RFC 8693/9068 `scope`, Entra `scp`, RFC 8693
	// `act`/`may_act`, and RFC 9396 `authorization_details`, which has the same
	// requested-versus-granted problem as `scope`.
	"scope": {}, "scp": {}, "act": {}, "may_act": {}, "authorization_details": {},
	// The Cedar principal, not an attribute.
	"sub": {},
}

// mergeIDTokenClaims returns a fresh claim set holding every access-token
// claim plus, for each id_token claim that the access token does not carry and that
// is in neither idTokenClaimsNeverSupplemented nor withheld, the id_token's value.
// It also returns the sorted list of names actually supplied by the id_token, for
// logging. withheld carries per-request exclusions (groupClaimsToWithhold).
//
// Precedence is fill-only: an access-token claim is never overwritten or extended,
// so a claim the access token does assert can neither be shadowed nor unioned with
// the id_token's value. Absent claims are never fabricated either: a name missing
// from both tokens is missing from the result, which keeps `has`-guarded policies
// failing closed. See resolveClaims for the rationale and its limits.
//
// Neither input is mutated and the result aliases neither, so the caller may hand
// it to code that adds synthetic keys.
func mergeIDTokenClaims(
	accessTokenClaims, idTokenClaims jwt.MapClaims, withheld []string,
) (merged jwt.MapClaims, filled []string) {
	merged = make(jwt.MapClaims, len(accessTokenClaims)+len(idTokenClaims))
	for k, v := range accessTokenClaims {
		merged[k] = v
	}

	for name, v := range idTokenClaims {
		if _, never := idTokenClaimsNeverSupplemented[name]; never || slices.Contains(withheld, name) {
			continue
		}
		if _, ok := merged[name]; ok {
			// The access token asserted this claim; it always wins.
			continue
		}
		merged[name] = v
		filled = append(filled, name)
	}

	// Sorted for a canonical, easily-greppable log line and a deterministic
	// return value: the loop above walks a map, so iteration order is random.
	slices.Sort(filled)
	return merged, filled
}

// looksLikeJWT returns true when the token has the three-segment shape of a
// JOSE-compact-serialized JWT (`header.payload.signature`). It does not
// validate the contents; the parser handles that.
func looksLikeJWT(tokenStr string) bool {
	return strings.Count(tokenStr, ".") == 2
}

// logClaimKeys emits a rate-limited DEBUG log listing the JWT claim keys
// available for Cedar policy evaluation.
func (a *Authorizer) logClaimKeys(source string, claims jwt.MapClaims) {
	a.claimKeyLog.Do(func() {
		keys := make([]string, 0, len(claims))
		for k := range claims {
			keys = append(keys, k)
		}
		slog.Debug("Resolved JWT claim keys for Cedar evaluation",
			"source", source,
			"keys", keys)
	})
}

// parseUpstreamJWTClaims parses the claims of an upstream access token or id_token
// without verifying the signature. Neither is re-validated here: both were
// received from the upstream's token endpoint during the code exchange or a
// refresh. An OIDC upstream verified the id_token at that point; a pure OAuth 2.0
// upstream verified neither token (see claimsForOpaqueUpstreamToken), so the
// claims are trusted only as far as that TLS response is.
// Returns an error if the token is not a parseable JWT (e.g. opaque token).
func parseUpstreamJWTClaims(tokenStr string) (jwt.MapClaims, error) {
	parser := jwt.NewParser()
	token, _, err := parser.ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("upstream token is not a parseable JWT: %w", err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("upstream token has unexpected claims type")
	}
	return claims, nil
}

// extractClientIDFromClaims extracts the client ID from JWT claims.
// By default, it uses the "sub" (subject) claim as the client ID.
// This can be customized based on your JWT token structure.
func extractClientIDFromClaims(claims jwt.MapClaims) (string, bool) {
	// Use the GetSubject method to safely extract the "sub" claim
	sub, err := claims.GetSubject()
	if err != nil || sub == "" {
		return "", false
	}

	return sub, true
}

// preprocessClaims adds a "claim_" prefix to all claim keys.
// This makes it clear which values are from the JWT claims.
func preprocessClaims(claims jwt.MapClaims) map[string]interface{} {
	preprocessed := make(map[string]interface{})
	for k, v := range claims {
		claimKey := claimPrefix + k
		preprocessed[claimKey] = v
	}
	return preprocessed
}

// normalizeMultiValuedClaims returns claims with every claim named in names
// and present in claims rewritten to a canonical unpadded space-delimited
// string. This lets a single Cedar `like`/`==` policy match a claim regardless
// of whether the IdP emitted it as a space-delimited string or a JSON array.
// See ConfigOptions.MultiValuedClaims for the full rationale.
//
// When names is empty the input is returned directly (no copy); otherwise a
// shallow copy is returned and the input is never mutated.
//
//   - array ([]interface{} or []string): elements joined with single spaces.
//     Non-string elements are stringified with fmt.Sprint rather than
//     dropped; nested array/object elements are skipped with a slog.Debug
//     since they have no scalar string form.
//   - string: passthrough, completely unchanged (not trimmed).
//   - empty array, or an array with no usable elements: "" (empty string —
//     present but empty).
//   - claim absent from claims, or names empty: left untouched (no key
//     fabricated).
//
// Only top-level claim keys are matched; there is no dot-notation support.
// claims is not mutated.
func normalizeMultiValuedClaims(claims jwt.MapClaims, names []string) jwt.MapClaims {
	if len(names) == 0 {
		// Nothing to normalize. Return the input directly — the sole caller
		// (preprocessClaims) only reads it, so no defensive copy is needed and
		// the opt-in-empty path pays no allocation.
		return claims
	}

	out := make(jwt.MapClaims, len(claims))
	for k, v := range claims {
		out[k] = v
	}

	for _, name := range names {
		v, ok := claims[name]
		if !ok {
			continue
		}

		switch val := v.(type) {
		case string:
			// Verbatim passthrough: out[name] already equals val (out is a copy
			// of claims), so this is intentionally a no-op. The explicit branch
			// documents the string contract and, importantly, keeps a string
			// value out of the default "unrecognized type" log below. This is the
			// one place the string handling diverges from multiValuedClaimElements,
			// which collapses whitespace via strings.Fields for the Set form.
			out[name] = val
		case []interface{}:
			out[name] = strings.Join(multiValuedTokens(name, val), " ")
		case []string:
			out[name] = strings.Join(val, " ")
		default:
			slog.Debug("multi-valued claim has unrecognized type, leaving unchanged",
				"claim", name, "type", fmt.Sprintf("%T", v))
		}
	}

	return out
}

// addMultiValuedClaimSets adds a bare "claimset_<name>" key to processed for every
// claim named in names and present in raw, holding the claim's elements as a
// []string (converted to a Cedar Set by convertToCedarValueAtDepth). This is
// the companion to normalizeMultiValuedClaims's "claim_<name>" string form:
// where "claim_<name>" supports substring-style `like` matching, "claimset_<name>"
// supports exact-element `.contains`/`.containsAll`/`.containsAny` matching.
// The "claimset_" prefix is reserved and cannot collide with a JWT claim, since all
// JWT claims are "claim_"-prefixed by preprocessClaims.
//
// processed must already have the "claim_" prefix applied (i.e. this must run
// after preprocessClaims) so the added key stays bare. raw is not mutated.
func addMultiValuedClaimSets(processed map[string]interface{}, raw jwt.MapClaims, names []string) {
	for _, name := range names {
		v, ok := raw[name]
		if !ok {
			continue
		}

		elems, recognized := multiValuedClaimElements(name, v)
		if !recognized {
			slog.Debug("multi-valued claim has unrecognized type, omitting claimset set",
				"claim", name, "type", fmt.Sprintf("%T", v))
			continue
		}
		processed[claimSetPrefix+name] = elems
	}
}

// multiValuedClaimElements returns the exact elements of a multi-valued claim
// value, for the Set forms (addMultiValuedClaimSets, presentedScopes): a string
// is split with strings.Fields, an array keeps its string elements. recognized
// is false for any other type. The result never aliases v.
//
// The array path shares multiValuedTokens with normalizeMultiValuedClaims
// (string-only elements) so the Set and the joined string stay in sync. The
// string path deliberately differs: normalize passes the string through
// verbatim, whereas here strings.Fields splits it into exact elements
// (collapsing irregular whitespace) — the two cannot share one coercion for
// that reason.
func multiValuedClaimElements(name string, v interface{}) (elems []string, recognized bool) {
	switch val := v.(type) {
	case string:
		return strings.Fields(val), true
	case []interface{}:
		return multiValuedTokens(name, val), true
	case []string:
		return slices.Clone(val), true
	default:
		return nil, false
	}
}

// addPresentedTokenAttrs adds presentedClientIDAttr and presentedScopesAttr to
// processed from presented, the claims of the token the client presented
// (Identity.Claims). Each key is added only when presented carries a usable
// value, so an absent value stays absent for `has` guards. processed must
// already have the "claim_" prefix applied, as for claimSourceAttr. presented
// is not mutated.
func addPresentedTokenAttrs(processed map[string]interface{}, presented map[string]any) {
	if clientID, ok := presented["client_id"].(string); ok && clientID != "" {
		processed[presentedClientIDAttr] = clientID
	}
	if scopes, ok := presentedScopes(presented); ok {
		processed[presentedScopesAttr] = scopes
	}
}

// presentedScopes returns the granted scopes of the presented token's claims,
// read from RFC 8693/9068 `scope` (a space-delimited string) or the OAuth2 provider's `scp`
// (a JSON array — what ToolHive's embedded auth server emits, since it leaves
// JWTScopeField at its list default). Either name is accepted in
// either shape, through the same decoder as the claimset_ Sets. ok is false when
// neither claim is present in a recognized shape. A recognized but empty claim
// yields an empty Set and does not fall through to the other name: the token
// asserted an empty grant. (The token-exchange validator does fall through on an
// empty `scope`; not doing so here can only narrow the Set.)
//
// When both are present `scope` wins and `scp` is ignored, rather than taking
// their union. A union is a set that neither claim asserted, so a permit on
// thv_scopes.contains(...) could match authority the token never stated in one
// place; preferring one claim keeps the Set to a single assertion, and a token
// that emits both from one grant (jwt.JWTScopeFieldBoth) carries the same
// scopes in each, so nothing is lost. `scope` is the one preferred because it
// is the RFC 9068 name and because the token-exchange validator
// (buildValidatedClaims in pkg/authserver/server/tokenexchange) already prefers
// it over `scp`, so the scopes a policy sees match the scopes token exchange
// treats the same token as holding.
func presentedScopes(presented map[string]any) (scopes []string, ok bool) {
	for _, name := range []string{"scope", "scp"} {
		v, present := presented[name]
		if !present {
			continue
		}
		if elems, recognized := multiValuedClaimElements(name, v); recognized {
			return elems, true
		}
	}
	return nil, false
}

// multiValuedTokens extracts the string elements of a []interface{} claim value
// for normalizeMultiValuedClaims and multiValuedClaimElements. Only string
// elements are kept: OAuth scope tokens are strings (RFC 6749 §3.3), so a
// non-string element (number, bool, null, or a nested array/object) is
// malformed and is skipped with a slog.Debug rather than stringified. Skipping
// (a) avoids spurious tokens like "<nil>" or "1e+06" polluting both claim
// forms, and (b) keeps the array shape consistent with the string shape, whose
// strings.Fields path likewise yields only real string tokens.
func multiValuedTokens(claimName string, elems []interface{}) []string {
	tokens := make([]string, 0, len(elems))
	for _, elem := range elems {
		s, ok := elem.(string)
		if !ok {
			slog.Debug("multi-valued claim element is not a string, skipping",
				"claim", claimName, "type", fmt.Sprintf("%T", elem))
			continue
		}
		tokens = append(tokens, s)
	}
	return tokens
}

// preprocessArguments adds an "arg_" prefix to all argument keys. Arrays,
// objects and null only set an "_present" flag and stay absent as "arg_<key>":
// making them present would let a permit gated on `has` or `!=` match them.
// See "Using tool arguments in policies" in docs/authz.md.
func preprocessArguments(arguments map[string]interface{}) map[string]interface{} {
	if arguments == nil {
		return nil
	}

	preprocessed := make(map[string]interface{})
	for k, v := range arguments {
		argKey := fmt.Sprintf("arg_%s", k)
		switch val := v.(type) {
		case string, bool, int, int64, float64:
			preprocessed[argKey] = val
		default:
			preprocessed[argKey+"_present"] = true
		}
	}
	return preprocessed
}

// mergeContexts merges multiple context maps into a single map.
// Later maps override earlier maps if there are key conflicts.
func mergeContexts(contextMaps ...map[string]interface{}) map[string]interface{} {
	merged := make(map[string]interface{})
	for _, ctxMap := range contextMaps {
		if ctxMap == nil {
			continue
		}
		for k, v := range ctxMap {
			merged[k] = v
		}
	}
	return merged
}

// authorizeToolCall authorizes a tool call operation.
// This method is used when a client tries to call a specific tool.
// It checks if the client is authorized to call the tool with the given context.
// Tool annotations from the context (if present) are included as resource entity
// attributes so Cedar policies can reference them (e.g. resource.readOnlyHint).
func (a *Authorizer) authorizeToolCall(
	ctx context.Context,
	clientID, toolName string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	principal, resource, contextMap, entities, err := a.toolRequest(
		ctx, clientID, toolName, callToolActionEntity, "call", claimsMap, attrsMap, groups)
	if err != nil {
		return false, err
	}
	return a.IsAuthorized(principal, callToolActionEntity, resource, contextMap, entities)
}

// toolRequest builds the principal, resource, context and entities for a tool
// request with the given action and operation ("call" or "read"). Annotations and
// the backend parent come from the context, so every tool request uses the same
// resource entity whichever action it asks.
func (a *Authorizer) toolRequest(
	ctx context.Context,
	clientID, toolName, action, operation string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (principal, resource string, contextMap map[string]interface{}, entities cedar.EntityMap, err error) {
	// Extract principal from client ID
	principal = fmt.Sprintf("Client::%s", clientID)

	// Resource is the tool being called or read
	resource = fmt.Sprintf("Tool::%s", toolName)

	// Read tool annotations from context and include in resource attributes.
	// Annotations are merged first so that the standard attributes ("name",
	// "operation", "feature") always take precedence and cannot be overwritten
	// by annotation keys — intentionally or accidentally. An attribute declared
	// for this Tool in entities_json still wins over all of them (see
	// mergeEntities).
	resourceMetadata, _ := authorizers.ResourceMetadataFromContext(ctx)
	annotationAttrs := authorizers.AnnotationsToMap(resourceMetadata.Annotations)

	// Create attributes for the entities
	attributes := mergeContexts(annotationAttrs, attrsMap, map[string]interface{}{
		"name":      toolName,
		"operation": operation,
		"feature":   "tool",
	})
	resourceParents := func() []cedar.EntityUID {
		if resourceMetadata.BackendID == "" {
			return nil
		}
		return []cedar.EntityUID{
			cedar.NewEntityUID(EntityTypeBackend, cedar.String(resourceMetadata.BackendID)),
		}
	}()

	// Create Cedar entities
	entities, err = a.entityFactory.CreateEntitiesForRequest(
		principal, action, resource, claimsMap, attributes, groups, a.serverName, resourceParents...,
	)
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("failed to create Cedar entities: %w", err)
	}

	contextMap = mergeContexts(claimsMap, attrsMap)
	return principal, resource, contextMap, entities, nil
}

// authorizePromptGet authorizes a prompt get operation.
// This method is used when a client tries to get a specific prompt.
// It checks if the client is authorized to access the prompt with the given context.
func (a *Authorizer) authorizePromptGet(
	clientID, promptName string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	// Extract principal from client ID
	principal := fmt.Sprintf("Client::%s", clientID)

	// Action is to get a prompt
	action := "Action::get_prompt"

	// Resource is the prompt being accessed
	resource := fmt.Sprintf("Prompt::%s", promptName)

	// Create attributes for the entities
	attributes := mergeContexts(map[string]interface{}{
		"name":      promptName,
		"operation": "get",
		"feature":   "prompt",
	}, attrsMap)

	// Create Cedar entities
	entities, err := a.entityFactory.CreateEntitiesForRequest(
		principal, action, resource, claimsMap, attributes, groups, a.serverName,
	)
	if err != nil {
		return false, fmt.Errorf("failed to create Cedar entities: %w", err)
	}

	contextMap := mergeContexts(claimsMap, attrsMap)

	// Check authorization with entities
	return a.IsAuthorized(principal, action, resource, contextMap, entities)
}

// authorizeResourceRead authorizes a resource read operation.
// This method is used when a client tries to read a specific resource.
// It checks if the client is authorized to read the resource.
func (a *Authorizer) authorizeResourceRead(
	clientID, resourceURI string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	// Extract principal from client ID
	principal := fmt.Sprintf("Client::%s", clientID)

	// Action is to read a resource
	action := "Action::read_resource"

	// Resource is the resource being accessed. Use the exact URI as the
	// entity ID: entities are built programmatically via cedar.NewEntityUID,
	// which accepts any string on the request side, so no character rewriting
	// is needed. (Policy authors still write the ID as a Cedar string literal,
	// so " and \ need escaping in policy source; see docs/authz.md.) A lossy
	// mapping would let distinct URIs collide onto one entity ID, and a
	// policy grant on one URI would then silently cover every colliding URI.
	// Callers refuse a URI that is not in canonical form before this point
	// (authorizers.CheckResourceURI), which is what lets an exact match protect a
	// forbid rule against servers that normalize the URI; see "Forbid a specific
	// resource" in docs/authz.md for the cases it does not cover.
	resource := fmt.Sprintf("Resource::%s", resourceURI)

	// Create attributes for the entities
	attributes := mergeContexts(map[string]interface{}{
		"name":      resourceURI,
		"uri":       resourceURI,
		"operation": "read",
		"feature":   "resource",
	}, attrsMap)

	// Create Cedar entities
	entities, err := a.entityFactory.CreateEntitiesForRequest(
		principal, action, resource, claimsMap, attributes, groups, a.serverName,
	)
	if err != nil {
		return false, fmt.Errorf("failed to create Cedar entities: %w", err)
	}

	contextMap := mergeContexts(claimsMap, attrsMap)

	// Check authorization with entities
	return a.IsAuthorized(principal, action, resource, contextMap, entities)
}

// authorizeSkillGet authorizes a skills/get operation using its exact URI.
func (a *Authorizer) authorizeSkillGet(
	clientID, skillURI string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	principal := fmt.Sprintf("Client::%s", clientID)
	attributes := mergeContexts(map[string]interface{}{
		"name":      skillURI,
		"uri":       skillURI,
		"operation": "get",
		"feature":   "skill",
	}, attrsMap)
	entities, err := a.entityFactory.CreateEntitiesForRequest(
		principal, "Action::get_skill", fmt.Sprintf("Skill::%s", skillURI),
		claimsMap, attributes, groups, a.serverName,
	)
	if err != nil {
		return false, fmt.Errorf("failed to create Cedar entities: %w", err)
	}
	return a.IsAuthorized(principal, "Action::get_skill", fmt.Sprintf("Skill::%s", skillURI),
		mergeContexts(claimsMap, attrsMap), entities)
}

// authorizeEventSubscribe authorizes Action::"subscribe_event" on the
// Event::"<name>" entity. It decides events/poll, events/stream,
// events/subscribe and events/unsubscribe, and filters events/list. The
// subscription arguments are in the context and on the resource entity with
// the same "arg_" preprocessing as tool arguments; the standard attributes
// take precedence over them.
func (a *Authorizer) authorizeEventSubscribe(
	clientID, eventName string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	principal := fmt.Sprintf("Client::%s", clientID)
	const action = "Action::subscribe_event"
	resource := fmt.Sprintf("Event::%s", eventName)

	attributes := mergeContexts(attrsMap, map[string]interface{}{
		"name":      eventName,
		"operation": string(authorizers.MCPOperationSubscribe),
		"feature":   string(authorizers.MCPFeatureEvent),
	})

	entities, err := a.entityFactory.CreateEntitiesForRequest(
		principal, action, resource, claimsMap, attributes, groups, a.serverName,
	)
	if err != nil {
		return false, fmt.Errorf("failed to create Cedar entities: %w", err)
	}

	return a.IsAuthorized(principal, action, resource, mergeContexts(claimsMap, attrsMap), entities)
}

// authorizeFeatureList authorizes a list operation for a feature.
// This method is used when a client tries to list available tools, prompts, or resources.
// It checks if the client is authorized to list the specified feature type.
func (a *Authorizer) authorizeFeatureList(
	clientID string,
	feature authorizers.MCPFeature,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	// Extract principal from client ID
	principal := fmt.Sprintf("Client::%s", clientID)

	// Action is to list a feature
	action := fmt.Sprintf("Action::list_%ss", feature)

	// Resource is the feature type
	resource := fmt.Sprintf("FeatureType::%s", feature)

	// Create attributes for the entities
	attributes := mergeContexts(map[string]interface{}{
		"type":      string(feature),
		"operation": "list",
		"feature":   string(feature),
	}, attrsMap)

	// Create Cedar entities
	entities, err := a.entityFactory.CreateEntitiesForRequest(
		principal, action, resource, claimsMap, attributes, groups, a.serverName,
	)
	if err != nil {
		return false, fmt.Errorf("failed to create Cedar entities: %w", err)
	}

	contextMap := mergeContexts(claimsMap, attrsMap)

	// Check authorization with entities
	return a.IsAuthorized(principal, action, resource, contextMap, entities)
}

// parseCedarEntityID parses a Cedar entity ID in the format "Type::ID".
// It returns the type and ID parts, or an error if the format is invalid.
func parseCedarEntityID(entityID string) (string, string, error) {
	parts := strings.SplitN(entityID, "::", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid entity ID format: %s", entityID)
	}
	return parts[0], parts[1], nil
}

// AuthorizeWithJWTClaims demonstrates how to use JWT claims with the Cedar authorization middleware.
// This method:
// 1. Extracts JWT claims from the context
// 2. Extracts the client ID from the claims
// 3. Includes the JWT claims in the Cedar context
// 4. Creates entities with appropriate attributes
// 5. Authorizes the operation using the client ID and claims
func (a *Authorizer) AuthorizeWithJWTClaims(
	ctx context.Context,
	feature authorizers.MCPFeature,
	operation authorizers.MCPOperation,
	resourceID string,
	arguments map[string]interface{},
) (bool, error) {
	// Extract Identity from the context
	identity, ok := auth.IdentityFromContext(ctx)
	if !ok {
		return false, ErrMissingPrincipal
	}

	// Resolve the claims source: upstream IDP token or the original request's token.
	resolvedClaims, claimSource, err := a.resolveClaims(identity)
	if err != nil {
		return false, err
	}

	// Extract client ID from the resolved claims.
	clientID, ok := extractClientIDFromClaims(resolvedClaims)
	if !ok {
		return false, ErrMissingPrincipal
	}

	// Extract groups from the group claim (or well-known defaults) and the
	// role claim, merge, and dedup. Both claim sources map to the configured
	// group entity type (default "THVGroup"). Extraction runs BEFORE
	// preprocessClaims so the raw claim
	// values are available.
	// The identity pointer is not mutated here because Identity MUST NOT be
	// modified after it is placed in the request context (concurrent reads).
	groupClaims := extractGroups(resolvedClaims, a.groupClaimName)
	if groupClaims == nil {
		// Fall back to well-known claim names. This covers two cases:
		// 1. No GroupClaimName configured — backward compatible default.
		// 2. GroupClaimName configured but absent from the token — the
		//    documented contract says the custom name takes *priority*
		//    over defaults, not that it replaces them.
		for _, name := range defaultGroupClaimNames {
			if groupClaims = extractGroups(resolvedClaims, name); groupClaims != nil {
				break
			}
		}
	}
	groups := dedup(append(
		groupClaims,
		extractGroups(resolvedClaims, a.roleClaimName)...,
	))

	// Preprocess claims and arguments. Multi-valued claim normalization runs
	// after group/role extraction (which needs the raw claim shapes) and
	// before the "claim_" prefix is applied.
	normalizedClaims := normalizeMultiValuedClaims(resolvedClaims, a.multiValuedClaims)
	processedClaims := preprocessClaims(normalizedClaims)
	addMultiValuedClaimSets(processedClaims, resolvedClaims, a.multiValuedClaims)
	// Record which trust root asserted these claims. Written after prefixing so
	// no token claim can land on this key; see claimSourceAttr. processedClaims
	// becomes both the principal's attributes and the Cedar context, so the value
	// is readable as principal.thv_claim_source and context.thv_claim_source.
	processedClaims[claimSourceAttr] = claimSource
	// The presented token's client and scopes, on every path and from
	// identity.Claims rather than resolvedClaims; see presentedClientIDAttr.
	addPresentedTokenAttrs(processedClaims, identity.Claims)
	processedArgs := preprocessArguments(arguments)

	return a.authorizeOperation(ctx, clientID, feature, operation, resourceID, processedClaims, processedArgs, groups)
}

// authorizeOperation dispatches a feature and operation to its Cedar mapping,
// with claims and arguments already preprocessed.
func (a *Authorizer) authorizeOperation(
	ctx context.Context,
	clientID string,
	feature authorizers.MCPFeature,
	operation authorizers.MCPOperation,
	resourceID string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	switch operation {
	case authorizers.MCPOperationCall:
		if feature == authorizers.MCPFeatureTool {
			return a.authorizeToolCall(ctx, clientID, resourceID, claimsMap, attrsMap, groups)
		}
	case authorizers.MCPOperationGet:
		return a.authorizeGet(clientID, feature, resourceID, claimsMap, attrsMap, groups)
	case authorizers.MCPOperationRead:
		if feature == authorizers.MCPFeatureResource {
			return a.authorizeResourceRead(clientID, resourceID, claimsMap, attrsMap, groups)
		}
		if feature == authorizers.MCPFeatureTool {
			return a.authorizeToolRead(ctx, clientID, resourceID, claimsMap, attrsMap, groups)
		}
	case authorizers.MCPOperationSubscribe:
		if feature == authorizers.MCPFeatureEvent {
			return a.authorizeEventSubscribe(clientID, resourceID, claimsMap, attrsMap, groups)
		}
	case authorizers.MCPOperationList:
		return a.authorizeFeatureList(clientID, feature, claimsMap, attrsMap, groups)
	}
	return false, fmt.Errorf("unsupported feature/operation combination: %s/%s", feature, operation)
}

// authorizeGet dispatches get operations to their feature-specific Cedar mappings.
func (a *Authorizer) authorizeGet(
	clientID string,
	feature authorizers.MCPFeature,
	resourceID string,
	claimsMap map[string]interface{},
	attrsMap map[string]interface{},
	groups []string,
) (bool, error) {
	switch feature {
	case authorizers.MCPFeaturePrompt:
		return a.authorizePromptGet(clientID, resourceID, claimsMap, attrsMap, groups)
	case authorizers.MCPFeatureSkill:
		return a.authorizeSkillGet(clientID, resourceID, claimsMap, attrsMap, groups)
	case authorizers.MCPFeatureTool, authorizers.MCPFeatureResource, authorizers.MCPFeatureEvent:
		fallthrough
	default:
		return false, fmt.Errorf("unsupported get feature: %s", feature)
	}
}

// defaultGroupClaimNames lists common group claim names across popular identity
// providers. They are checked in order; the first non-empty match is returned.
//
// Sources:
//   - "groups"         — Microsoft Entra ID, Okta, Auth0, PingIdentity.
//   - "roles"          — Keycloak (realm_access.roles flattened to top-level).
//   - "cognito:groups" — AWS Cognito user pools.
var defaultGroupClaimNames = []string{"groups", "roles", "cognito:groups"}

// resolveNestedClaim resolves a claim value from JWT claims, supporting both
// top-level keys and dot-separated nested paths.
//
// Resolution order:
//  1. Exact top-level match — handles Auth0 / Okta URL-style claim names
//     (e.g. "https://myapp.example.com/roles") that contain dots but are
//     top-level keys in the JWT.
//  2. Dot-notation traversal — handles Keycloak-style nested claims
//     (e.g. "realm_access.roles" → claims["realm_access"]["roles"]).
//
// Returns nil when the claim is absent or traversal hits a non-map value.
func resolveNestedClaim(claims jwt.MapClaims, path string) interface{} {
	if path == "" {
		return nil
	}

	// 1. Exact top-level match (handles Auth0 URL claims with dots).
	if val, ok := claims[path]; ok {
		return val
	}

	// 2. Dot-notation traversal.
	parts := strings.Split(path, ".")
	if len(parts) < 2 {
		return nil // single segment already tried above
	}

	var current interface{} = map[string]interface{}(claims)
	for _, segment := range parts {
		m, ok := current.(map[string]interface{})
		if !ok {
			return nil
		}
		current, ok = m[segment]
		if !ok {
			return nil
		}
	}
	return current
}

// extractGroups extracts group/role names from a specific JWT claim.
// It resolves the claim via resolveNestedClaim (supporting both flat and
// dot-notation paths) and decodes the value with authclaims.DecodeStringArrayLenient,
// Cedar's host-owned lenient decoder. The auth-server GroupBasedFilter uses its
// separate strict OAuth claims decoder.
//
// Return value distinguishes "claim absent" from "claim present but empty"
// so callers can decide whether to fall back to defaults:
//   - nil: claimName is empty, the claim is absent, the value has an
//     unsupported scalar/object type (e.g. string, number), or the recognized
//     value is a nil []string. The latter preserves its historical nil-ness,
//     allowing callers to fall back.
//   - non-nil, possibly empty: the claim has a recognized array shape other than
//     a nil []string. Non-string elements are silently dropped, so an []any with
//     no strings (including []any(nil)) yields a non-nil empty slice. A non-nil
//     empty []string{} does too. These cases mean "the IdP said this claim exists
//     with no usable group names" and suppress fallback.
//
// The returned slice never aliases the claim value, so the caller may append
// to it (as authorizeWithClaims does when merging role claims) without writing
// into the token's own backing array.
func extractGroups(claims jwt.MapClaims, claimName string) []string {
	if claimName == "" {
		return nil
	}

	val := resolveNestedClaim(claims, claimName)
	if val == nil {
		return nil
	}

	groups, recognized := authclaims.DecodeStringArrayLenient(val)
	if !recognized {
		slog.Warn("group/role claim has unrecognized type, ignoring",
			"claim", claimName, "type", fmt.Sprintf("%T", val))
		return nil
	}
	return groups
}

// dedup removes duplicate strings while preserving first-occurrence order.
// Returns nil when the input is nil (not an empty slice) so callers can
// distinguish "no groups" from "empty groups".
func dedup(groups []string) []string {
	if groups == nil {
		return nil
	}

	seen := make(map[string]struct{}, len(groups))
	result := make([]string, 0, len(groups))
	for _, g := range groups {
		if _, exists := seen[g]; exists {
			continue
		}
		seen[g] = struct{}{}
		result = append(result, g)
	}
	return result
}
