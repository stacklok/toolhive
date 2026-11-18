// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
)

// These tests exercise the SPIFFE CEL and pattern validation through the real
// apiserver. Runtime parsing remains authoritative for complete URI,
// trust-domain, and principal validation.
var _ = Describe("MCPExternalAuthConfig SPIFFE CEL validation", func() {
	const namespace = "default"

	BeforeEach(func() {
		_ = k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})
	})

	workloadAPIBundleSource := func() mcpv1beta1.SPIFFEBundleSourceConfig {
		return mcpv1beta1.SPIFFEBundleSourceConfig{
			Type:        mcpv1beta1.SPIFFEBundleSourceTypeWorkloadAPI,
			WorkloadAPI: &mcpv1beta1.SPIFFEWorkloadAPIBundleSourceConfig{},
		}
	}

	fileBundleSource := func(name, key string) func(*mcpv1beta1.EmbeddedAuthServerConfig) {
		return func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
			config.SPIFFETrustDomains[0].BundleSource = mcpv1beta1.SPIFFEBundleSourceConfig{
				Type: mcpv1beta1.SPIFFEBundleSourceTypeFile,
				File: &mcpv1beta1.SPIFFEFileBundleSourceConfig{ConfigMapName: name, ConfigMapKey: key},
			}
		}
	}

	makeAuthConfig := func(name string, trustDomains, clients bool, principalPattern string) *mcpv1beta1.MCPExternalAuthConfig {
		config := &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
				EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer: "https://auth.example.com",
					UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
						Name: "github", Type: mcpv1beta1.UpstreamProviderTypeOAuth2,
						OAuth2Config: &mcpv1beta1.OAuth2UpstreamConfig{
							AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
							TokenEndpoint:         "https://github.com/login/oauth/access_token",
							ClientID:              "test-client-id",
						},
					}},
				},
			},
		}
		if trustDomains {
			config.Spec.EmbeddedAuthServer.SPIFFETrustDomains = []mcpv1beta1.SPIFFETrustDomainConfig{{
				Name: "example", TrustDomain: "example.org",
				Methods:      []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
				BundleSource: workloadAPIBundleSource(),
			}}
		}
		if clients {
			config.Spec.EmbeddedAuthServer.InboundGrants = &mcpv1beta1.InboundGrantsConfig{
				SPIFFEClientAuth: []mcpv1beta1.SPIFFEClientConfig{{
					TrustDomainRef: "example", PrincipalPattern: principalPattern, ClientID: "spiffe-client",
					Methods:   []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
					Audiences: []string{"https://mcp.example.com"}, Resources: []string{"https://mcp.example.com"}, Scopes: []string{"openid"},
					GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
				}},
			}
		}
		return config
	}

	type validationCase struct {
		name         string
		trustDomains bool
		clients      bool
		principal    string
		mutate       func(*mcpv1beta1.EmbeddedAuthServerConfig)
		shouldAdmit  bool
		errMatch     string
	}

	configured := func(name, trustDomain, principal, clientID string) func(*mcpv1beta1.EmbeddedAuthServerConfig) {
		return func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
			config.SPIFFETrustDomains = append(config.SPIFFETrustDomains, mcpv1beta1.SPIFFETrustDomainConfig{
				Name: name, TrustDomain: trustDomain,
				Methods:      []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
				BundleSource: workloadAPIBundleSource(),
			})
			client := config.InboundGrants.SPIFFEClientAuth[0]
			client.TrustDomainRef = name
			client.PrincipalPattern = principal
			client.ClientID = clientID
			config.InboundGrants.SPIFFEClientAuth = append(config.InboundGrants.SPIFFEClientAuth, client)
		}
	}

	jwtClientCredentials := func(extra func(*mcpv1beta1.EmbeddedAuthServerConfig)) func(*mcpv1beta1.EmbeddedAuthServerConfig) {
		return func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
			config.SPIFFETrustDomains[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodJWT}
			association := &config.InboundGrants.SPIFFEClientAuth[0]
			association.Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodJWT}
			association.GrantTypes = []string{"client_credentials"}
			extra(config)
		}
	}

	jwtTokenExchangePlusX509ClientCredentials := func(extra func(*mcpv1beta1.EmbeddedAuthServerConfig)) func(*mcpv1beta1.EmbeddedAuthServerConfig) {
		return func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
			config.SPIFFETrustDomains[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{
				mcpv1beta1.SPIFFEAuthenticationMethodJWT, mcpv1beta1.SPIFFEAuthenticationMethodX509,
			}
			first := &config.InboundGrants.SPIFFEClientAuth[0]
			first.Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodJWT}
			first.GrantTypes = []string{"urn:ietf:params:oauth:grant-type:token-exchange"}
			second := *first
			second.PrincipalPattern = "spiffe://example.org/ns/default/other"
			second.ClientID = "spiffe-client-x509"
			second.Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509}
			second.GrantTypes = []string{"client_credentials"}
			config.InboundGrants.SPIFFEClientAuth = append(config.InboundGrants.SPIFFEClientAuth, second)
			extra(config)
		}
	}

	cases := []validationCase{
		{name: "trust domains without clients", trustDomains: true, errMatch: "must be configured together"},
		{
			name: "clients without trust domains", clients: true, principal: "spiffe://example.org/*",
			errMatch: "must be configured together",
		},
		{
			name: "domain-wide principal wildcard", trustDomains: true, clients: true,
			principal: "spiffe://example.org/*", shouldAdmit: true,
		},
		{
			name: "path principal wildcard", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/*", shouldAdmit: true,
		},
		{
			name: "workload principal path", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
		},
		{
			name: "distinct trust-domain names and client IDs", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: configured("development", "dev.example.org", "spiffe://dev.example.org/ns/default/agent", "dev-client"),
		},
		{
			name: "duplicate trust-domain names", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "spiffeTrustDomains must not contain duplicate names",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains = append(config.SPIFFETrustDomains, config.SPIFFETrustDomains[0])
			},
		},
		{
			name: "duplicate trust-domain values", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "must not contain duplicate trust domains",
			mutate: configured("secondary", "example.org", "spiffe://example.org/ns/other/agent", "other-client"),
		},
		{
			name: "unreferenced trust domain", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "every SPIFFE trust domain must be referenced",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains = append(config.SPIFFETrustDomains, mcpv1beta1.SPIFFETrustDomainConfig{
					Name: "unused", TrustDomain: "unused.example.org",
					Methods:      []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
					BundleSource: workloadAPIBundleSource(),
				})
			},
		},
		{
			name: "duplicate client IDs", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "spiffeClientAuth must not contain duplicate client IDs",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				client := config.InboundGrants.SPIFFEClientAuth[0]
				client.PrincipalPattern = "spiffe://example.org/ns/other/agent"
				config.InboundGrants.SPIFFEClientAuth = append(config.InboundGrants.SPIFFEClientAuth, client)
			},
		},
		{
			name: "duplicate principal patterns", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent",
			errMatch:  "must not contain duplicate principal patterns",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				client := config.InboundGrants.SPIFFEClientAuth[0]
				client.ClientID = "other-client"
				config.InboundGrants.SPIFFEClientAuth = append(config.InboundGrants.SPIFFEClientAuth, client)
			},
		},
		{
			name: "reserved synthetic client ID", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "reserved synthetic: prefix",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].ClientID = "synthetic:spiffe-client"
			},
		},
		{
			name: "reserved spiffe client ID in any case", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "reserved spiffe: prefix",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].ClientID = "SpIfFe:agent"
			},
		},
		{
			name: "absolute URL client ID", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "must not be an absolute URL",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].ClientID = "https://client.example.com/metadata.json"
			},
		},
		{
			name: "unknown trust domain reference", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "trustDomainRef must reference a declared trust domain",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].TrustDomainRef = "unknown"
			},
		},
		{
			name: "client method is a subset", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{
					mcpv1beta1.SPIFFEAuthenticationMethodX509, mcpv1beta1.SPIFFEAuthenticationMethodJWT,
				}
			},
		},
		{
			name: "client method is not declared", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "methods must be enabled by the referenced trust domain",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{
					mcpv1beta1.SPIFFEAuthenticationMethodJWT,
				}
			},
		},
		{
			name: "mismatched principal trust domain", trustDomains: true, clients: true,
			principal: "spiffe://other.example.org/ns/default/agent", errMatch: "principalPattern trust domain must match",
		},
		{
			name: "deprecated audiences may be omitted", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Audiences = nil //nolint:staticcheck // Exercises the deprecated field.
			},
		},
		{
			name: "scopes are required", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "scopes",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Scopes = nil
			},
		},
		{
			name: "a listed resource is admitted", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Resources = []string{"https://backend.example.com"}
			},
		},
		{
			name: "resources are required", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "resources is required",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Resources = nil
			},
		},
		{
			name: "unknown grant type is rejected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "grantTypes",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].GrantTypes = []string{"authorization_code"}
			},
		},
		{
			name: "duplicate grant type is rejected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "grantTypes",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].GrantTypes = []string{"client_credentials", "client_credentials"}
			},
		},
		{
			name: "both grants are admitted", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].GrantTypes = []string{
					"client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange",
				}
			},
		},
		{
			name: "JWT-SVID token-exchange-only association with insecureAllowHTTP is admitted", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InsecureAllowHTTP = true
				config.SPIFFETrustDomains[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodJWT}
				config.InboundGrants.SPIFFEClientAuth[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodJWT}
			},
		},
		{
			name: "JWT-SVID client_credentials association with insecureAllowHTTP is rejected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "JWT-SVID SPIFFE associations that grant client_credentials",
			mutate: jwtClientCredentials(func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InsecureAllowHTTP = true
			}),
		},
		{
			name:         "JWT-SVID client_credentials association with an http loopback issuer is rejected without the loopback opt-in",
			trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "JWT-SVID SPIFFE associations that grant client_credentials",
			mutate: jwtClientCredentials(func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.Issuer = "http://localhost:8080"
			}),
		},
		{
			name:         "JWT-SVID client_credentials association with an http loopback issuer is admitted with the loopback opt-in",
			trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: jwtClientCredentials(func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.Issuer = "http://localhost:8080"
				config.InsecureAllowConfidentialOverLoopbackHTTP = true
			}),
		},
		{
			name:         "JWT-SVID token exchange plus X.509 client_credentials on separate associations with insecureAllowHTTP is admitted",
			trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: jwtTokenExchangePlusX509ClientCredentials(func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InsecureAllowHTTP = true
			}),
		},
		{
			name:         "JWT-SVID token exchange plus X.509 client_credentials on separate associations with an http loopback issuer is admitted without the loopback opt-in",
			trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: jwtTokenExchangePlusX509ClientCredentials(func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.Issuer = "http://localhost:8080"
			}),
		},
		{
			name: "X.509 client_credentials association with insecureAllowHTTP is unaffected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InsecureAllowHTTP = true
				config.InboundGrants.SPIFFEClientAuth[0].GrantTypes = []string{"client_credentials"}
			},
		},
		{
			name: "JWT-SVID association with an http loopback issuer is admitted without the loopback opt-in", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.Issuer = "http://localhost:8080"
				config.SPIFFETrustDomains[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodJWT}
				config.InboundGrants.SPIFFEClientAuth[0].Methods = []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodJWT}
			},
		},
		{
			name: "X.509-only association with insecureAllowHTTP is unaffected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InsecureAllowHTTP = true
			},
		},
		{
			name: "empty-string deprecated audience is still rejected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "audiences",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Audiences = []string{""} //nolint:staticcheck // Exercises the deprecated field.
			},
		},
		{
			name: "empty-string scope is rejected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "scopes",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Scopes = []string{""}
			},
		},
		{
			name: "malformed resource URI is rejected", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "resources",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.InboundGrants.SPIFFEClientAuth[0].Resources = []string{"not-a-url"}
			},
		},
		{
			name: "valid underscore trust domain", trustDomains: true, clients: true,
			principal: "spiffe://example_org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].TrustDomain = "example_org"
			},
		},
		{
			name: "leading trust-domain dot", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "trustDomain",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].TrustDomain = ".example.org"
			},
		},
		{
			name: "trailing trust-domain dot", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "trustDomain",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].TrustDomain = "example.org."
			},
		},
		{
			name: "leading trust-domain hyphen", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "trustDomain",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].TrustDomain = "-example.org"
			},
		},
		{
			name: "trailing trust-domain hyphen", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "trustDomain",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].TrustDomain = "example.org-"
			},
		},
		{
			name: "consecutive trust-domain dots", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "trustDomain",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].TrustDomain = "example..org"
			},
		},
		{
			name: "three-dot path segment", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/.../agent", shouldAdmit: true,
		},
		{
			name: "dot path segment", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/./agent", errMatch: "principalPattern path must not contain",
		},
		{
			name: "dot-dot path segment", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/../agent", errMatch: "principalPattern path must not contain",
		},
		{
			name: "bare trust-domain principal", trustDomains: true, clients: true,
			principal: "spiffe://example.org", errMatch: "principalPattern",
		},
		{
			// ~ is not a valid SPIFFE path-segment character (verified
			// against go-spiffe's spiffeid.FromString), so a concrete
			// principal containing it must be rejected at admission time,
			// not just by the runtime parser at reconcile time.
			name: "tilde in concrete principal path segment", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent~1", errMatch: "principalPattern",
		},
		{
			name: "tilde in wildcard principal pattern", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent~1/*", errMatch: "principalPattern",
		},
		{
			name: "uppercase trust-domain principal", trustDomains: true, clients: true,
			principal: "spiffe://Example.org/ns/default/agent", errMatch: "principalPattern",
		},
		{
			name: "bundle-endpoint source requires endpoint payload", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent",
			errMatch:  "endpoint configuration must be set if and only if type is 'bundle_endpoint'",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].BundleSource = mcpv1beta1.SPIFFEBundleSourceConfig{
					Type: mcpv1beta1.SPIFFEBundleSourceTypeEndpoint,
				}
			},
		},
		{
			name: "workload-api source rejects endpoint payload", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent",
			errMatch:  "workloadAPI configuration must be set if and only if type is 'workload_api'",
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].BundleSource = mcpv1beta1.SPIFFEBundleSourceConfig{
					Type: mcpv1beta1.SPIFFEBundleSourceTypeWorkloadAPI,
					Endpoint: &mcpv1beta1.SPIFFEBundleEndpointSourceConfig{
						URL: "https://bundle.example.com", Profile: mcpv1beta1.SPIFFEBundleEndpointProfileHTTPSWeb,
					},
				}
			},
		},
		{
			// Covers the deviation from the old commit's shape: the
			// top-level "at least one upstream provider or inbound grant
			// family" rule must also accept a SPIFFE-only config (no
			// upstream providers, no tokenExchange/jwtBearer) — every other
			// case in this file always carries an upstream provider, so
			// without this case the rule change is untested.
			name: "spiffe-only config with no upstream providers is admitted", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.UpstreamProviders = nil
			},
		},
		{
			name: "bundle-endpoint source is admitted", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: func(config *mcpv1beta1.EmbeddedAuthServerConfig) {
				config.SPIFFETrustDomains[0].BundleSource = mcpv1beta1.SPIFFEBundleSourceConfig{
					Type: mcpv1beta1.SPIFFEBundleSourceTypeEndpoint,
					Endpoint: &mcpv1beta1.SPIFFEBundleEndpointSourceConfig{
						URL: "https://bundle.example.com", Profile: mcpv1beta1.SPIFFEBundleEndpointProfileHTTPSWeb,
					},
				}
			},
		},
		{
			name: "ConfigMap name and key accept Kubernetes-valid syntax", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", shouldAdmit: true,
			mutate: fileBundleSource("spire-bundle.prod-1", "trust_bundle.v2-1.json"),
		},
		{
			name: "ConfigMap key rejects a single dot", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "configMapKey",
			mutate: fileBundleSource("spire-bundle", "."),
		},
		{
			name: "ConfigMap key rejects two dots", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "configMapKey",
			mutate: fileBundleSource("spire-bundle", ".."),
		},
		{
			name: "ConfigMap key rejects a two-dot prefix", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "configMapKey",
			mutate: fileBundleSource("spire-bundle", "..bundle"),
		},
		{
			name: "ConfigMap name rejects uppercase", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "configMapName",
			mutate: fileBundleSource("Spire-bundle", "bundle.json"),
		},
		{
			name: "ConfigMap name enforces Kubernetes length limit", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "configMapName",
			mutate: fileBundleSource(strings.Repeat("a", 254), "bundle.json"),
		},
		{
			name: "ConfigMap key rejects slash", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "configMapKey",
			mutate: fileBundleSource("spire-bundle", "path/bundle.json"),
		},
		{
			name: "ConfigMap key enforces Kubernetes length limit", trustDomains: true, clients: true,
			principal: "spiffe://example.org/ns/default/agent", errMatch: "configMapKey",
			mutate: fileBundleSource("spire-bundle", strings.Repeat("a", 254)),
		},
	}

	for i, test := range cases {
		test := test
		It(test.name, func() {
			config := makeAuthConfig(fmt.Sprintf("spiffe-validation-%d", i), test.trustDomains, test.clients, test.principal)
			if test.mutate != nil {
				test.mutate(config.Spec.EmbeddedAuthServer)
			}
			err := k8sClient.Create(ctx, config)
			if test.shouldAdmit {
				Expect(err).NotTo(HaveOccurred(), "expected apiserver to admit config: %s", test.name)
				DeferCleanup(func() { Expect(k8sClient.Delete(ctx, config)).To(Succeed()) })
				return
			}
			Expect(err).To(HaveOccurred(), "expected apiserver to reject config: %s", test.name)
			Expect(err.Error()).To(ContainSubstring(test.errMatch))
		})
	}

	It("defaults grantTypes to token exchange when omitted", func() {
		config := makeAuthConfig("spiffe-grant-types-default", true, true, "spiffe://example.org/ns/default/agent")
		config.Spec.EmbeddedAuthServer.InboundGrants.SPIFFEClientAuth[0].GrantTypes = nil
		Expect(k8sClient.Create(ctx, config)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, config)).To(Succeed()) })

		stored := &mcpv1beta1.MCPExternalAuthConfig{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: config.Name, Namespace: config.Namespace}, stored)).To(Succeed())
		Expect(stored.Spec.EmbeddedAuthServer.InboundGrants.SPIFFEClientAuth[0].GrantTypes).
			To(Equal([]string{"urn:ietf:params:oauth:grant-type:token-exchange"}))
	})
})
