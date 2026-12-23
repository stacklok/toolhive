// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package e2e_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/oauth2-proxy/mockoidc"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/test/e2e"
)

// This spec runs `thv run` with an embedded authorization server, mockoidc as
// its upstream identity provider, and audit enabled with a log file. It logs a
// user in through the auth server, exchanges the code, refreshes the token,
// calls the MCP server with it, and reads the audit log: the auth server's
// login and token events and the MCP events must be in the same log and name
// the same user.
var _ = Describe("Embedded auth server audit", Label("middleware", "audit", "authserver", "e2e"), Serial, func() {
	var (
		config       *e2e.TestConfig
		workloadName string
		tempDir      string
		auditLogFile string
		oidc         *mockoidc.MockOIDC
	)

	BeforeEach(func() {
		config = e2e.NewTestConfig()
		Expect(e2e.CheckTHVBinaryAvailable(config)).To(Succeed())
		workloadName = generateUniqueAuditServerName("authserver-audit")
		tempDir = GinkgoT().TempDir()
		auditLogFile = filepath.Join(tempDir, "audit.log")

		var err error
		oidc, err = mockoidc.Run()
		Expect(err).ToNot(HaveOccurred())
		// Registered only once there is something to shut down, so a failed
		// setup step reports its own error instead of a nil dereference.
		DeferCleanup(oidc.Shutdown)
		oidc.QueueUser(&mockoidc.MockUser{Subject: "e2e-audit-user", Email: "e2e-audit@example.com"})
	})

	It("writes token events to the same audit log as the MCP events", func() {
		port := freeLoopbackPort()
		issuer := fmt.Sprintf("http://127.0.0.1:%d", port)

		By("Seeding a run config for an audited server on a fixed port")
		auditConfigFile := filepath.Join(tempDir, "audit_config.json")
		writeAuditConfig(auditConfigFile, &audit.Config{Component: "authserver-audit-e2e", LogFile: auditLogFile})
		DeferCleanup(func() {
			if config.CleanupAfter {
				Expect(e2e.StopAndRemoveMCPServer(config, workloadName)).To(Succeed())
			}
		})
		e2e.NewTHVCommand(config, "run", "--name", workloadName, "--transport", "streamable-http",
			"--proxy-port", fmt.Sprint(port), "--audit-config", auditConfigFile, "osv").ExpectSuccess()
		Expect(e2e.WaitForMCPServer(config, workloadName, 60*time.Second)).To(Succeed())
		runConfigFile := filepath.Join(tempDir, "run_config.json")
		e2e.NewTHVCommand(config, "export", workloadName, runConfigFile).ExpectSuccess()
		Expect(e2e.StopAndRemoveMCPServer(config, workloadName)).To(Succeed())
		Expect(os.Remove(auditLogFile)).To(Or(Succeed(), MatchError(os.ErrNotExist)))

		By("Adding the embedded auth server and token validation to the run config")
		addEmbeddedAuthServer(runConfigFile, issuer, oidc, tempDir)
		e2e.NewTHVCommand(config, "run", "--from-config", runConfigFile).ExpectSuccess()
		Expect(e2e.WaitForMCPServer(config, workloadName, 60*time.Second)).To(Succeed())

		By("Logging in, exchanging the code and refreshing the token")
		clientID := registerPublicClient(issuer)
		verifier := pkceVerifier()
		code := authorizeThroughMockOIDC(issuer, clientID, verifier)
		tokens := postTokenRequest(issuer, url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
			"redirect_uri": {e2eClientRedirectURI}, "code_verifier": {verifier}, "resource": {issuer},
		})
		refreshed := postTokenRequest(issuer, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)},
			"client_id": {clientID},
		})

		By("Calling the MCP server with the refreshed token")
		callMCPInitialize(issuer+"/mcp", refreshed["access_token"].(string))

		By("Reading the token events and the MCP events from one audit log")
		var events []map[string]any
		Eventually(func() []string {
			events = decodeAuditLog(auditLogFile)
			var types []string
			for _, event := range events {
				types = append(types, fmt.Sprint(event["type"]))
			}
			return types
		}, 10*time.Second, 500*time.Millisecond).Should(ContainElements(
			audit.EventTypeAuthServerUserCreate, audit.EventTypeAuthServerUpstreamLoginComplete,
			audit.EventTypeAuthServerAuthCodeIssue,
			audit.EventTypeAuthServerTokenIssue, audit.EventTypeAuthServerTokenRefresh, audit.EventTypeMCPInitialize))

		var issue, refresh, initialize map[string]any
		for _, event := range events {
			switch event["type"] {
			case audit.EventTypeAuthServerTokenIssue:
				issue = event
			case audit.EventTypeAuthServerTokenRefresh:
				refresh = event
			case audit.EventTypeMCPInitialize:
				initialize = event
			}
		}
		for _, event := range []map[string]any{issue, refresh} {
			Expect(event["outcome"]).To(Equal(audit.OutcomeSuccess))
			Expect(event["component"]).To(Equal("authserver-audit-e2e"),
				"the audit config's component names the auth server's events")
			subjects := event["subjects"].(map[string]any)
			Expect(subjects["issuer"]).To(Equal(issuer))
			Expect(subjects["client_id"]).To(Equal(clientID))
		}
		userID := issue["subjects"].(map[string]any)["user_id"]
		Expect(userID).ToNot(BeEmpty())
		Expect(refresh["subjects"].(map[string]any)["user_id"]).To(Equal(userID))
		Expect(initialize["subjects"].(map[string]any)["user_id"]).To(Equal(userID),
			"the MCP event names the user the token was issued to")
		for _, event := range events {
			switch event["type"] {
			case audit.EventTypeAuthServerUserCreate, audit.EventTypeAuthServerUpstreamLoginComplete,
				audit.EventTypeAuthServerAuthCodeIssue:
				Expect(event["outcome"]).To(Equal(audit.OutcomeSuccess))
				Expect(event["subjects"].(map[string]any)["user_id"]).To(Equal(userID),
					"the login events name the user the token was issued to")
			}
		}

		raw, err := os.ReadFile(auditLogFile)
		Expect(err).ToNot(HaveOccurred())
		for _, secret := range []string{code, verifier, tokens["access_token"].(string),
			tokens["refresh_token"].(string), refreshed["access_token"].(string)} {
			Expect(string(raw)).ToNot(ContainSubstring(secret), "the audit log holds no token, code or verifier")
		}
	})
})

// e2eClientRedirectURI is the loopback redirect URI of the public client the
// spec registers. Nothing listens on it: the spec reads the code from the
// redirect.
const e2eClientRedirectURI = "http://127.0.0.1:9/callback"

// freeLoopbackPort returns a loopback port that was free when it was checked.
func freeLoopbackPort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	Expect(err).ToNot(HaveOccurred())
	port := ln.Addr().(*net.TCPAddr).Port
	Expect(ln.Close()).To(Succeed())
	return port
}

// addEmbeddedAuthServer adds to the exported run config at path an embedded
// auth server issuing for issuer, with oidc as its upstream, and token
// validation of the tokens it issues.
func addEmbeddedAuthServer(path, issuer string, oidc *mockoidc.MockOIDC, tempDir string) {
	data, err := os.ReadFile(path)
	Expect(err).ToNot(HaveOccurred())
	var runConfig map[string]any
	Expect(json.Unmarshal(data, &runConfig)).To(Succeed())

	secretFile := filepath.Join(tempDir, "upstream_client_secret")
	Expect(os.WriteFile(secretFile, []byte(oidc.Config().ClientSecret), 0o600)).To(Succeed())

	runConfig["embedded_auth_server_config"] = map[string]any{
		"schema_version":    "v0.1.0",
		"issuer":            issuer,
		"allowed_audiences": []string{issuer},
		"upstreams": []map[string]any{{
			"name": "mockoidc",
			"type": "oauth2",
			"oauth2_config": map[string]any{
				"authorization_endpoint": oidc.AuthorizationEndpoint(),
				"token_endpoint":         oidc.TokenEndpoint(),
				"client_id":              oidc.Config().ClientID,
				"client_secret_file":     secretFile,
				"redirect_uri":           issuer + "/oauth/callback",
				"scopes":                 []string{"openid", "profile", "email"},
				"userinfo": map[string]any{
					"endpoint_url":  oidc.UserinfoEndpoint(),
					"field_mapping": map[string]any{"subject_fields": []string{"sub", "email"}},
				},
			},
		}},
	}
	runConfig["oidc_config"] = map[string]any{
		"Issuer":            issuer,
		"Audience":          issuer,
		"JWKSURL":           issuer + "/.well-known/jwks.json",
		"ResourceURL":       issuer,
		"AllowPrivateIP":    true,
		"InsecureAllowHTTP": true,
	}

	out, err := json.MarshalIndent(runConfig, "", "  ")
	Expect(err).ToNot(HaveOccurred())
	Expect(os.WriteFile(path, out, 0o600)).To(Succeed())
}

// registerPublicClient registers a public PKCE client at issuer through
// dynamic client registration and returns its client id.
func registerPublicClient(issuer string) string {
	body, err := json.Marshal(map[string]any{
		"redirect_uris":              []string{e2eClientRedirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"scope":                      "openid profile offline_access",
	})
	Expect(err).ToNot(HaveOccurred())
	resp, err := http.Post(issuer+"/oauth/register", "application/json", bytes.NewReader(body))
	Expect(err).ToNot(HaveOccurred())
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	Expect(err).ToNot(HaveOccurred())
	Expect(resp.StatusCode).To(Equal(http.StatusCreated), string(respBody))
	var registered map[string]any
	Expect(json.Unmarshal(respBody, &registered)).To(Succeed())
	clientID, _ := registered["client_id"].(string)
	Expect(clientID).ToNot(BeEmpty())
	return clientID
}

// pkceVerifier returns a fresh PKCE code verifier.
func pkceVerifier() string {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	Expect(err).ToNot(HaveOccurred())
	return base64.RawURLEncoding.EncodeToString(b)
}

// authorizeThroughMockOIDC walks the browser side of a login at issuer for
// clientID (authorize, consent, the upstream login at mockoidc, and the
// callback) and returns the authorization code the server redirects the
// client to.
func authorizeThroughMockOIDC(issuer, clientID, verifier string) string {
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {e2eClientRedirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile offline_access"},
		"state":                 {"e2e-state"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"resource":              {issuer},
	}

	By("Approving the consent page")
	resp, err := client.Get(issuer + "/oauth/authorize?" + query.Encode())
	Expect(err).ToNot(HaveOccurred())
	page, err := io.ReadAll(resp.Body)
	Expect(err).ToNot(HaveOccurred())
	_ = resp.Body.Close()
	Expect(resp.StatusCode).To(Equal(http.StatusOK), string(page))
	handle := regexp.MustCompile(`name="handle" value="([^"]+)"`).FindSubmatch(page)
	Expect(handle).To(HaveLen(2), "consent page has no handle")
	form := url.Values{"handle": {string(handle[1])}, "decision": {"approve"}}
	req, err := http.NewRequest(http.MethodPost, issuer+"/oauth/consent", strings.NewReader(form.Encode()))
	Expect(err).ToNot(HaveOccurred())
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", issuer)
	for _, cookie := range resp.Cookies() {
		req.AddCookie(cookie)
	}
	resp, err = client.Do(req)
	Expect(err).ToNot(HaveOccurred())
	_ = resp.Body.Close()
	Expect(resp.StatusCode).To(Equal(http.StatusSeeOther), "consent redirects to the upstream")
	upstream, err := resp.Location()
	Expect(err).ToNot(HaveOccurred())
	bindingCookies := resp.Cookies()

	By("Logging in at the upstream")
	resp, err = client.Get(upstream.String())
	Expect(err).ToNot(HaveOccurred())
	_ = resp.Body.Close()
	Expect(resp.StatusCode).To(Equal(http.StatusFound), "mockoidc redirects to the callback")
	callback, err := resp.Location()
	Expect(err).ToNot(HaveOccurred())

	By("Following the callback as the browser that started the login")
	req, err = http.NewRequest(http.MethodGet, callback.String(), nil)
	Expect(err).ToNot(HaveOccurred())
	for _, cookie := range bindingCookies {
		req.AddCookie(cookie)
	}
	resp, err = client.Do(req)
	Expect(err).ToNot(HaveOccurred())
	_ = resp.Body.Close()
	Expect(resp.StatusCode).To(Equal(http.StatusSeeOther), "the callback redirects to the client")
	clientRedirect, err := resp.Location()
	Expect(err).ToNot(HaveOccurred())
	code := clientRedirect.Query().Get("code")
	Expect(code).ToNot(BeEmpty())
	return code
}

// postTokenRequest posts form to issuer's token endpoint and returns the
// decoded successful response.
func postTokenRequest(issuer string, form url.Values) map[string]any {
	resp, err := http.PostForm(issuer+"/oauth/token", form)
	Expect(err).ToNot(HaveOccurred())
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	Expect(err).ToNot(HaveOccurred())
	Expect(resp.StatusCode).To(Equal(http.StatusOK), string(body))
	var tokens map[string]any
	Expect(json.Unmarshal(body, &tokens)).To(Succeed())
	Expect(tokens["access_token"]).ToNot(BeEmpty())
	return tokens
}

// callMCPInitialize sends an MCP initialize request to mcpURL with
// accessToken and expects it to succeed.
func callMCPInitialize(mcpURL, accessToken string) {
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26",` +
		`"capabilities":{},"clientInfo":{"name":"authserver-audit-e2e","version":"1.0.0"}}}`
	req, err := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(body))
	Expect(err).ToNot(HaveOccurred())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	Expect(err).ToNot(HaveOccurred())
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	Expect(resp.StatusCode).To(Equal(http.StatusOK), string(respBody))
}

// decodeAuditLog decodes every event in the audit log at path, or none when
// it does not exist yet.
func decodeAuditLog(path string) []map[string]any {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var event map[string]any
		if json.Unmarshal([]byte(line), &event) == nil {
			events = append(events, event)
		}
	}
	return events
}
