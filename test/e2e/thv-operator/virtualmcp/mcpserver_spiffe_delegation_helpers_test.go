// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package virtualmcp

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	delegationTokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"
	delegationTokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	delegationGrantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	// The default maximum lifetime of a delegated token. The operator does not
	// expose it, so the authorization server runs with its built-in default.
	defaultDelegationLifespan = 15 * time.Minute
)

// jwtShaped matches three dot-separated base64url segments starting with the
// JWT header prefix, so an ordinary URL or identifier cannot match.
var jwtShaped = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// subjectTokenOptions describes a token minted by the mock external issuer.
// The mock can add only one extra claim, so scope and actor are exclusive.
type subjectTokenOptions struct {
	subject   string
	mayActSub string
	scope     string
	actor     string
	expiresIn time.Duration
}

// exchangeParams are the request parameters sent by the helper binary. An
// empty podName or clientID means the suite's main client workload.
type exchangeParams struct {
	podName          string
	clientID         string
	method           string
	subjectToken     string
	subjectTokenType string
	scope            string
	actorToken       string
	resources        []string
	audiences        []string
}

// exchangeResult is the HTTP status and raw body of a token endpoint response.
type exchangeResult struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// summary describes a response for an assertion message without its body,
// which may carry an access_token.
func (r exchangeResult) summary() string {
	return fmt.Sprintf("status %d, error %q, error_description %q",
		r.Status, r.field("error"), r.field("error_description"))
}

func (r exchangeResult) field(name string) string {
	body := map[string]any{}
	_ = json.Unmarshal([]byte(r.Body), &body)
	value, _ := body[name].(string)
	return value
}

// numericClaim returns a numeric claim and fails when it is missing or zero.
func numericClaim(claims map[string]any, name string) float64 {
	value, ok := claims[name].(float64)
	gomega.Expect(ok).To(gomega.BeTrue(), "claim %q is missing or not a number", name)
	gomega.Expect(value).To(gomega.BeNumerically(">", 0), "claim %q must be positive", name)
	return value
}

// readFullPodLogs reads the whole container log. The shared helper keeps only
// the last 50 lines, which is too short for leak checks.
func readFullPodLogs(podName, container string) (string, error) {
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return "", fmt.Errorf("load kubeconfig: %w", err)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return "", fmt.Errorf("create clientset: %w", err)
	}
	stream, err := clientset.CoreV1().Pods(defaultNamespace).GetLogs(podName, &corev1.PodLogOptions{
		Container: container,
	}).Stream(ctx)
	if err != nil {
		return "", fmt.Errorf("open log stream: %w", err)
	}
	defer func() { _ = stream.Close() }()
	data, err := io.ReadAll(stream)
	if err != nil {
		return "", fmt.Errorf("read logs: %w", err)
	}
	return string(data), nil
}

// proxyPodNameOnce finds the proxy pod of an MCPServer with a single lookup,
// so a failure dump cannot block when setup never created it.
func proxyPodNameOnce(serverName string) (string, error) {
	deployment := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, types.NamespacedName{Name: serverName, Namespace: defaultNamespace}, deployment); err != nil {
		return "", err
	}
	pods := &corev1.PodList{}
	if err := k8sClient.List(ctx, pods, client.InNamespace(defaultNamespace),
		client.MatchingLabels(deployment.Spec.Selector.MatchLabels)); err != nil {
		return "", err
	}
	for i := range pods.Items {
		if pods.Items[i].DeletionTimestamp == nil && hasContainer(&pods.Items[i], "toolhive") {
			return pods.Items[i].Name, nil
		}
	}
	return "", fmt.Errorf("no proxy pod for %s", serverName)
}

// lastLinesRedacted returns the last n lines with JWT-shaped strings removed.
func lastLinesRedacted(logs string, n int) string {
	lines := strings.Split(logs, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return jwtShaped.ReplaceAllString(strings.Join(lines, "\n"), "[redacted-jwt]")
}
