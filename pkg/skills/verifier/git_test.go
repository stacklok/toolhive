// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	cms "github.com/github/smimesign/ietf-cms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreverifier "github.com/stacklok/toolhive-core/container/verifier"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
)

// Fulcio extension OIDs the tests populate: the OIDC issuer
// (1.3.6.1.4.1.57264.1.1, the raw-string form gitsign certificates use), the
// runner environment, and the source repository ref.
var (
	fulcioIssuerOID            = []int{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	fulcioRunnerEnvironmentOID = []int{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	fulcioRepositoryRefOID     = []int{1, 3, 6, 1, 4, 1, 57264, 1, 14}
)

const (
	testGitIssuer = "https://accounts.example.com"
	testGitRef    = "refs/tags/v0.1.0"
	testGitRunner = "github-hosted"
	// testCIWorkloadSAN stands in for a CI workload identity, as opposed to
	// the interactive "dev@example.com" signer the other tests use.
	testCIWorkloadSAN = "ci@example.com"
)

// ciWorkloadExtensions builds the ref and runner-environment extensions a
// Fulcio certificate issued to a CI workload identity carries, DER-encoded
// the way sigstore-go parses them.
func ciWorkloadExtensions(t *testing.T, ref, runner string) []pkix.Extension {
	t.Helper()
	refDER, err := asn1.Marshal(ref)
	require.NoError(t, err)
	runnerDER, err := asn1.Marshal(runner)
	require.NoError(t, err)
	return []pkix.Extension{
		{Id: fulcioRepositoryRefOID, Value: refDER},
		{Id: fulcioRunnerEnvironmentOID, Value: runnerDER},
	}
}

// testCA is a synthetic Fulcio-style CA for signing test certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-fulcio-root"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, key: key}
}

// issueSigningCert issues a short-lived Fulcio-style code-signing
// certificate with the given email SAN and OIDC issuer extension, plus any
// extra extensions (see ciWorkloadExtensions).
func (ca *testCA) issueSigningCert(
	t *testing.T, email string, extra ...pkix.Extension,
) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:   randomSerial(t),
		EmailAddresses: []string{email},
		// Fulcio certificates live for minutes.
		NotBefore:       time.Now().Add(-time.Minute),
		NotAfter:        time.Now().Add(9 * time.Minute),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: append([]pkix.Extension{{Id: fulcioIssuerOID, Value: []byte(testGitIssuer)}}, extra...),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// issueExpiredSigningCert issues a signing certificate whose validity
// window lies entirely in the past.
func (ca *testCA) issueExpiredSigningCert(t *testing.T, email string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:   randomSerial(t),
		EmailAddresses: []string{email},
		NotBefore:      time.Now().Add(-24 * time.Hour),
		NotAfter:       time.Now().Add(-23 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: []pkix.Extension{
			{Id: fulcioIssuerOID, Value: []byte(testGitIssuer)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// randomSerial returns a random certificate serial number, as Fulcio issues.
func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	return serial
}

func (ca *testCA) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// signCommitPayload produces the armored CMS detached signature gitsign
// attaches to commits.
func signCommitPayload(t *testing.T, payload []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := cms.SignDetached(payload, []*x509.Certificate{cert}, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})
}

const testCommitPayload = "tree 0123456789abcdef0123456789abcdef01234567\n" +
	"author Test <dev@example.com> 1700000000 +0000\n" +
	"committer Test <dev@example.com> 1700000000 +0000\n\n" +
	"Signed test commit\n"

func TestVerifyGitSignatureRoundTrip(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert, key := ca.issueSigningCert(t, "dev@example.com")
	payload := []byte(testCommitPayload)
	sig := signCommitPayload(t, payload, cert, key)

	got, err := verifyGitSignature(t.Context(), payload, sig, ca.pool(), x509.NewCertPool())
	require.NoError(t, err, "a signature chaining to the trusted root must verify")
	assert.Equal(t, cert.SerialNumber, got.SerialNumber,
		"the authenticated certificate must be the signing leaf")

	// The identity extracted from the certificate carries the SAN and the
	// Fulcio issuer extension.
	observed, err := gitIdentityFromCertificate(got)
	require.NoError(t, err)
	assert.Equal(t, "dev@example.com", observed.SignerIdentity)
	assert.Equal(t, testGitIssuer, observed.CertIssuer)
}

func TestVerifyGitSignatureRejects(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert, key := ca.issueSigningCert(t, "dev@example.com")
	payload := []byte(testCommitPayload)
	sig := signCommitPayload(t, payload, cert, key)

	t.Run("tampered payload", func(t *testing.T) {
		t.Parallel()
		tampered := []byte(testCommitPayload + "tampered\n")
		_, err := verifyGitSignature(t.Context(), tampered, sig, ca.pool(), x509.NewCertPool())
		require.Error(t, err, "a signature must not verify over modified commit content")
	})

	t.Run("untrusted root", func(t *testing.T) {
		t.Parallel()
		otherCA := newTestCA(t)
		_, err := verifyGitSignature(t.Context(), payload, sig, otherCA.pool(), x509.NewCertPool())
		require.Error(t, err, "a chain to an untrusted root must not verify")
	})

	t.Run("garbage signature", func(t *testing.T) {
		t.Parallel()
		_, err := verifyGitSignature(t.Context(), payload, []byte("not a signature"), ca.pool(), x509.NewCertPool())
		require.Error(t, err)
	})
}

// TestVerifyGitSignatureAcceptsExpiredCertificate pins the current time
// anchoring: verification time is the certificate's own validity window, so
// a certificate that expired long ago still verifies. This is the
// documented assurance gap of the git path (no transparency-log proof of
// signing time — provenance is marked Provisional for it).
//
// TODO(rekor): flip this expectation to require.Error once Rekor
// inclusion-proof validation lands and bounds the replay window.
func TestVerifyGitSignatureAcceptsExpiredCertificate(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert, key := ca.issueExpiredSigningCert(t, "dev@example.com")
	payload := []byte(testCommitPayload)
	sig := signCommitPayload(t, payload, cert, key)

	_, err := verifyGitSignature(t.Context(), payload, sig, ca.pool(), x509.NewCertPool())
	require.NoError(t, err,
		"expired certificates currently verify (validity-window anchoring); see TODO(rekor)")
}

func TestVerifyGitInputGuards(t *testing.T) {
	t.Parallel()
	d := NewDefault(nil)

	_, err := d.VerifyGit(t.Context(), []byte("payload"), nil, nil)
	require.ErrorIs(t, err, ErrUnsigned, "an empty signature is the unsigned case")

	_, err = d.VerifyGit(t.Context(), nil, []byte("sig"), nil)
	require.ErrorIs(t, err, ErrSignatureInvalid, "a signature without payload cannot verify")

	// A syntactically broken signature fails as invalid (the embedded
	// Fulcio pools load fine; parsing fails first).
	_, err = d.VerifyGit(t.Context(), []byte("payload"), []byte("garbage"), nil)
	require.ErrorIs(t, err, ErrSignatureInvalid)
}

func TestGitIdentityMatches(t *testing.T) {
	t.Parallel()
	base := coreverifier.Identity{SignerIdentity: "dev@example.com", CertIssuer: testGitIssuer}

	tests := []struct {
		name     string
		expected *lockfile.Provenance
		want     bool
	}{
		{
			name:     "exact match",
			expected: &lockfile.Provenance{SignerIdentity: "dev@example.com", CertIssuer: testGitIssuer},
			want:     true,
		},
		{
			name:     "identity mismatch",
			expected: &lockfile.Provenance{SignerIdentity: "other@example.com", CertIssuer: testGitIssuer},
			want:     false,
		},
		{
			name:     "issuer mismatch",
			expected: &lockfile.Provenance{SignerIdentity: "dev@example.com", CertIssuer: "https://other"},
			want:     false,
		},
		{
			name: "repository mismatch",
			expected: &lockfile.Provenance{
				SignerIdentity: "dev@example.com",
				CertIssuer:     testGitIssuer,
				RepositoryURI:  "https://github.com/org/repo",
			},
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, gitIdentityMatches(base, tc.expected))
		})
	}
}

func TestVerifyGitEnforcesExpectedIdentity(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert, key := ca.issueSigningCert(t, "dev@example.com")
	payload := []byte(testCommitPayload)
	sig := signCommitPayload(t, payload, cert, key)

	// Exercise the identity path through the internal helpers with the
	// test CA pools (VerifyGit itself pins the embedded Fulcio roots,
	// which a synthetic CA cannot chain to).
	got, err := verifyGitSignature(t.Context(), payload, sig, ca.pool(), x509.NewCertPool())
	require.NoError(t, err)
	observed, err := gitIdentityFromCertificate(got)
	require.NoError(t, err)

	assert.True(t, gitIdentityMatches(observed.Identity, &lockfile.Provenance{
		SignerIdentity: "dev@example.com",
		CertIssuer:     testGitIssuer,
	}))
	assert.False(t, gitIdentityMatches(observed.Identity, &lockfile.Provenance{
		SignerIdentity: "attacker@example.com",
		CertIssuer:     testGitIssuer,
	}))
}

// TestGitCertificateRefAndRunner covers the git path's end of ref/runner
// enforcement: the Fulcio extensions are read off the signing certificate,
// flow into the recorded provenance, and are enforced against a pinned
// entry — while a certificate that carries neither (gitsign from a personal
// OIDC identity) records them empty and stays unconstrained.
func TestGitCertificateRefAndRunner(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	payload := []byte(testCommitPayload)

	t.Run("CI certificate records and enforces both fields", func(t *testing.T) {
		t.Parallel()
		cert, key := ca.issueSigningCert(t, testCIWorkloadSAN, ciWorkloadExtensions(t, testGitRef, testGitRunner)...)
		verified, err := verifyGitSignature(
			t.Context(), payload, signCommitPayload(t, payload, cert, key), ca.pool(), x509.NewCertPool())
		require.NoError(t, err)

		observed, err := gitIdentityFromCertificate(verified)
		require.NoError(t, err)
		assert.Equal(t, testGitRef, observed.RepositoryRef)
		assert.Equal(t, testGitRunner, observed.RunnerEnvironment)

		provenance := resultFromCore(observed, nil).ToLockProvenance()
		require.NotNil(t, provenance)
		assert.Equal(t, testGitRef, provenance.RepositoryRef,
			"the observed ref must reach the lock file, or nothing can be enforced later")
		assert.Equal(t, testGitRunner, provenance.RunnerEnvironment)

		require.NoError(t, checkProvenanceExpectation(observed, NewLockExpectation(provenance)))
		require.ErrorIs(t,
			checkProvenanceExpectation(
				observed, NewLockExpectation(&lockfile.Provenance{RepositoryRef: "refs/heads/attacker"})),
			ErrSignerMismatch)
	})

	t.Run("non-CI certificate carries neither field", func(t *testing.T) {
		t.Parallel()
		cert, key := ca.issueSigningCert(t, "dev@example.com")
		verified, err := verifyGitSignature(
			t.Context(), payload, signCommitPayload(t, payload, cert, key), ca.pool(), x509.NewCertPool())
		require.NoError(t, err)

		observed, err := gitIdentityFromCertificate(verified)
		require.NoError(t, err)
		assert.Empty(t, observed.RepositoryRef)
		assert.Empty(t, observed.RunnerEnvironment)
		require.NoError(t, checkProvenanceExpectation(observed, NewLockExpectation(&lockfile.Provenance{
			SignerIdentity: "dev@example.com",
			CertIssuer:     testGitIssuer,
		})), "an entry pinning neither field must keep verifying")
	})
}

// TestVerifyGitSignatureUsesSignerCertificateTime covers a certificate bag
// with another end-entity certificate ahead of the signer's. The
// verification time and the returned identity must come from the
// certificate named by the SignerInfo, not from the first bag entry.
func TestVerifyGitSignatureUsesSignerCertificateTime(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert, key := ca.issueSigningCert(t, "dev@example.com")
	// An unrelated certificate whose validity window ended long before the
	// signer's began. Anchoring verification time to it would make the
	// signer's certificate appear not yet valid.
	// The bag is a DER SET OF, encoded in sorted order, so pick one that
	// sorts ahead of the signer's certificate.
	var other *x509.Certificate
	for other == nil || bytes.Compare(other.Raw, cert.Raw) >= 0 {
		other, _ = ca.issueExpiredSigningCert(t, "other@example.com")
	}
	payload := []byte(testCommitPayload)

	sd, err := cms.NewSignedData(payload)
	require.NoError(t, err)
	require.NoError(t, sd.Sign([]*x509.Certificate{cert}, key))
	sd.Detached()
	require.NoError(t, sd.SetCertificates([]*x509.Certificate{other, cert}))
	der, err := sd.ToDER()
	require.NoError(t, err)
	sig := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})

	got, err := verifyGitSignature(t.Context(), payload, sig, ca.pool(), x509.NewCertPool())
	require.NoError(t, err, "the signer's own validity window must anchor verification")
	assert.True(t, got.Equal(cert), "the returned certificate must be the signer's")
}

// TestVerifyGitSignatureRejectsMultipleSigners covers a signature with two
// SignerInfos that both verify. Which identity is reported would otherwise
// depend on their order in the CMS structure.
func TestVerifyGitSignatureRejectsMultipleSigners(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	devCert, devKey := ca.issueSigningCert(t, "dev@example.com")
	otherCert, otherKey := ca.issueSigningCert(t, "other@example.com")
	payload := []byte(testCommitPayload)

	sd, err := cms.NewSignedData(payload)
	require.NoError(t, err)
	require.NoError(t, sd.Sign([]*x509.Certificate{otherCert}, otherKey))
	require.NoError(t, sd.Sign([]*x509.Certificate{devCert}, devKey))
	sd.Detached()
	der, err := sd.ToDER()
	require.NoError(t, err)
	sig := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})

	_, err = verifyGitSignature(t.Context(), payload, sig, ca.pool(), x509.NewCertPool())
	require.ErrorContains(t, err, "want exactly one")
}

// TestVerifyGitSignatureRejectsMissingSignerCertificate covers a signature
// whose certificate bag does not contain the signer's certificate.
func TestVerifyGitSignatureRejectsMissingSignerCertificate(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert, key := ca.issueSigningCert(t, "dev@example.com")
	// A different serial number from the signer's, so it cannot match the
	// SignerInfo's issuer-and-serial identifier.
	other, _ := ca.issueExpiredSigningCert(t, "other@example.com")
	payload := []byte(testCommitPayload)

	sd, err := cms.NewSignedData(payload)
	require.NoError(t, err)
	require.NoError(t, sd.Sign([]*x509.Certificate{cert}, key))
	sd.Detached()
	require.NoError(t, sd.SetCertificates([]*x509.Certificate{other}))
	der, err := sd.ToDER()
	require.NoError(t, err)
	sig := pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der})

	_, err = verifyGitSignature(t.Context(), payload, sig, ca.pool(), x509.NewCertPool())
	require.ErrorContains(t, err, "signer's certificate")
}
