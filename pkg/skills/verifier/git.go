// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"

	cms "github.com/github/smimesign/ietf-cms"
	"github.com/github/smimesign/ietf-cms/protocol"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	coreverifier "github.com/stacklok/toolhive-core/container/verifier"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
)

// VerifyGit cryptographically verifies a gitsign commit signature: the CMS
// signature is checked over the commit payload and the signing certificate
// chain is verified against the Fulcio roots in toolhive-core's embedded
// trusted material — no network. A non-nil expected identity must match the
// certificate identity (post-hoc comparison: git signatures have no
// Sigstore bundle to bind a policy into); nil expected is trust on first
// use.
//
// The embedded Rekor transparency-log proof is NOT yet validated — signing
// time is checked against the certificate's own validity window, matching
// gitsign's certificate verifier. Rekor proof validation is a tracked
// follow-up (it requires reconstructing the proof from CMS unsigned
// attributes, which gitsign only exposes internally).
func (*Default) VerifyGit(
	ctx context.Context,
	payload, signature []byte,
	expected *ProvenanceExpectation,
) (*Result, error) {
	// A git commit signature is always certificate-based (gitsign), so a
	// key-pinned expectation cannot apply to one and PublicKey would
	// otherwise be silently ignored — yielding an unsigned or signer-mismatch
	// diagnosis unrelated to the real problem. Lock validation rejects such
	// an entry, but an expectation built in memory never passes through it.
	if keyPinnedExpectation(expected) {
		return nil, errKeyPinnedEntry
	}
	if len(signature) == 0 {
		return nil, fmt.Errorf("%w: commit is not signed", ErrUnsigned)
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: no commit payload to verify", ErrSignatureInvalid)
	}

	roots, intermediates, err := fulcioPools()
	if err != nil {
		return nil, err
	}
	cert, err := verifyGitSignature(ctx, payload, signature, roots, intermediates)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}

	observed, err := gitIdentityFromCertificate(cert)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	if err := checkProvenanceExpectation(observed, expected); err != nil {
		return nil, err
	}
	result := resultFromCore(observed, nil)
	// No transparency-log proof is validated yet (see the doc comment), so
	// git verification carries a documented assurance gap — marked so the
	// lock file shows it rather than implying full verification.
	result.Provisional = true
	return result, nil
}

// verifyGitSignature verifies the CMS (PKCS#7) signature gitsign attaches
// to commits: the armored signature is parsed, the message digest and
// signature are checked over the commit payload, and the signing
// certificate chain is verified against the given pools. It returns the
// certificate the signature was authenticated against.
//
// This mirrors gitsign's own CertVerifier (which wraps a fork of the same
// ietf-cms package) without importing the gitsign module, whose package
// graph compiles cosign and the cloud KMS SDKs into the binary. The
// verification time is anchored inside the signing certificate's own
// validity window — Fulcio certificates live for minutes, so "valid at
// time.Now" would reject every real signature; proving the actual signing
// time is the transparency log's job (tracked follow-up).
//
// Only a signature with exactly one signer is accepted, and both the
// verification time and the returned identity come from that signer's own
// certificate (matched by the SignerInfo's signer identifier), never from
// another entry in the unsigned certificate bag or from the order of
// entries in the CMS structure.
func verifyGitSignature(
	_ context.Context,
	payload, signature []byte,
	roots, intermediates *x509.CertPool,
) (*x509.Certificate, error) {
	// ietf-cms v0.2.0 mutates package-level state during BER decoding
	// (protocol.encodeIndent), so concurrent ParseSignedData calls race.
	// Verification is not hot-path — serialize instead of forking the
	// library like gitsign did.
	cmsMu.Lock()
	defer cmsMu.Unlock()

	der := signature
	if blk, _ := pem.Decode(signature); blk != nil {
		der = blk.Bytes
	}
	signer, err := soleSignerCertificate(der)
	if err != nil {
		return nil, err
	}
	sd, err := cms.ParseSignedData(der)
	if err != nil {
		return nil, fmt.Errorf("parsing CMS signature: %w", err)
	}

	chains, err := sd.VerifyDetached(payload, x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		CurrentTime:   signer.NotBefore.Add(time.Minute),
	})
	if err != nil {
		return nil, fmt.Errorf("verifying signature: %w", err)
	}
	// With exactly one SignerInfo there is exactly one set of chains, and
	// its leaf is the certificate the signature was checked against. It must
	// be the signer certificate the verification time was taken from.
	if len(chains) != 1 || len(chains[0]) == 0 || len(chains[0][0]) == 0 {
		return nil, errors.New("no verified certificate chains returned")
	}
	if !chains[0][0][0].Equal(signer) {
		return nil, errors.New("verified certificate is not the signer's certificate")
	}
	return signer, nil
}

// cmsMu serializes ietf-cms parsing/verification; see verifyGitSignature.
var cmsMu sync.Mutex

// soleSignerCertificate returns the certificate of the only signer of a
// DER-encoded CMS SignedData. It rejects signatures with zero or several
// SignerInfos, and finds the certificate by the SignerInfo's signer
// identifier (issuer and serial number, or subject key identifier) rather
// than by its position in the certificate bag, which the signature does not
// cover. The caller must hold cmsMu.
func soleSignerCertificate(der []byte) (*x509.Certificate, error) {
	ci, err := protocol.ParseContentInfo(der)
	if err != nil {
		return nil, fmt.Errorf("parsing CMS signature: %w", err)
	}
	psd, err := ci.SignedDataContent()
	if err != nil {
		return nil, fmt.Errorf("parsing CMS signature: %w", err)
	}
	if n := len(psd.SignerInfos); n != 1 {
		return nil, fmt.Errorf("signature has %d signers, want exactly one", n)
	}
	certs, err := psd.X509Certificates()
	if err != nil {
		return nil, fmt.Errorf("reading signature certificates: %w", err)
	}
	cert, err := psd.SignerInfos[0].FindCertificate(certs)
	if err != nil {
		return nil, fmt.Errorf("finding the signer's certificate: %w", err)
	}
	return cert, nil
}

// fulcioPools builds root and intermediate certificate pools from the
// Fulcio certificate authorities in the embedded trusted material.
func fulcioPools() (roots, intermediates *x509.CertPool, err error) {
	tm, err := coreverifier.OfflineTrustedMaterial()
	if err != nil {
		return nil, nil, fmt.Errorf("loading trusted material: %w", err)
	}
	roots = x509.NewCertPool()
	intermediates = x509.NewCertPool()
	for _, ca := range tm.FulcioCertificateAuthorities() {
		fulcioCA, ok := ca.(*root.FulcioCertificateAuthority)
		if !ok || fulcioCA.Root == nil {
			continue
		}
		roots.AddCert(fulcioCA.Root)
		for _, intermediate := range fulcioCA.Intermediates {
			intermediates.AddCert(intermediate)
		}
	}
	return roots, intermediates, nil
}

// gitIdentityFromCertificate extracts the signer identity from a gitsign
// certificate, reusing core's identity normalization (GitHub Actions
// workflow paths, issuer extraction) by summarizing the certificate the
// same way sigstore-go does for bundle verification results.
//
// The ref and runner-environment extensions are only present on
// certificates issued to a CI workload identity; a commit signed
// interactively (gitsign with a personal OIDC identity) carries neither, and
// they are recorded empty — which the lock file treats as unconstrained.
func gitIdentityFromCertificate(cert *x509.Certificate) (observedCertificate, error) {
	summary, err := certificate.SummarizeCertificate(cert)
	if err != nil {
		return observedCertificate{}, fmt.Errorf("summarizing certificate: %w", err)
	}
	return observedFromResult(&verify.VerificationResult{
		Signature: &verify.SignatureVerificationResult{Certificate: &summary},
	})
}

// gitIdentityMatches compares the observed certificate identity against the
// lock file's expected provenance — the fields the OCI path binds into its
// Sigstore policy, which git signatures have no policy to bind into.
// SignerIdentity and CertIssuer are always recorded together at
// trust-on-first-use, so an empty expected value there is not a wildcard.
// The pinned ref and runner class are checked separately, by
// checkPinnedCertificateFields, on both paths alike.
func gitIdentityMatches(observed coreverifier.Identity, expected *lockfile.Provenance) bool {
	if observed.SignerIdentity != expected.SignerIdentity {
		return false
	}
	if observed.CertIssuer != expected.CertIssuer {
		return false
	}
	if expected.RepositoryURI != "" && observed.SourceRepositoryURI != expected.RepositoryURI {
		return false
	}
	return true
}
