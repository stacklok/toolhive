// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/stacklok/toolhive/pkg/networking/loopback"
)

// AuthorityMatchesAny reports whether endpointURL's authority (host and port)
// equals the authority of any of operatorURLs. Comparison is case-insensitive
// and normalizes the implicit scheme default port, so "https://idp.example.com"
// and "idp.example.com:443" match. Empty and malformed entries never match.
//
// This is the trust test for endpoints read out of an authorization-server
// metadata document: an AS naming its own authority is still covered by the
// operator's decision to configure it, while an AS naming some other host is
// not (CWE-918).
func AuthorityMatchesAny(endpointURL string, operatorURLs ...string) bool {
	target := canonicalAuthority(endpointURL)
	if target == "" {
		return false
	}
	for _, operatorURL := range operatorURLs {
		if authority := canonicalAuthority(operatorURL); authority != "" && authority == target {
			return true
		}
	}
	return false
}

// canonicalAuthority reduces a URL — or a bare "host:port" authority — to a
// lowercase host:port form suitable for equality comparison. It returns the
// empty string whenever the authority cannot be determined, including when a
// bare host carries no port and no scheme to imply one: callers treat that as
// "does not match", so an undecidable input fails closed.
func canonicalAuthority(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		// Not a full URL. Retry as a bare authority ("idp.example.com:443",
		// "[::1]:8443"), which url.Parse otherwise reads as scheme:opaque or
		// rejects outright.
		u, err = url.Parse("//" + rawURL)
		if err != nil || u.Host == "" {
			return ""
		}
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}

	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case HttpScheme:
			port = "80"
		case HttpsScheme:
			port = "443"
		default:
			return ""
		}
	}
	return net.JoinHostPort(host, port)
}

// TargetIsPrivate reports whether the host in rawURL refers to — or resolves to —
// a private, loopback, or link-local address. It is used to detect when an
// operator has deliberately pointed ToolHive at an internal target, so that
// discovery fetches derived from untrusted server input may also be allowed to
// reach internal addresses for that deployment.
//
// Addresses are classified with IsInternalIP, not IsPrivateIP. IP literals and
// "localhost" are classified without DNS. Hostnames are resolved
// and reported private only if EVERY resolved address is private: the owner of
// the name controls its DNS answers, so a public server must not be able to
// claim the exception by publishing one private record next to its public ones.
// Unparsable input, resolution failure, or an empty answer returns false (treat
// as public — the SSRF guard then stays engaged, failing secure).
//
// A hostname answer can still change between this lookup and a later
// connection. Callers that also connect to the target should veto the result
// when that connection reached a public address.
func TargetIsPrivate(ctx context.Context, rawURL string) bool {
	return targetIsPrivate(ctx, rawURL, net.DefaultResolver.LookupIPAddr)
}

// targetIsPrivate implements TargetIsPrivate with an injectable resolver.
func targetIsPrivate(
	ctx context.Context,
	rawURL string,
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error),
) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if IsLocalhost(host) {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return IsInternalIP(ip)
	}
	addrs, err := lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !IsInternalIP(a.IP) {
			return false
		}
	}
	return true
}

const (
	// ErrPrivateIpAddress is the error returned when the provided URL redirects to a private IP address
	ErrPrivateIpAddress = "the provided URL redirects to a private IP address, which is not allowed"
)

// errPrivateIPAddress is the error AddressReferencesPrivateIp returns for a
// private address, so a dialer can tell a guard refusal from other dial errors.
var errPrivateIPAddress = errors.New(ErrPrivateIpAddress)

// low32EmbeddingPrefixes are the IPv6 prefixes whose addresses carry a full
// IPv4 address in the low 32 bits. An address inside one of these reaches that
// IPv4 through a translator or a dual-stack host, so its true reachability is
// determined by the embedded IPv4, not by the IPv6 form.
//   - 64:ff9b::/96     NAT64 well-known prefix (RFC 6052 §2.2), always a /96
//   - 64:ff9b:1::/96   the /96 sub-prefix of the RFC 8215 local-use 64:ff9b:1::/48
//   - ::/96            IPv4-compatible addresses (RFC 4291 §2.5.5.1, deprecated)
//   - ::ffff:0:0:0/96  IPv4-translated addresses (SIIT, RFC 2765 §2.1)
//
// IPv4-mapped addresses (::ffff:0:0/96) are not listed: net.IP.To4 already
// unwraps them to IPv4.
//
// The rest of the local-use 64:ff9b:1::/48 uses a shorter NAT64 prefix, where
// the embedded IPv4 is NOT in the low 32 bits and cannot be located from the
// address alone. Decoding the low 32 bits there could read attacker-chosen
// suffix bytes and misclassify an internal target as public, so that remainder
// is blocked wholesale via privateIPBlocks to avoid a false-negative bypass.
var low32EmbeddingPrefixes []*net.IPNet

// undecodableEmbeddingBlocks are the privateIPBlocks entries whose addresses
// carry an IPv4 address that cannot be decoded (Teredo, and NAT64 local-use
// outside its /96 sub-prefix). Blocking a dial to them is the safe answer, but
// they may stand for any public IPv4, so IsInternalIP does not count them.
var undecodableEmbeddingBlocks []*net.IPNet

// sixToFourPrefix is the 6to4 prefix 2002::/16 (RFC 3056, deprecated by
// RFC 7526). A 6to4 address embeds a full IPv4 address in bits 16-47
// (2002:aabb:ccdd::/48 encodes aa.bb.cc.dd), so — like NAT64 — its true
// reachability is determined by the embedded IPv4, not by the (global-unicast)
// IPv6 form. Unlike the NAT64 remainder above, this embedding is exact and
// reversible for the whole prefix, so it is decoded rather than blocked
// wholesale (blocking 2002::/16 outright would also reject legitimate public
// 6to4 addresses).
var sixToFourPrefix *net.IPNet

// embeddedIPv4 returns the IPv4 address embedded in ip if ip falls inside one
// of low32EmbeddingPrefixes or the 6to4 prefix, or nil otherwise.
func embeddedIPv4(ip net.IP) net.IP {
	v6 := ip.To16()
	if v6 == nil || ip.To4() != nil {
		return nil
	}
	for _, block := range low32EmbeddingPrefixes {
		if block.Contains(ip) {
			return net.IPv4(v6[12], v6[13], v6[14], v6[15])
		}
	}
	if sixToFourPrefix.Contains(ip) {
		return net.IPv4(v6[2], v6[3], v6[4], v6[5])
	}
	return nil
}

func init() {
	// Non-globally-reachable blocks from the IANA special-purpose registries,
	// plus multicast and deprecated site-local, which IANA lists elsewhere:
	// https://www.iana.org/assignments/iana-ipv4-special-registry
	// https://www.iana.org/assignments/iana-ipv6-special-registry
	//
	// 2001::/23 is blocked whole: the children IANA marks globally reachable
	// (anycast services, AMT, AS112, HIP identifiers) are not public web
	// hosts, so one entry replaces a list of exceptions.
	for _, cidr := range []string{
		"0.0.0.0/8",       // RFC1122 "this host" (incl. 0.0.0.0 unspecified)
		"127.0.0.0/8",     // IPv4 loopback
		"10.0.0.0/8",      // RFC1918
		"172.16.0.0/12",   // RFC1918
		"192.168.0.0/16",  // RFC1918
		"169.254.0.0/16",  // RFC3927 link-local
		"::1/128",         // IPv6 loopback
		"fe80::/10",       // IPv6 link-local
		"fc00::/7",        // IPv6 unique local addr
		"100.64.0.0/10",   // RFC6598 shared address space (CGN)
		"192.0.2.0/24",    // RFC5737 documentation (TEST-NET-1)
		"198.51.100.0/24", // RFC5737 documentation (TEST-NET-2)
		"203.0.113.0/24",  // RFC5737 documentation (TEST-NET-3)
		"224.0.0.0/4",     // IPv4 multicast
		"240.0.0.0/4",     // RFC1112 reserved (Class E), incl. 255.255.255.255 broadcast
		"ff00::/8",        // IPv6 multicast
		"192.0.0.0/24",    // RFC6890 IETF protocol assignments (incl. PCP/TURN anycast)
		"192.88.99.0/24",  // RFC7526 deprecated 6to4 relay anycast
		"198.18.0.0/15",   // RFC2544 benchmarking
		"100::/64",        // RFC6666 discard-only
		"100:0:0:1::/64",  // RFC9780 dummy IPv6 prefix
		"2001::/23",       // RFC2928 IETF protocol assignments (whole block, see above)
		"2001:db8::/32",   // RFC3849 documentation
		"3fff::/20",       // RFC9637 documentation
		"5f00::/16",       // RFC9602 segment routing (SRv6) SIDs
		"fec0::/10",       // RFC3879 deprecated site-local
	} {
		_, block, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(fmt.Errorf("parse error on %q: %w", cidr, err))
		}
		privateIPBlocks = append(privateIPBlocks, block)
	}
	for _, cidr := range []string{
		// NAT64 local-use range (RFC 8215). The 64:ff9b:1::/96 subset is decoded
		// to its embedded IPv4 below; this catch-all blocks the remaining
		// non-/96 embeddings, which cannot be decoded from the address alone.
		"64:ff9b:1::/48",
		// Teredo (RFC 4380). The embedded client IPv4 lives in the low 32 bits
		// but is obfuscated via bitwise NOT (RFC 4380 §4), so — unlike NAT64 and
		// 6to4 — it cannot be reliably decoded from the address alone. Blocked
		// wholesale to avoid a false-negative bypass.
		"2001::/32",
	} {
		_, block, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(fmt.Errorf("parse error on %q: %w", cidr, err))
		}
		privateIPBlocks = append(privateIPBlocks, block)
		undecodableEmbeddingBlocks = append(undecodableEmbeddingBlocks, block)
	}
	for _, cidr := range []string{
		"64:ff9b::/96",    // NAT64 well-known prefix, /96 embedding (RFC 6052)
		"64:ff9b:1::/96",  // /96 sub-prefix of the local-use range (RFC 8215)
		"::/96",           // IPv4-compatible (RFC 4291 §2.5.5.1)
		"::ffff:0:0:0/96", // IPv4-translated (RFC 2765 §2.1)
	} {
		_, block, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(fmt.Errorf("parse error on %q: %w", cidr, err))
		}
		low32EmbeddingPrefixes = append(low32EmbeddingPrefixes, block)
	}
	const sixToFourCIDR = "2002::/16"
	_, sixToFourBlock, err := net.ParseCIDR(sixToFourCIDR)
	if err != nil {
		panic(fmt.Errorf("parse error on %q: %w", sixToFourCIDR, err))
	}
	sixToFourPrefix = sixToFourBlock
}

// IsPrivateIP reports whether ip is a private, loopback, link-local,
// unspecified, or otherwise reserved/non-public address.
//
// NAT64- and 6to4-translated addresses are evaluated by the IPv4 address they
// embed: a NAT64 address whose low 32 bits map to a private/link-local IPv4
// (e.g. 64:ff9b:1::a9fe:a9fe -> 169.254.169.254, the cloud metadata endpoint)
// is treated as private, because behind a NAT64 gateway it reaches exactly
// that internal IPv4, while NAT64 addresses embedding a genuinely public IPv4
// remain allowed. This /96 decoding covers the well-known 64:ff9b::/96
// (RFC 6052) and the 64:ff9b:1::/96 sub-prefix of the RFC 8215 local-use
// range; the rest of 64:ff9b:1::/48 uses a non-/96 embedding that cannot be
// decoded from the address alone and is blocked wholesale (see
// privateIPBlocks). IPv4-compatible (::/96) and IPv4-translated
// (::ffff:0:0:0/96) addresses use the same low-32-bit embedding and are decoded
// the same way. 6to4 addresses (2002::/16, RFC 3056) are decoded too,
// extracting the IPv4 from bits 16-47 (e.g. 2002:a9fe:a9fe:: ->
// 169.254.169.254). Teredo addresses (2001::/32, RFC 4380) obfuscate their
// embedded IPv4 via bitwise NOT and so cannot be decoded from the address
// alone; they are blocked wholesale (see privateIPBlocks).
func IsPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if v4 := embeddedIPv4(ip); v4 != nil {
		return IsPrivateIP(v4)
	}
	for _, block := range privateIPBlocks {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

// IsInternalIP reports whether ip is an internal address for the purpose of
// trusting a target, rather than refusing to dial it. It is IsPrivateIP minus
// the addresses IsPrivateIP counts as private only because their embedded IPv4
// cannot be decoded (see undecodableEmbeddingBlocks): a Teredo or non-/96
// NAT64 local-use address may reach a public host, so it must not mark a
// target as internal.
func IsInternalIP(ip net.IP) bool {
	if embeddedIPv4(ip) == nil {
		for _, block := range undecodableEmbeddingBlocks {
			if block.Contains(ip) {
				return false
			}
		}
	}
	return IsPrivateIP(ip)
}

// AddressReferencesPrivateIp returns an error if the "host:port" address does
// not name a public IP. It is meant for a dialer's Control hook, which receives
// the resolved IP literal, so a host that is not an IP literal is rejected
// rather than treated as public. A zone suffix (fe80::1%eth0) is dropped before
// classifying the address, so it cannot hide a private address. The dialer
// also passes zoned IPv4 forms such as 127.0.0.1%lo0 (from a zoned
// IPv4-mapped literal), which netip would otherwise refuse to parse.
func AddressReferencesPrivateIp(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	host, _, _ = strings.Cut(host, "%")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("refusing to dial %q: not an IP address", host)
	}
	if IsPrivateIP(net.IP(addr.AsSlice())) {
		return errPrivateIPAddress
	}

	return nil
}

// ValidateEndpointURL validates that an endpoint URL is secure
func ValidateEndpointURL(endpoint string) error {
	skipValidation := strings.EqualFold(os.Getenv("INSECURE_DISABLE_URL_VALIDATION"), "true")
	return validateEndpointURLWithSkip(endpoint, skipValidation)
}

// ValidateEndpointURLWithInsecure validates that an endpoint URL is secure, allowing HTTP if insecureAllowHTTP is true
// WARNING: This is insecure and should NEVER be used in production
func ValidateEndpointURLWithInsecure(endpoint string, insecureAllowHTTP bool) error {
	skipValidation := strings.EqualFold(os.Getenv("INSECURE_DISABLE_URL_VALIDATION"), "true")
	return validateEndpointURLWithSkip(endpoint, skipValidation || insecureAllowHTTP)
}

// validateEndpointURLWithSkip requires an absolute HTTP or HTTPS URL with a
// hostname. HTTPS is mandatory except for plain HTTP on a loopback host, which
// is useful for local development. skipValidation is the explicit development
// opt-out and bypasses this check entirely; callers that still need structural
// checks apply them after this returns.
func validateEndpointURLWithSkip(endpoint string, skipValidation bool) error {
	if skipValidation {
		return nil // Skip validation
	}
	u, err := ParseHTTPURL(endpoint)
	if err != nil {
		return fmt.Errorf("endpoint must use HTTPS (or HTTP for localhost): %w", err)
	}
	if u.Scheme == HttpsScheme || IsLocalhost(u.Host) {
		return nil
	}
	return errors.New("endpoint must use HTTPS (or HTTP for localhost)")
}

// ErrURLHostRequired reports a URL that has no hostname. Callers that phrase
// their own host errors, such as the token-endpoint validators, match it with
// errors.Is so the message stays attributable to the field they validate.
var ErrURLHostRequired = errors.New("URL must include a hostname")

// ParseHTTPURL parses an absolute HTTP or HTTPS URL with a hostname.
// Errors omit the input URL because it may contain sensitive parameters.
func ParseHTTPURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid URL")
	}
	if u.Scheme != HttpScheme && u.Scheme != HttpsScheme {
		return nil, errors.New("URL must use HTTP or HTTPS")
	}
	if u.Hostname() == "" {
		return nil, ErrURLHostRequired
	}
	return u, nil
}

// ValidateHTTPSURL checks that rawURL is a valid URL using the https scheme.
// Unlike ValidateEndpointURL, no localhost exception is made — HTTPS is always
// required (suitable for gateway URLs and other production endpoints).
func ValidateHTTPSURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if parsed.Host == "" {
		return fmt.Errorf("URL must include a host: %s", rawURL)
	}
	if parsed.Scheme != HttpsScheme {
		return fmt.Errorf("must use HTTPS, got scheme %q", parsed.Scheme)
	}
	return nil
}

// ValidateIssuerURL validates that an OIDC issuer URL is well-formed and uses
// HTTPS. HTTP is permitted only for localhost (development). Per OIDC Core
// Section 3.1.2.1 and RFC 8414 Section 2, the issuer MUST use the "https"
// scheme.
func ValidateIssuerURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid issuer URL %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return fmt.Errorf("issuer URL must include a host: %s", rawURL)
	}
	if u.Scheme != HttpsScheme && !IsLocalhost(u.Host) {
		return fmt.Errorf("issuer URL must use HTTPS (except localhost for development): %s", rawURL)
	}
	return nil
}

// ValidateLoopbackAddress returns an error if addr (a host:port string) does
// not contain a literal loopback IP address. Both IPv4 (127.x.x.x) and IPv6
// (::1) loopback addresses are accepted. Hostnames (including "localhost") are
// not resolved and will be rejected.
func ValidateLoopbackAddress(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen address %q must be a loopback interface (127.x.x.x or ::1)", addr)
	}
	return nil
}

// IsLocalhost checks if a host is a loopback address (for development).
func IsLocalhost(host string) bool {
	return loopback.IsHost(host)
}

// IsNumericHost reports whether host (without port or brackets) is not an
// IP address net.ParseIP accepts, but its last dot-separated label is a
// decimal number or starts with "0x". System resolvers such as macOS's read
// these names as IPv4 addresses in inet_aton form, so "2130706433",
// "0x7f.1" and "127.1" all reach 127.0.0.1 even though net.ParseIP rejects
// them. No DNS top-level domain looks like this, so SSRF host checks refuse
// such names rather than parse every inet_aton variant.
func IsNumericHost(host string) bool {
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	last := strings.ToLower(labels[len(labels)-1])
	if strings.HasPrefix(last, "0x") {
		return true
	}
	if last == "" {
		return false
	}
	for _, c := range last {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// IsLoopbackHost reports whether the Host header value refers to a loopback
// address. It is intended for DNS-rebinding guards on loopback-only listeners.
// It accepts the hostname "localhost" (case-insensitive), any 127.x.x.x
// address, and the IPv6 loopback ::1. Both plain-host and host:port forms are
// accepted. Hostnames other than "localhost" are NOT resolved.
//
// IPv4-mapped IPv6 literals such as ::ffff:127.0.0.1 are not accepted, nor are
// literals with an IPv6 zone. Go's net.IP reports the mapped form as loopback,
// but a browser treats it as a host of its own, and no client needs it to reach
// a loopback listener.
func IsLoopbackHost(host string) bool {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		// No port present — treat the whole value as the host.
		h = host
		// Strip brackets from bare IPv6 literals like "[::1]".
		if len(h) > 2 && h[0] == '[' && h[len(h)-1] == ']' {
			h = h[1 : len(h)-1]
		}
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.Zone() == "" && !addr.Is4In6() && addr.IsLoopback()
}

// Network isolation log messages. Network isolation is only functional in bridge
// mode; host/none/custom network modes bypass the isolation sidecars entirely, so
// isolation must be dropped for them. These constants are shared across the config
// build, config load, and deploy paths so the wording cannot drift.
const (
	// NetworkIsolationHostDroppedMsg is logged at WARN when isolation was requested
	// but is dropped because the network mode (host/custom) cannot enforce it.
	// Dropping isolation here is a real reduction in confinement.
	NetworkIsolationHostDroppedMsg = "network isolation is not enforced with host/custom networking; " +
		"disabling isolation for this workload (pass --isolate-network=false to opt out explicitly and silence this warning)"
	// NetworkIsolationNoneRedundantMsg is logged at DEBUG when isolation is dropped
	// for the "none" network mode, where it is merely redundant (already maximally confined).
	NetworkIsolationNoneRedundantMsg = "network isolation is redundant with none networking; " +
		"disabling isolation for this workload"
)

// IsBridgeMode reports whether the given network mode is a bridge-style mode
// (""/"bridge"/"default"). Network isolation is only functional in bridge mode:
// it builds a per-workload internal network plus DNS/egress/ingress sidecars, and
// host/none/custom modes bypass those sidecars entirely.
func IsBridgeMode(mode string) bool {
	return mode == "" || mode == "bridge" || mode == "default"
}

// IsURL checks if the input is a valid HTTP or HTTPS URL
func IsURL(input string) bool {
	parsedURL, err := url.Parse(input)
	if err != nil {
		return false
	}
	// Must have HTTP or HTTPS scheme and a valid host
	return (parsedURL.Scheme == HttpScheme || parsedURL.Scheme == HttpsScheme) &&
		parsedURL.Host != "" &&
		parsedURL.Host != "//"
}
