package verify_go_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	shareRvInfo           = "tendril-share-rv-v1"
	shareClaimInfo        = "tendril-share-claim-v1"
	shareRelayInfo        = "tendril-share-relay-v1-ed25519"
	shareP2pInfo          = "tendril-share-p2p-v1-ed25519"
	shareRoutesDomain     = "tendril-share-routes-v1\x00"
	shareClaimMACDomain   = "tendril-share-claim-mac-v1\x00"
	shareKeyProofDomain   = "tendril-share-key-v1\x00"
	shareMaxURILen        = 1024
	shareMaxWrapperLen    = 2048
	shareMaxActiveShares  = 64
	shareMaxHostNameLen   = 64
	shareMaxHostIDLen     = 256
	shareMaxClaimNameLen  = 64
	shareMaxEndpoints     = 6
	shareMaxHintLen       = 256
	shareMaxU53           = uint64(1)<<53 - 1
	shareHybridSigLen     = 64 + mldsa65.SignatureSize
	shareHybridPubLen     = 32 + mldsa65.PublicKeySize
	shareEd25519B64Len    = 43
	shareEd25519SigB64Len = 86
)

var shareCanonicalParamOrder = map[string]int{
	"v":    0,
	"host": 1,
	"sid":  2,
	"sk":   3,
	"k":    4,
	"sh":   5,
	"id":   6,
	"seq":  7,
	"aud":  8,
	"sub":  9,
	"rp":   10,
	"ep":   11,
	"exp":  12,
	"rq":   13,
}

type shareRotRecord struct {
	Seq            uint64 `json:"seq"`
	PrevSigningPub string `json:"prev_signing_pub"`
	NewSigningPub  string `json:"new_signing_pub"`
	NewStaticPub   string `json:"new_static_pub"`
	TS             string `json:"ts"`
	Sig            string `json:"sig"`
	NewSig         string `json:"new_sig"`
}

type shareVectors struct {
	Constants struct {
		ShareRvInfo            string `json:"share_rv_info"`
		ShareClaimInfo         string `json:"share_claim_info"`
		ShareRelayInfo         string `json:"share_relay_info"`
		ShareP2pInfo           string `json:"share_p2p_info"`
		ShareRoutesDomainHex   string `json:"share_routes_domain_hex"`
		ShareClaimMACDomainHex string `json:"share_claim_mac_domain_hex"`
		ShareKeyProofDomainHex string `json:"share_key_proof_domain_hex"`
		MaxShareURILen         int    `json:"max_share_uri_len"`
		MaxShareWrapperLen     int    `json:"max_share_wrapper_len"`
		MaxActiveShares        int    `json:"max_active_shares"`
	} `json:"constants"`
	SIDCases []struct {
		Name          string `json:"name"`
		SID           string `json:"sid"`
		SIDBytesHex   string `json:"sid_bytes_hex"`
		Valid         bool   `json:"valid"`
		ExpectedError string `json:"expected_error"`
	} `json:"sid_cases"`
	Subkeys []struct {
		Name             string `json:"name"`
		SID              string `json:"sid"`
		SIDBytesHex      string `json:"sid_bytes_hex"`
		SKHex            string `json:"sk_hex"`
		TransportSeedHex string `json:"transport_seed_hex"`
		RendezvousKeyHex string `json:"rendezvous_key_hex"`
		ClaimKeyHex      string `json:"claim_key_hex"`
		RelaySeedHex     string `json:"relay_seed_hex"`
		RelayPubHex      string `json:"relay_pub_hex"`
		P2pSeedHex       string `json:"p2p_seed_hex"`
	} `json:"subkeys"`
	URIs []struct {
		Name             string   `json:"name"`
		Input            string   `json:"input"`
		ExtractedURI     string   `json:"extracted_uri"`
		CanonicalURI     string   `json:"canonical_uri"`
		UriBytesBeforeRs string   `json:"uri_bytes_before_rs"`
		Host             string   `json:"host"`
		SID              string   `json:"sid"`
		SKHex            string   `json:"sk_hex"`
		KHex             string   `json:"k_hex"`
		SHHex            string   `json:"sh_hex"`
		ID               string   `json:"id"`
		Seq              *uint64  `json:"seq"`
		Aud              string   `json:"aud"`
		SubHex           string   `json:"sub_hex"`
		RPHex            string   `json:"rp_hex"`
		EP               []string `json:"ep"`
		Exp              *uint64  `json:"exp"`
		RQ               uint64   `json:"rq"`
		Ed25519SeedHex   string   `json:"ed25519_seed_hex"`
		Ed25519PubHex    string   `json:"ed25519_pub_hex"`
		RsInputHex       string   `json:"rs_input_hex"`
		RsHex            string   `json:"rs_hex"`
	} `json:"uris"`
	URIRejections []struct {
		Name          string `json:"name"`
		Input         string `json:"input"`
		ExpectedError string `json:"expected_error"`
	} `json:"uri_rejections"`
	RotatedRsChecks []struct {
		Name                        string         `json:"name"`
		URI                         string         `json:"uri"`
		IssuanceSigningSeedHex      string         `json:"issuance_signing_seed_hex"`
		IssuanceSigningMLDSASeedHex string         `json:"issuance_signing_mldsa_seed_hex"`
		IssuanceSigningPubHex       string         `json:"issuance_signing_pub_hex"`
		RotatedSigningSeedHex       string         `json:"rotated_signing_seed_hex"`
		RotatedSigningMLDSASeedHex  string         `json:"rotated_signing_mldsa_seed_hex"`
		RotatedSigningPubHex        string         `json:"rotated_signing_pub_hex"`
		RotatedStaticPubHex         string         `json:"rotated_static_pub_hex"`
		RotationRecord              shareRotRecord `json:"rotation_record"`
		ExpectValid                 bool           `json:"expect_valid"`
	} `json:"rotated_rs_checks"`
	ShareClaims []struct {
		Name                    string `json:"name"`
		SID                     string `json:"sid"`
		SIDBytesHex             string `json:"sid_bytes_hex"`
		SKHex                   string `json:"sk_hex"`
		HPostMsg2Hex            string `json:"h_post_msg2_hex"`
		PeerStaticPubHex        string `json:"peer_static_pub_hex"`
		ClaimKeyHex             string `json:"claim_key_hex"`
		ProofInputHex           string `json:"proof_input_hex"`
		ProofHex                string `json:"proof_hex"`
		ProofB64URL             string `json:"proof_b64url"`
		PeerSigningSeedHex      string `json:"peer_signing_seed_hex"`
		PeerSigningMLDSASeedHex string `json:"peer_signing_mldsa_seed_hex"`
		PeerSigningPubHex       string `json:"peer_signing_pub_hex"`
		KeyProofInputHex        string `json:"key_proof_input_hex"`
		KeyProofHex             string `json:"key_proof_hex"`
		KeyProofB64URL          string `json:"key_proof_b64url"`
		ClaimJSON               string `json:"claim_json"`
	} `json:"share_claims"`
}

type shareParsedURI struct {
	extractedURI     string
	uriBytesBeforeRs string
	host             string
	sid              string
	sidBytes         []byte
	sk               []byte
	k                []byte
	sh               []byte
	id               string
	hasID            bool
	seq              *uint64
	aud              string
	sub              []byte
	rp               []byte
	ep               []string
	exp              *uint64
	rq               uint64
	rs               []byte
}

func loadShareVectors(t *testing.T) shareVectors {
	t.Helper()
	var v shareVectors
	loadVector(t, "share.json", &v)
	return v
}

func shareParseID(sid string) ([]byte, error) {
	if len(sid) != 20 || !strings.HasPrefix(sid, "shr_") || !isLowerHex(sid[4:]) {
		return nil, fmt.Errorf("invalid share id %q", sid)
	}
	b, err := hex.DecodeString(sid[4:])
	if err != nil || len(b) != 8 {
		return nil, fmt.Errorf("invalid share id hex %q", sid)
	}
	return b, nil
}

func shareHasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func shareFromHexByte(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return 10 + (b - 'a'), true
	case b >= 'A' && b <= 'F':
		return 10 + (b - 'A'), true
	default:
		return 0, false
	}
}

func sharePctDecodeStrict(s string) (string, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' {
			if i+2 >= len(s) {
				return "", fmt.Errorf("truncated percent encoding")
			}
			hi, ok1 := shareFromHexByte(s[i+1])
			lo, ok2 := shareFromHexByte(s[i+2])
			if !ok1 || !ok2 {
				return "", fmt.Errorf("invalid percent hex")
			}
			out = append(out, (hi<<4)|lo)
			i += 3
		} else {
			out = append(out, s[i])
			i++
		}
	}
	if !utf8.Valid(out) {
		return "", fmt.Errorf("invalid utf-8")
	}
	return string(out), nil
}

func sharePctDecodeSinglePassLossy(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := shareFromHexByte(s[i+1])
			lo, ok2 := shareFromHexByte(s[i+2])
			if ok1 && ok2 {
				out = append(out, (hi<<4)|lo)
				i += 3
				continue
			}
		}
		out = append(out, s[i])
		i++
	}
	return string(out)
}

func sharePctEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func shareDecodeB64Exact(s string, wantChars, wantBytes int) ([]byte, error) {
	if len(s) != wantChars {
		return nil, fmt.Errorf("b64url len %d, want %d", len(s), wantChars)
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != wantBytes {
		return nil, fmt.Errorf("invalid strict b64url")
	}
	return b, nil
}

func shareParsePosU53(raw string) (uint64, error) {
	if raw == "" || raw[0] == '0' {
		return 0, fmt.Errorf("invalid positive u53 %q", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("non-digit in u53 %q", raw)
		}
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || v < 1 || v > shareMaxU53 {
		return 0, fmt.Errorf("u53 out of range %q", raw)
	}
	return v, nil
}

func shareParseSeq(raw string) (uint64, error) {
	if raw == "" {
		return 0, fmt.Errorf("empty seq")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("non-digit in seq %q", raw)
		}
	}
	return strconv.ParseUint(raw, 10, 64)
}

func shareASCIIToLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func shareIsHostChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		b == '.' || b == '-' || b == '_'
}

func shareIsIrohIDChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		b == '-' || b == '_'
}

func shareParsePort(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0
}

func shareCanonicalIP(addr netip.Addr) netip.Addr {
	if !addr.Is6() {
		return addr
	}
	b := addr.As16()
	var s [8]uint16
	for i := 0; i < 8; i++ {
		s[i] = binary.BigEndian.Uint16(b[2*i : 2*i+2])
	}
	v4Tail := func() netip.Addr {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	switch {
	case s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff:
		return v4Tail()
	case s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0:
		return v4Tail()
	case s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0:
		return v4Tail()
	case s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 && (s[6] != 0 || s[7] > 1):
		return v4Tail()
	case s[0] == 0x2002:
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
	default:
		return addr
	}
}

func shareIsBlockedIP(addr netip.Addr) bool {
	addr = shareCanonicalIP(addr)
	if addr.Is4() {
		o := addr.As4()
		return addr.IsUnspecified() ||
			addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() ||
			addr.IsMulticast() ||
			o == [4]byte{255, 255, 255, 255} ||
			o[0] == 0 ||
			o[0] >= 240
	}
	b := addr.As16()
	var s [8]uint16
	for i := 0; i < 8; i++ {
		s[i] = binary.BigEndian.Uint16(b[2*i : 2*i+2])
	}
	awsMetadata := s == [8]uint16{0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254}
	linkLocal := (s[0] & 0xffc0) == 0xfe80
	nat64Local := s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001
	siteLocal := (s[0] & 0xffc0) == 0xfec0
	teredo := s[0] == 0x2001 && s[1] == 0
	return addr.IsUnspecified() || addr.IsMulticast() || awsMetadata || linkLocal || nat64Local || siteLocal || teredo
}

func shareIsLoopbackHost(bareHost string) bool {
	clean := strings.TrimRight(bareHost, ".")
	if shareASCIIToLower(clean) == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(clean)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.IsLoopback() || (addr.Is4In6() && addr.Unmap().IsLoopback())
}

func shareSplitAuthorityHostPort(authority string) (bareHost string, isIPv6 bool, portStr string, hasPort bool, ok bool) {
	if authority == "" {
		return "", false, "", false, false
	}
	if strings.HasPrefix(authority, "[") {
		inner, after, found := strings.Cut(authority[1:], "]")
		if !found {
			return "", false, "", false, false
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", false, "", false, false
		}
		if after == "" {
			return inner, true, "", false, true
		}
		if strings.HasPrefix(after, ":") {
			return inner, true, after[1:], true, true
		}
		return "", false, "", false, false
	}
	if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		h := authority[:i]
		if strings.Contains(h, ":") {
			return "", false, "", false, false
		}
		return h, false, authority[i+1:], true, true
	}
	return authority, false, "", false, true
}

func shareValidateHost(bareHost string, isIPv6 bool) bool {
	trimmed := strings.TrimRight(bareHost, ".")
	if bareHost == "" || trimmed == "" {
		return false
	}
	if !isIPv6 {
		for i := 0; i < len(bareHost); i++ {
			if !shareIsHostChar(bareHost[i]) {
				return false
			}
		}
	}
	if shareASCIIToLower(trimmed) == "metadata.google.internal" {
		return false
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		if addr.Zone() != "" || shareIsBlockedIP(addr) {
			return false
		}
	}
	return true
}

func shareIsValidURLHint(rawURL, secureScheme, loopbackScheme string) bool {
	if rawURL == "" || shareHasControlChars(rawURL) || strings.ContainsAny(rawURL, " \t\r\n\f\v#@\\") {
		return false
	}
	var isInsecure bool
	var rest string
	switch {
	case strings.HasPrefix(rawURL, secureScheme):
		isInsecure = false
		rest = rawURL[len(secureScheme):]
	case strings.HasPrefix(rawURL, loopbackScheme):
		isInsecure = true
		rest = rawURL[len(loopbackScheme):]
	default:
		return false
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		authority = rest[:i]
	}
	bareHost, isIPv6, portStr, hasPort, ok := shareSplitAuthorityHostPort(authority)
	if !ok || (hasPort && !shareParsePort(portStr)) || !shareValidateHost(bareHost, isIPv6) {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if h := strings.TrimRight(u.Hostname(), "."); h != "" {
		if shareASCIIToLower(h) == "metadata.google.internal" {
			return false
		}
		if addr, err := netip.ParseAddr(h); err == nil && (addr.Zone() != "" || shareIsBlockedIP(addr)) {
			return false
		}
	}
	if isInsecure && !shareIsLoopbackHost(bareHost) {
		return false
	}
	return true
}

func shareIsValidHostPortHint(target string) bool {
	if target == "" || shareHasControlChars(target) || strings.ContainsAny(target, " \t\r\n\f\v") {
		return false
	}
	if ap, err := netip.ParseAddrPort(target); err == nil {
		return ap.Port() > 0 && ap.Addr().Zone() == "" && !shareIsBlockedIP(ap.Addr())
	}
	i := strings.LastIndexByte(target, ':')
	if i <= 0 {
		return false
	}
	host := target[:i]
	portStr := target[i+1:]
	if strings.ContainsAny(host, ":/?#@[]") || !shareParsePort(portStr) {
		return false
	}
	return shareValidateHost(host, false)
}

func shareIsValidWtHint(rawURL string) bool {
	if rawURL == "" || shareHasControlChars(rawURL) || strings.ContainsAny(rawURL, " \t\r\n\f\v#@\\") {
		return false
	}
	rest, ok := strings.CutPrefix(rawURL, "wt://")
	if !ok {
		return false
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		authority = rest[:i]
	}
	bareHost, isIPv6, portStr, hasPort, ok := shareSplitAuthorityHostPort(authority)
	if !ok || !hasPort || !shareParsePort(portStr) || !shareValidateHost(bareHost, isIPv6) {
		return false
	}
	u, err := url.Parse("https://" + rest)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if h := strings.TrimRight(u.Hostname(), "."); h != "" {
		if shareASCIIToLower(h) == "metadata.google.internal" {
			return false
		}
		if addr, err := netip.ParseAddr(h); err == nil && (addr.Zone() != "" || shareIsBlockedIP(addr)) {
			return false
		}
	}
	if _, query, hasQuery := strings.Cut(rest, "?"); hasQuery {
		val, ok := strings.CutPrefix(query, "certhash=")
		if !ok {
			return false
		}
		if _, err := shareDecodeB64Exact(val, shareEd25519B64Len, 32); err != nil {
			return false
		}
	}
	return true
}

func shareIsValidIrohHint(rest string) bool {
	if rest == "" || strings.Contains(rest, "#") {
		return false
	}
	nodeID, query, hasQuery := strings.Cut(rest, "?")
	if nodeID == "" || nodeID == "v2" {
		return false
	}
	for i := 0; i < len(nodeID); i++ {
		if !shareIsIrohIDChar(nodeID[i]) {
			return false
		}
	}
	if hasQuery && query != "" {
		for _, pair := range strings.Split(query, "&") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				return false
			}
			switch k {
			case "addr":
				ap, err := netip.ParseAddrPort(v)
				if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || shareIsBlockedIP(ap.Addr()) {
					return false
				}
			case "relay":
				if !shareIsValidURLHint(v, "https://", "http://") {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

func shareRelayURLPath(ep string) (string, bool) {
	raw := strings.TrimPrefix(ep, "relay:")
	if !strings.HasPrefix(raw, "wss://") && !strings.HasPrefix(raw, "ws://") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	return u.ResolveReference(&url.URL{}).Path, true
}

func shareIsV2RelayHint(ep string) bool {
	p, ok := shareRelayURLPath(ep)
	return ok && p == "/v2/relay"
}

func shareNeedsRelayPub(ep string) bool {
	p, ok := shareRelayURLPath(ep)
	return ok && p != "/v2/relay"
}

func shareIsV2P2pHint(ep string) bool {
	cand := strings.TrimPrefix(ep, "p2p:")
	rest, ok := strings.CutPrefix(cand, "iroh://")
	if !ok {
		return false
	}
	nodeID, _, _ := strings.Cut(rest, "?")
	return nodeID == "v2"
}

func shareIsValidHint(h string) bool {
	if len(h) == 0 || len(h) > shareMaxHintLen || !utf8.ValidString(h) || shareHasControlChars(h) {
		return false
	}
	if strings.Contains(h, "#") || strings.Contains(h, "@") || strings.ContainsAny(h, " \t\r\n\f\v") {
		return false
	}
	lower := shareASCIIToLower(h)
	if strings.HasPrefix(lower, "local:") ||
		strings.HasPrefix(lower, "unix://") ||
		strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "file:") ||
		strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") {
		return false
	}
	if shareIsV2RelayHint(h) || shareIsV2P2pHint(h) {
		return false
	}
	switch {
	case strings.HasPrefix(h, "wt://"):
		return shareIsValidWtHint(h)
	case strings.HasPrefix(h, "relay:"):
		return shareIsValidURLHint(strings.TrimPrefix(h, "relay:"), "wss://", "ws://")
	case strings.HasPrefix(h, "wss://") || strings.HasPrefix(h, "ws://"):
		return shareIsValidURLHint(h, "wss://", "ws://")
	case strings.HasPrefix(h, "broker+"):
		return shareIsValidURLHint(strings.TrimPrefix(h, "broker+"), "wss://", "ws://")
	case strings.HasPrefix(h, "direct:"):
		return shareIsValidHostPortHint(strings.TrimPrefix(h, "direct:"))
	case strings.HasPrefix(h, "overlay://"):
		return shareIsValidHostPortHint(strings.TrimPrefix(h, "overlay://"))
	}
	irohCand := strings.TrimPrefix(h, "p2p:")
	if rest, ok := strings.CutPrefix(irohCand, "iroh://"); ok {
		return shareIsValidIrohHint(rest)
	}
	return shareIsValidHostPortHint(h)
}

var (
	shareEd25519P, shareEd25519D = func() (*big.Int, *big.Int) {
		p := new(big.Int).Lsh(big.NewInt(1), 255)
		p.Sub(p, big.NewInt(19))
		num := new(big.Int).Sub(p, big.NewInt(121665))
		denInv := new(big.Int).ModInverse(big.NewInt(121666), p)
		d := new(big.Int).Mul(num, denInv)
		d.Mod(d, p)
		return p, d
	}()
	shareEd25519TorsionHex = [...]string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	}
)

func shareIsValidEd25519Pub(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	bHex := hex.EncodeToString(b)
	for _, weak := range shareEd25519TorsionHex {
		if bHex == weak {
			return false
		}
	}
	signBit := (b[31] >> 7) & 1
	var yBE [32]byte
	for i := 0; i < 32; i++ {
		yBE[31-i] = b[i]
	}
	yBE[0] &^= 0x80
	y := new(big.Int).SetBytes(yBE[:])
	if y.Cmp(shareEd25519P) >= 0 {
		return false
	}
	one := big.NewInt(1)
	if y.Cmp(one) == 0 && signBit == 1 {
		return false
	}
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, shareEd25519P)
	u := new(big.Int).Sub(y2, one)
	u.Mod(u, shareEd25519P)
	v := new(big.Int).Mul(shareEd25519D, y2)
	v.Add(v, one)
	v.Mod(v, shareEd25519P)
	vInv := new(big.Int).ModInverse(v, shareEd25519P)
	if vInv == nil {
		return false
	}
	x2 := new(big.Int).Mul(u, vInv)
	x2.Mod(x2, shareEd25519P)
	if x2.Sign() == 0 && signBit == 1 {
		return false
	}
	return new(big.Int).ModSqrt(x2, shareEd25519P) != nil
}

func shareExtractURI(raw string) (string, error) {
	if len(raw) > shareMaxWrapperLen {
		return "", fmt.Errorf("raw wrapper exceeds %d bytes", shareMaxWrapperLen)
	}
	lowerRaw := shareASCIIToLower(raw)
	extracted := raw
	if strings.HasPrefix(lowerRaw, "#") || strings.HasPrefix(lowerRaw, "http://") || strings.HasPrefix(lowerRaw, "https://") {
		idx := strings.IndexByte(raw, '#')
		if idx < 0 {
			return "", fmt.Errorf("wrapper missing fragment")
		}
		prefix := raw[:idx]
		lowerPrefix := shareASCIIToLower(prefix)
		if strings.Contains(lowerPrefix, "tendril://share") || strings.Contains(lowerPrefix, "sk=") {
			return "", fmt.Errorf("share secret leaked before fragment")
		}
		decodedPrefix := shareASCIIToLower(sharePctDecodeSinglePassLossy(prefix))
		if strings.Contains(decodedPrefix, "tendril://share") || strings.Contains(decodedPrefix, "sk=") {
			return "", fmt.Errorf("percent-encoded share secret leaked before fragment")
		}
		extracted = raw[idx+1:]
	}
	if len(extracted) > shareMaxURILen {
		return "", fmt.Errorf("extracted share URI exceeds %d bytes", shareMaxURILen)
	}
	if !strings.HasPrefix(extracted, "tendril://share?") {
		return "", fmt.Errorf("missing tendril://share? prefix")
	}
	return extracted, nil
}

func shareParseURI(raw string) (*shareParsedURI, error) {
	extracted, err := shareExtractURI(raw)
	if err != nil {
		return nil, err
	}
	rsIdx := strings.LastIndex(extracted, "&rs=")
	if rsIdx < 0 || len(extracted)-rsIdx != 4+shareEd25519SigB64Len {
		return nil, fmt.Errorf("missing or malformed mandatory trailing rs")
	}
	prefix := extracted[:rsIdx]
	rsB64 := extracted[rsIdx+4:]
	rsBytes, err := shareDecodeB64Exact(rsB64, shareEd25519SigB64Len, ed25519.SignatureSize)
	if err != nil {
		return nil, fmt.Errorf("invalid rs: %w", err)
	}

	query, ok := strings.CutPrefix(prefix, "tendril://share?")
	if !ok || query == "" {
		return nil, fmt.Errorf("missing query")
	}
	params := map[string]string{}
	prevIdx := -1
	lastKey := ""
	for _, pair := range strings.Split(query, "&") {
		k, val, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, fmt.Errorf("malformed query pair")
		}
		idx, known := shareCanonicalParamOrder[k]
		if !known {
			return nil, fmt.Errorf("unknown query parameter %q", k)
		}
		if idx <= prevIdx {
			return nil, fmt.Errorf("out-of-order or duplicate parameter %q", k)
		}
		prevIdx = idx
		lastKey = k
		params[k] = val
	}
	if lastKey != "rq" {
		return nil, fmt.Errorf("rq must immediately precede rs")
	}
	if params["v"] != "1" {
		return nil, fmt.Errorf("unsupported version %q", params["v"])
	}
	hostRaw, ok := params["host"]
	if !ok {
		return nil, fmt.Errorf("missing host")
	}
	host, err := sharePctDecodeStrict(hostRaw)
	if err != nil || len(host) == 0 || len(host) > shareMaxHostNameLen || shareHasControlChars(host) {
		return nil, fmt.Errorf("invalid host")
	}
	sid, ok := params["sid"]
	if !ok {
		return nil, fmt.Errorf("missing sid")
	}
	sidBytes, err := shareParseID(sid)
	if err != nil {
		return nil, err
	}
	sk, err := shareDecodeB64Exact(params["sk"], shareEd25519B64Len, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid sk: %w", err)
	}
	kBytes, err := shareDecodeB64Exact(params["k"], shareEd25519B64Len, 32)
	if err != nil || !gv2ValidX25519Pub(kBytes) {
		return nil, fmt.Errorf("invalid host static key k")
	}
	shBytes, err := shareDecodeB64Exact(params["sh"], shareEd25519B64Len, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid sh: %w", err)
	}

	out := &shareParsedURI{
		extractedURI:     extracted,
		uriBytesBeforeRs: prefix,
		host:             host,
		sid:              sid,
		sidBytes:         sidBytes,
		sk:               sk,
		k:                kBytes,
		sh:               shBytes,
		rs:               rsBytes,
	}

	if idRaw, exists := params["id"]; exists {
		idVal, err := sharePctDecodeStrict(idRaw)
		if err != nil || len(idVal) == 0 || len(idVal) > shareMaxHostIDLen || shareHasControlChars(idVal) || strings.Contains(idVal, "#") {
			return nil, fmt.Errorf("invalid id")
		}
		out.id = idVal
		out.hasID = true
	}
	if seqRaw, exists := params["seq"]; exists {
		seqVal, err := shareParseSeq(seqRaw)
		if err != nil {
			return nil, err
		}
		out.seq = &seqVal
	}

	audRaw, hasAud := params["aud"]
	subRaw, hasSub := params["sub"]
	switch {
	case !hasAud || audRaw == "any":
		if hasSub {
			return nil, fmt.Errorf("sub forbidden for any audience")
		}
		out.aud = "any"
	case audRaw == "claim":
		if hasSub {
			return nil, fmt.Errorf("sub forbidden for claim audience")
		}
		out.aud = "claim"
	case audRaw == "device":
		if !hasSub {
			return nil, fmt.Errorf("sub required for device audience")
		}
		subBytes, err := shareDecodeB64Exact(subRaw, shareEd25519B64Len, 32)
		if err != nil || !gv2ValidX25519Pub(subBytes) {
			return nil, fmt.Errorf("invalid device sub")
		}
		out.aud = "device"
		out.sub = subBytes
	case audRaw == "anchor":
		if !hasSub {
			return nil, fmt.Errorf("sub required for anchor audience")
		}
		subBytes, err := shareDecodeB64Exact(subRaw, shareEd25519B64Len, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid anchor sub")
		}
		out.aud = "anchor"
		out.sub = subBytes
	default:
		return nil, fmt.Errorf("unknown aud %q", audRaw)
	}

	if rpRaw, exists := params["rp"]; exists {
		rpBytes, err := shareDecodeB64Exact(rpRaw, shareEd25519B64Len, 32)
		if err != nil || !shareIsValidEd25519Pub(rpBytes) {
			return nil, fmt.Errorf("invalid rp")
		}
		out.rp = rpBytes
	}

	hasV1Relay := false
	if epRaw, exists := params["ep"]; exists {
		if epRaw == "" {
			return nil, fmt.Errorf("empty ep")
		}
		parts := strings.Split(epRaw, ",")
		if len(parts) > shareMaxEndpoints {
			return nil, fmt.Errorf("too many endpoints: %d", len(parts))
		}
		for _, part := range parts {
			if part == "" {
				return nil, fmt.Errorf("empty endpoint entry")
			}
			h, err := sharePctDecodeStrict(part)
			if err != nil || !shareIsValidHint(h) {
				return nil, fmt.Errorf("invalid endpoint hint %q", part)
			}
			if shareNeedsRelayPub(h) {
				hasV1Relay = true
			}
			out.ep = append(out.ep, h)
		}
	}
	if hasV1Relay != (out.rp != nil) {
		return nil, fmt.Errorf("rp presence mismatch with /v1/relay hints")
	}

	if expRaw, exists := params["exp"]; exists {
		expVal, err := shareParsePosU53(expRaw)
		if err != nil {
			return nil, err
		}
		out.exp = &expVal
	}
	rqVal, err := shareParsePosU53(params["rq"])
	if err != nil {
		return nil, err
	}
	out.rq = rqVal
	return out, nil
}

func shareEncodeCanonicalPrefix(u *shareParsedURI) string {
	b64 := base64.RawURLEncoding.EncodeToString
	var sb strings.Builder
	sb.WriteString("tendril://share?v=1&host=")
	sb.WriteString(sharePctEncode(u.host))
	sb.WriteString("&sid=")
	sb.WriteString(u.sid)
	sb.WriteString("&sk=")
	sb.WriteString(b64(u.sk))
	sb.WriteString("&k=")
	sb.WriteString(b64(u.k))
	sb.WriteString("&sh=")
	sb.WriteString(b64(u.sh))
	if u.hasID {
		sb.WriteString("&id=")
		sb.WriteString(sharePctEncode(u.id))
	}
	if u.seq != nil {
		sb.WriteString("&seq=")
		sb.WriteString(strconv.FormatUint(*u.seq, 10))
	}
	if u.aud != "any" {
		sb.WriteString("&aud=")
		sb.WriteString(u.aud)
	}
	if len(u.sub) > 0 {
		sb.WriteString("&sub=")
		sb.WriteString(b64(u.sub))
	}
	if len(u.rp) > 0 {
		sb.WriteString("&rp=")
		sb.WriteString(b64(u.rp))
	}
	if len(u.ep) > 0 {
		sb.WriteString("&ep=")
		encoded := make([]string, len(u.ep))
		for i, h := range u.ep {
			encoded[i] = sharePctEncode(h)
		}
		sb.WriteString(strings.Join(encoded, ","))
	}
	if u.exp != nil {
		sb.WriteString("&exp=")
		sb.WriteString(strconv.FormatUint(*u.exp, 10))
	}
	sb.WriteString("&rq=")
	sb.WriteString(strconv.FormatUint(u.rq, 10))
	return sb.String()
}

func shareRebuildHybridPub(t *testing.T, edSeedHex, mldsaSeedHex string) (ed25519.PrivateKey, *mldsa65.PrivateKey, []byte) {
	t.Helper()
	edKey := ed25519.NewKeyFromSeed(mustHex(t, edSeedHex))
	var mldsaSeed [mldsa65.SeedSize]byte
	copy(mldsaSeed[:], mustHex(t, mldsaSeedHex))
	mldsaPK, mldsaSK := mldsa65.NewKeyFromSeed(&mldsaSeed)
	pub := make([]byte, 0, shareHybridPubLen)
	pub = append(pub, edKey.Public().(ed25519.PublicKey)...)
	pub = append(pub, mldsaPK.Bytes()...)
	return edKey, mldsaSK, pub
}

func shareVerifyDualRotation(t *testing.T, rec shareRotRecord, wantPrevPub, wantNewPub, wantNewStatic []byte) {
	t.Helper()
	prevPub := mustB64URL(t, rec.PrevSigningPub)
	newPub := mustB64URL(t, rec.NewSigningPub)
	newStatic := mustB64URL(t, rec.NewStaticPub)
	sig := mustB64URL(t, rec.Sig)
	newSig := mustB64URL(t, rec.NewSig)
	if !bytes.Equal(prevPub, wantPrevPub) {
		t.Fatalf("rotation prev_signing_pub mismatch")
	}
	if !bytes.Equal(newPub, wantNewPub) {
		t.Fatalf("rotation new_signing_pub mismatch")
	}
	if !bytes.Equal(newStatic, wantNewStatic) {
		t.Fatalf("rotation new_static_pub mismatch")
	}
	parsedTS, err := parseStrictUTC(rec.TS)
	if err != nil {
		t.Fatalf("rotation ts: %v", err)
	}
	var seqB, tsB [8]byte
	binary.BigEndian.PutUint64(seqB[:], rec.Seq)
	binary.BigEndian.PutUint64(tsB[:], uint64(parsedTS.Unix()))

	var prevBuf bytes.Buffer
	prevBuf.WriteString("tendril-rot-v1\x00")
	prevBuf.Write(seqB[:])
	prevBuf.Write(prevPub)
	prevBuf.Write(newPub)
	prevBuf.Write(newStatic)
	prevBuf.Write(tsB[:])
	if prevBuf.Len() != 4031 {
		t.Fatalf("rotation prev signed bytes = %d, want 4031", prevBuf.Len())
	}
	if err := verifyHybridSig(prevPub, prevBuf.Bytes(), sig); err != nil {
		t.Fatalf("rotation sig invalid: %v", err)
	}

	var newBuf bytes.Buffer
	newBuf.WriteString("tendril-rotation-new-v1\x00")
	newBuf.Write(seqB[:])
	newBuf.Write(prevPub)
	newBuf.Write(newPub)
	newBuf.Write(newStatic)
	newBuf.Write(tsB[:])
	if newBuf.Len() != 4040 {
		t.Fatalf("rotation new signed bytes = %d, want 4040", newBuf.Len())
	}
	if err := verifyHybridSig(newPub, newBuf.Bytes(), newSig); err != nil {
		t.Fatalf("rotation new_sig invalid: %v", err)
	}
}

func TestShareConstants(t *testing.T) {
	v := loadShareVectors(t)
	c := v.Constants
	if c.ShareRvInfo != shareRvInfo ||
		c.ShareClaimInfo != shareClaimInfo ||
		c.ShareRelayInfo != shareRelayInfo ||
		c.ShareP2pInfo != shareP2pInfo {
		t.Fatalf("hkdf info constants mismatch: %+v", c)
	}
	if string(mustHex(t, c.ShareRoutesDomainHex)) != shareRoutesDomain || len(shareRoutesDomain) != 24 {
		t.Fatalf("share routes domain mismatch")
	}
	if string(mustHex(t, c.ShareClaimMACDomainHex)) != shareClaimMACDomain || len(shareClaimMACDomain) != 27 {
		t.Fatalf("share claim mac domain mismatch")
	}
	if string(mustHex(t, c.ShareKeyProofDomainHex)) != shareKeyProofDomain || len(shareKeyProofDomain) != 21 {
		t.Fatalf("share key proof domain mismatch")
	}
	if c.MaxShareURILen != shareMaxURILen ||
		c.MaxShareWrapperLen != shareMaxWrapperLen ||
		c.MaxActiveShares != shareMaxActiveShares {
		t.Fatalf("share numeric bounds mismatch: %+v", c)
	}
}

func TestShareIDs(t *testing.T) {
	v := loadShareVectors(t)
	if len(v.SIDCases) == 0 {
		t.Fatal("expected sid_cases")
	}
	for _, c := range v.SIDCases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := shareParseID(c.SID)
			if c.Valid {
				if err != nil {
					t.Fatalf("unexpected error for %q: %v", c.SID, err)
				}
				if hex.EncodeToString(got) != c.SIDBytesHex {
					t.Fatalf("sid bytes = %x, want %s", got, c.SIDBytesHex)
				}
			} else {
				if err == nil {
					t.Fatalf("expected rejection for %q, got %x", c.SID, got)
				}
				if c.ExpectedError != "invalid_share_uri" {
					t.Fatalf("expected_error = %q, want invalid_share_uri", c.ExpectedError)
				}
			}
		})
	}
}

func TestShareSubkeys(t *testing.T) {
	v := loadShareVectors(t)
	if len(v.Subkeys) == 0 {
		t.Fatal("expected subkey vectors")
	}
	for _, c := range v.Subkeys {
		t.Run(c.Name, func(t *testing.T) {
			sidBytes, err := shareParseID(c.SID)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(sidBytes) != c.SIDBytesHex {
				t.Fatalf("sid_bytes mismatch")
			}
			sk := mustHex(t, c.SKHex)
			seed := mustHex(t, c.TransportSeedHex)
			if len(sk) != 32 || len(seed) != 32 {
				t.Fatalf("expected 32-byte sk and transport_seed")
			}

			rvKey := hkdf32(t, sk, sidBytes, []byte(shareRvInfo))
			if hex.EncodeToString(rvKey) != c.RendezvousKeyHex {
				t.Fatalf("rendezvous_key = %x, want %s", rvKey, c.RendezvousKeyHex)
			}
			claimKey := hkdf32(t, sk, sidBytes, []byte(shareClaimInfo))
			if hex.EncodeToString(claimKey) != c.ClaimKeyHex {
				t.Fatalf("claim_key = %x, want %s", claimKey, c.ClaimKeyHex)
			}
			relaySeed := hkdf32(t, seed, sidBytes, []byte(shareRelayInfo))
			if hex.EncodeToString(relaySeed) != c.RelaySeedHex {
				t.Fatalf("relay_seed = %x, want %s", relaySeed, c.RelaySeedHex)
			}
			relayPub := ed25519.NewKeyFromSeed(relaySeed).Public().(ed25519.PublicKey)
			if hex.EncodeToString(relayPub) != c.RelayPubHex {
				t.Fatalf("relay_pub = %x, want %s", relayPub, c.RelayPubHex)
			}
			p2pSeed := hkdf32(t, seed, sidBytes, []byte(shareP2pInfo))
			if hex.EncodeToString(p2pSeed) != c.P2pSeedHex {
				t.Fatalf("p2p_seed = %x, want %s", p2pSeed, c.P2pSeedHex)
			}
			if !bytes.Equal(sk, seed) {
				skRelay := hkdf32(t, sk, sidBytes, []byte(shareRelayInfo))
				if bytes.Equal(skRelay, relaySeed) {
					t.Fatal("sk must not derive transport_seed relay key")
				}
				skP2p := hkdf32(t, sk, sidBytes, []byte(shareP2pInfo))
				if bytes.Equal(skP2p, p2pSeed) {
					t.Fatal("sk must not derive transport_seed p2p key")
				}
			}
		})
	}
}

func TestShareURIs(t *testing.T) {
	v := loadShareVectors(t)
	if len(v.URIs) == 0 {
		t.Fatal("expected positive share URI vectors")
	}
	for _, c := range v.URIs {
		t.Run(c.Name, func(t *testing.T) {
			parsed, err := shareParseURI(c.Input)
			if err != nil {
				t.Fatalf("shareParseURI(%q): %v", c.Input, err)
			}
			if parsed.extractedURI != c.ExtractedURI {
				t.Fatalf("extracted_uri = %q, want %q", parsed.extractedURI, c.ExtractedURI)
			}
			if parsed.uriBytesBeforeRs != c.UriBytesBeforeRs {
				t.Fatalf("uri_bytes_before_rs mismatch")
			}
			if parsed.host != c.Host || parsed.sid != c.SID || parsed.aud != c.Aud || parsed.rq != c.RQ {
				t.Fatalf("parsed scalar fields mismatch: %+v", parsed)
			}
			if hex.EncodeToString(parsed.sk) != c.SKHex ||
				hex.EncodeToString(parsed.k) != c.KHex ||
				hex.EncodeToString(parsed.sh) != c.SHHex {
				t.Fatalf("parsed key material mismatch")
			}
			if parsed.id != c.ID {
				t.Fatalf("id = %q, want %q", parsed.id, c.ID)
			}
			if (parsed.seq == nil) != (c.Seq == nil) || (parsed.seq != nil && *parsed.seq != *c.Seq) {
				t.Fatalf("seq mismatch")
			}
			if (parsed.exp == nil) != (c.Exp == nil) || (parsed.exp != nil && *parsed.exp != *c.Exp) {
				t.Fatalf("exp mismatch")
			}
			if hex.EncodeToString(parsed.sub) != c.SubHex {
				t.Fatalf("sub = %x, want %s", parsed.sub, c.SubHex)
			}
			if hex.EncodeToString(parsed.rp) != c.RPHex {
				t.Fatalf("rp = %x, want %s", parsed.rp, c.RPHex)
			}
			if strings.Join(parsed.ep, "\n") != strings.Join(c.EP, "\n") {
				t.Fatalf("ep = %v, want %v", parsed.ep, c.EP)
			}

			edKey := ed25519.NewKeyFromSeed(mustHex(t, c.Ed25519SeedHex))
			edPub := edKey.Public().(ed25519.PublicKey)
			if hex.EncodeToString(edPub) != c.Ed25519PubHex {
				t.Fatalf("ed25519 pub mismatch")
			}
			rsInput := append([]byte(shareRoutesDomain), parsed.uriBytesBeforeRs...)
			if hex.EncodeToString(rsInput) != c.RsInputHex {
				t.Fatalf("rs_input mismatch")
			}
			sig := ed25519.Sign(edKey, rsInput)
			if hex.EncodeToString(sig) != c.RsHex || !bytes.Equal(parsed.rs, sig) {
				t.Fatalf("rs signature mismatch")
			}
			if !ed25519.Verify(edPub, rsInput, parsed.rs) {
				t.Fatal("rs verification failed")
			}
			tampered := append([]byte(nil), rsInput...)
			tampered[len(shareRoutesDomain)+5] ^= 1
			if ed25519.Verify(edPub, tampered, parsed.rs) {
				t.Fatal("tampered rs unexpectedly verified")
			}

			canonPrefix := shareEncodeCanonicalPrefix(parsed)
			canonInput := append([]byte(shareRoutesDomain), canonPrefix...)
			canonSig := ed25519.Sign(edKey, canonInput)
			canonURI := canonPrefix + "&rs=" + base64.RawURLEncoding.EncodeToString(canonSig)
			if canonURI != c.CanonicalURI {
				t.Fatalf("canonical_uri =\n  %s\nwant\n  %s", canonURI, c.CanonicalURI)
			}
		})
	}

	if len(v.URIRejections) == 0 {
		t.Fatal("expected uri_rejections")
	}
	for _, r := range v.URIRejections {
		t.Run("reject_"+r.Name, func(t *testing.T) {
			if r.ExpectedError != "invalid_share_uri" {
				t.Fatalf("expected_error = %q, want invalid_share_uri", r.ExpectedError)
			}
			if parsed, err := shareParseURI(r.Input); err == nil {
				t.Fatalf("expected rejection for %s, parsed %+v", r.Name, parsed)
			}
		})
	}
}

func TestShareRotatedRsVerification(t *testing.T) {
	v := loadShareVectors(t)
	if len(v.RotatedRsChecks) == 0 {
		t.Fatal("expected rotated_rs_checks")
	}
	for _, c := range v.RotatedRsChecks {
		t.Run(c.Name, func(t *testing.T) {
			_, _, issuancePub := shareRebuildHybridPub(t, c.IssuanceSigningSeedHex, c.IssuanceSigningMLDSASeedHex)
			if hex.EncodeToString(issuancePub) != c.IssuanceSigningPubHex {
				t.Fatal("issuance signing pub mismatch")
			}
			_, _, rotatedPub := shareRebuildHybridPub(t, c.RotatedSigningSeedHex, c.RotatedSigningMLDSASeedHex)
			if hex.EncodeToString(rotatedPub) != c.RotatedSigningPubHex {
				t.Fatal("rotated signing pub mismatch")
			}

			parsed, err := shareParseURI(c.URI)
			if err != nil {
				t.Fatalf("parse rotated share URI: %v", err)
			}
			issuanceHash := sha256.Sum256(issuancePub)
			if !bytes.Equal(issuanceHash[:], parsed.sh) {
				t.Fatal("issuance signing pub does not match URI sh anchor")
			}
			wantSeq := uint64(1)
			if parsed.seq != nil {
				wantSeq = *parsed.seq + 1
			}
			if c.RotationRecord.Seq != wantSeq {
				t.Fatalf("rotation_record.seq = %d, want %d", c.RotationRecord.Seq, wantSeq)
			}
			shareVerifyDualRotation(t, c.RotationRecord, issuancePub, rotatedPub, mustHex(t, c.RotatedStaticPubHex))

			// Chain-anchored rs verification extracts verified_chain[0].prev_signing_pub.ed25519.
			chainPrevPub := mustB64URL(t, c.RotationRecord.PrevSigningPub)
			issuanceEd25519 := ed25519.PublicKey(chainPrevPub[:32])
			rsInput := append([]byte(shareRoutesDomain), parsed.uriBytesBeforeRs...)
			gotValid := ed25519.Verify(issuanceEd25519, rsInput, parsed.rs)
			if gotValid != c.ExpectValid {
				t.Fatalf("chain-anchored rs verify = %v, want %v", gotValid, c.ExpectValid)
			}
			if c.ExpectValid {
				rotatedEd25519 := ed25519.PublicKey(rotatedPub[:32])
				if ed25519.Verify(rotatedEd25519, rsInput, parsed.rs) {
					t.Fatal("issuance-signed rs unexpectedly verified under rotated key")
				}
			}
		})
	}
}

func TestShareClaims(t *testing.T) {
	v := loadShareVectors(t)
	if len(v.ShareClaims) == 0 {
		t.Fatal("expected share_claims vectors")
	}
	for _, c := range v.ShareClaims {
		t.Run(c.Name, func(t *testing.T) {
			sidBytes, err := shareParseID(c.SID)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(sidBytes) != c.SIDBytesHex {
				t.Fatal("sid_bytes mismatch")
			}
			sk := mustHex(t, c.SKHex)
			hPost := mustHex(t, c.HPostMsg2Hex)
			peerStatic := mustHex(t, c.PeerStaticPubHex)
			if len(hPost) != 32 || len(peerStatic) != 32 {
				t.Fatalf("expected 32-byte h_post_msg2 and peer_static_pub")
			}

			claimKey := hkdf32(t, sk, sidBytes, []byte(shareClaimInfo))
			if hex.EncodeToString(claimKey) != c.ClaimKeyHex {
				t.Fatalf("claim_key mismatch")
			}

			var proofInput []byte
			proofInput = append(proofInput, shareClaimMACDomain...)
			proofInput = append(proofInput, hPost...)
			proofInput = append(proofInput, peerStatic...)
			proofInput = append(proofInput, c.SID...)
			if len(proofInput) != 27+32+32+20 {
				t.Fatalf("proof_input len = %d, want 111", len(proofInput))
			}
			if hex.EncodeToString(proofInput) != c.ProofInputHex {
				t.Fatalf("proof_input mismatch")
			}
			proof := hmacSHA256(claimKey, proofInput)
			if hex.EncodeToString(proof) != c.ProofHex {
				t.Fatalf("proof hex mismatch")
			}
			if base64.RawURLEncoding.EncodeToString(proof) != c.ProofB64URL {
				t.Fatalf("proof b64url mismatch")
			}

			tamperedProofInput := append([]byte(nil), proofInput...)
			tamperedProofInput[len(shareClaimMACDomain)] ^= 1
			if hmac.Equal(hmacSHA256(claimKey, tamperedProofInput), proof) {
				t.Fatal("proof matched over altered h_post_msg2")
			}

			var wantSigningPubB64 string
			if c.KeyProofB64URL != "" {
				edKey, mldsaSK, peerSignPub := shareRebuildHybridPub(t, c.PeerSigningSeedHex, c.PeerSigningMLDSASeedHex)
				if hex.EncodeToString(peerSignPub) != c.PeerSigningPubHex {
					t.Fatal("peer signing pub mismatch")
				}
				wantSigningPubB64 = base64.RawURLEncoding.EncodeToString(peerSignPub)

				var kpInput []byte
				kpInput = append(kpInput, shareKeyProofDomain...)
				kpInput = append(kpInput, hPost...)
				kpInput = append(kpInput, peerStatic...)
				kpInput = append(kpInput, c.SID...)
				if len(kpInput) != 21+32+32+20 {
					t.Fatalf("key_proof_input len = %d, want 105", len(kpInput))
				}
				if hex.EncodeToString(kpInput) != c.KeyProofInputHex {
					t.Fatal("key_proof_input mismatch")
				}

				detSig := make([]byte, shareHybridSigLen)
				copy(detSig, ed25519.Sign(edKey, kpInput))
				if err := mldsa65.SignTo(mldsaSK, kpInput, hybridMLDSACtx, false, detSig[64:]); err != nil {
					t.Fatal(err)
				}
				if hex.EncodeToString(detSig) != c.KeyProofHex {
					t.Fatal("deterministic key_proof mismatch")
				}
				kpBytes := mustB64URL(t, c.KeyProofB64URL)
				if !bytes.Equal(kpBytes, detSig) {
					t.Fatal("key_proof_b64url mismatch")
				}
				if err := verifyHybridSig(peerSignPub, kpInput, kpBytes); err != nil {
					t.Fatalf("key_proof hybrid verify failed: %v", err)
				}
				tamperedKP := append([]byte(nil), kpInput...)
				tamperedKP[len(tamperedKP)-1] ^= 1
				if verifyHybridSig(peerSignPub, tamperedKP, kpBytes) == nil {
					t.Fatal("key_proof verified over altered sid")
				}
			}

			if gv2HasNullField([]byte(c.ClaimJSON), "name", "signing_pub", "key_proof", "anchor_grant") {
				t.Fatal("claim_json must omit absent optional fields rather than emitting null")
			}
			var claim struct {
				SID         string          `json:"sid"`
				Proof       string          `json:"proof"`
				Name        *string         `json:"name"`
				SigningPub  *string         `json:"signing_pub"`
				KeyProof    *string         `json:"key_proof"`
				AnchorGrant json.RawMessage `json:"anchor_grant"`
			}
			dec := json.NewDecoder(strings.NewReader(c.ClaimJSON))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&claim); err != nil {
				t.Fatalf("decode claim_json: %v", err)
			}
			if err := dec.Decode(&struct{}{}); err != io.EOF {
				t.Fatalf("claim_json trailing data: %v", err)
			}
			if claim.SID != c.SID || claim.Proof != c.ProofB64URL {
				t.Fatalf("claim_json sid/proof mismatch: %+v", claim)
			}
			if claim.Name != nil {
				if len(*claim.Name) == 0 || len(*claim.Name) > shareMaxClaimNameLen || shareHasControlChars(*claim.Name) {
					t.Fatalf("claim_json invalid name %q", *claim.Name)
				}
			}
			if c.KeyProofB64URL != "" {
				if claim.SigningPub == nil || *claim.SigningPub != wantSigningPubB64 {
					t.Fatal("claim_json signing_pub mismatch")
				}
				if claim.KeyProof == nil || *claim.KeyProof != c.KeyProofB64URL {
					t.Fatal("claim_json key_proof mismatch")
				}
			} else if claim.KeyProof != nil {
				t.Fatal("claim_json unexpected key_proof")
			}
		})
	}
}
