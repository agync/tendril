package verify_go_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"golang.org/x/crypto/curve25519"
)

const (
	gv2Version             = 2
	gv2SigScheme           = "hybrid-ed25519-mldsa65-v1"
	gv2MaxRoots            = 9
	gv2MaxRootWeight       = 100
	gv2MaxSigsPerManifest  = 18
	gv2MaxMembers          = 256
	gv2MaxRevoked          = 1024
	gv2MaxManifestLen      = 262144
	gv2MaxGrantLen         = 49152
	gv2MaxCRLLen           = 262144
	gv2MaxSyncSummaryLen   = 256
	gv2MaxBundleLen        = 524288
	gv2MaxEpochBatchLen    = 16
	gv2MaxSeq              = uint64(1)<<53 - 1
	gv2MaxSeqJump          = 65536
	gv2MaxManifestValidity = 90 * 86400
	gv2MaxGrantValidity    = 30 * 86400
	gv2MaxCRLDevices       = 2048
	gv2MaxCRLNonces        = 4096
	gv2Skew                = 30
	gv2Frame0FLen          = 60
)

type gv2GenesisRoot struct {
	DeviceID       string `json:"device_id"`
	SigningPubHash string `json:"signing_pub_hash"`
	Votes          uint16 `json:"votes"`
}

type gv2GenesisAnchor struct {
	V                  int              `json:"v"`
	Salt               string           `json:"salt"`
	Threshold          uint16           `json:"threshold"`
	InitialRoots       []gv2GenesisRoot `json:"initial_roots"`
	RecoveryCommitment *string          `json:"recovery_commitment"`
}

type gv2RecoveryAnchor struct {
	V             int              `json:"v"`
	Salt          string           `json:"salt"`
	Threshold     uint16           `json:"threshold"`
	RecoveryRoots []gv2GenesisRoot `json:"recovery_roots"`
}

type gv2GroupRoot struct {
	DeviceID string `json:"device_id"`
	Votes    uint16 `json:"votes"`
}

type gv2Member struct {
	DeviceID       string   `json:"device_id"`
	Name           string   `json:"name"`
	Mode           string   `json:"mode"`
	StaticPub      string   `json:"static_pub"`
	SigningPubHash string   `json:"signing_pub_hash"`
	RelayPub       string   `json:"relay_pub"`
	Endpoints      []string `json:"endpoints"`
	Caps           []string `json:"caps"`
}

type gv2Sig struct {
	DeviceID string `json:"device_id"`
	Sig      string `json:"sig"`
}

type gv2Recovery struct {
	Anchor      gv2RecoveryAnchor `json:"anchor"`
	SigningPubs map[string]string `json:"signing_pubs"`
	Sigs        []gv2Sig          `json:"sigs"`
}

type gv2Manifest struct {
	V                  int               `json:"v"`
	GroupID            string            `json:"group_id"`
	GenesisHash        string            `json:"genesis_hash"`
	Name               string            `json:"name"`
	Seq                uint64            `json:"seq"`
	RootEpoch          uint64            `json:"root_epoch"`
	RvSeq              uint64            `json:"rv_seq"`
	MinWireVersion     int               `json:"min_wire_version"`
	TS                 string            `json:"ts"`
	ExpiresAt          string            `json:"expires_at"`
	SigScheme          string            `json:"sig_scheme"`
	Threshold          uint16            `json:"threshold"`
	Roots              []gv2GroupRoot    `json:"roots"`
	Genesis            *gv2GenesisAnchor `json:"genesis,omitempty"`
	PrevEpochHash      *string           `json:"prev_epoch_hash,omitempty"`
	RootSigningPubs    map[string]string `json:"root_signing_pubs,omitempty"`
	RecoveryCommitment *string           `json:"recovery_commitment,omitempty"`
	Recovery           *gv2Recovery      `json:"recovery,omitempty"`
	RendezvousKeyHash  *string           `json:"rendezvous_key_hash,omitempty"`
	EdgeBootstrapHash  *string           `json:"edge_bootstrap_hash,omitempty"`
	Members            []gv2Member       `json:"members"`
	RevokedMembers     []string          `json:"revoked_members"`
	Sigs               []gv2Sig          `json:"sigs"`
}

type gv2Grant struct {
	V                int      `json:"v"`
	GroupID          string   `json:"group_id"`
	GenesisHash      string   `json:"genesis_hash"`
	RootEpoch        uint64   `json:"root_epoch"`
	Subject          string   `json:"subject"`
	Mode             string   `json:"mode"`
	SubjectStaticPub string   `json:"subject_static_pub"`
	Caps             []string `json:"caps"`
	NotBefore        string   `json:"not_before"`
	NotAfter         string   `json:"not_after"`
	Nonce            string   `json:"nonce"`
	Sigs             []gv2Sig `json:"sigs"`
}

type gv2CRL struct {
	V              int      `json:"v"`
	GroupID        string   `json:"group_id"`
	GenesisHash    string   `json:"genesis_hash"`
	RootEpoch      uint64   `json:"root_epoch"`
	Seq            uint64   `json:"seq"`
	RevokedDevices []string `json:"revoked_devices"`
	RevokedNonces  []string `json:"revoked_nonces"`
	TS             string   `json:"ts"`
	Sigs           []gv2Sig `json:"sigs"`
}

type gv2SyncSummary struct {
	V         int     `json:"v"`
	GroupID   string  `json:"group_id"`
	RootEpoch uint64  `json:"root_epoch"`
	Seq       uint64  `json:"seq"`
	CRLEpoch  *uint64 `json:"crl_epoch,omitempty"`
	CRLSeq    *uint64 `json:"crl_seq,omitempty"`
}

type gv2EpochBatch struct {
	V                     int               `json:"v"`
	GroupID               string            `json:"group_id"`
	EpochManifests        []json.RawMessage `json:"epoch_manifests"`
	CheckpointSigningPubs map[string]string `json:"checkpoint_signing_pubs"`
	Tip                   json.RawMessage   `json:"tip"`
}

type gv2PriorCtx struct {
	raw                     []byte
	manifest                *gv2Manifest
	pinnedRootPubs          map[string][]byte
	localEpochOpeningHash   [32]byte
	localRecoveryCommitment *[32]byte
}

type gv2ProposalExpected struct {
	RequiredPreSignedNewWeight uint32   `json:"required_pre_signed_new_weight"`
	Clamped                    bool     `json:"clamped"`
	OverlapNewWeightNeeded     uint32   `json:"overlap_new_weight_needed"`
	CriticalOverlapRoots       []string `json:"critical_overlap_roots"`
}

func gv2HasNullField(raw []byte, fields ...string) bool {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	for k, v := range m {
		if string(bytes.TrimSpace(v)) != "null" {
			continue
		}
		for _, f := range fields {
			if strings.EqualFold(k, f) {
				return true
			}
		}
	}
	return false
}

func gv2CollectIDs(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		if id, ok := x["id"].(string); ok && strings.HasPrefix(id, "GV2-") {
			*out = append(*out, id)
		}
		for _, val := range x {
			gv2CollectIDs(val, out)
		}
	case []any:
		for _, val := range x {
			gv2CollectIDs(val, out)
		}
	}
}

func gv2JCS(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	re, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jsoncanonicalizer.Transform(re)
}

func gv2ManifestSignedBytes(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "sigs")
	if rec, ok := m["recovery"].(map[string]any); ok {
		delete(rec, "sigs")
	}
	re, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	jcs, err := jsoncanonicalizer.Transform(re)
	if err != nil {
		return nil, err
	}
	return append([]byte("tendril-group-v2\x00"), jcs...), nil
}

func gv2SignedBytesWithoutSigs(raw []byte, domain string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "sigs")
	re, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	canon, err := jsoncanonicalizer.Transform(re)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), canon...), nil
}

func gv2ValidX25519Pub(pub []byte) bool {
	if len(pub) != 32 {
		return false
	}
	var scalar [32]byte
	scalar[0] = 9
	_, err := curve25519.X25519(scalar[:], pub)
	return err == nil
}

func gv2ValidName(n string) bool {
	c := utf8.RuneCountInString(n)
	if c == 0 || c > 64 {
		return false
	}
	for _, r := range n {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func gv2ValidHybridPub(s string) ([]byte, bool) {
	b, ok := decodeB64Len(s, 32+mldsa65.PublicKeySize)
	if !ok {
		return nil, false
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(b[32:]); err != nil {
		return nil, false
	}
	return b, true
}

type gv2SigCheck struct {
	pub []byte
	sig []byte
}

func gv2VerifyHybridTwoPass(msg []byte, checks []gv2SigCheck) string {
	for _, c := range checks {
		if len(c.sig) != 64+mldsa65.SignatureSize || len(c.pub) != 32+mldsa65.PublicKeySize {
			return "InvalidSignature"
		}
		if !ed25519.Verify(ed25519.PublicKey(c.pub[:32]), msg, c.sig[:64]) {
			return "InvalidSignature"
		}
	}
	for _, c := range checks {
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(c.pub[32:]); err != nil {
			return "InvalidSignature"
		}
		if !mldsa65.Verify(&pk, msg, hybridMLDSACtx, c.sig[64:]) {
			return "InvalidSignature"
		}
	}
	return ""
}

func gv2ValidateWeightedQuorum(roots []gv2GroupRoot, threshold uint16) (uint32, string) {
	if len(roots) == 0 || len(roots) > gv2MaxRoots {
		return 0, "InvalidGroupManifest"
	}
	var sum uint32
	for i, r := range roots {
		if !validDeviceID(r.DeviceID) {
			return 0, "InvalidGroupManifest"
		}
		if i > 0 && r.DeviceID <= roots[i-1].DeviceID {
			return 0, "InvalidGroupManifest"
		}
		if r.Votes == 0 || r.Votes > gv2MaxRootWeight {
			return 0, "InvalidGroupManifest"
		}
		sum += uint32(r.Votes)
	}
	t := uint32(threshold)
	if t == 0 || t > sum || 2*t <= sum {
		return 0, "InvalidGroupManifest"
	}
	return sum, ""
}

func gv2ValidateGenesisAnchor(raw []byte) (*gv2GenesisAnchor, [32]byte, string) {
	var zero [32]byte
	if gv2HasNullField(raw, "recovery_commitment") {
		return nil, zero, "InvalidGroupManifest"
	}
	var a gv2GenesisAnchor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, zero, "InvalidGroupManifest"
	}
	if a.V != gv2Version {
		return nil, zero, "InvalidGroupManifest"
	}
	if _, ok := decodeB64Len(a.Salt, 16); !ok {
		return nil, zero, "InvalidGroupManifest"
	}
	hashes := map[string]bool{}
	plain := make([]gv2GroupRoot, 0, len(a.InitialRoots))
	for _, r := range a.InitialRoots {
		if !validDeviceID(r.DeviceID) {
			return nil, zero, "InvalidGroupManifest"
		}
		h, ok := decodeB64Len(r.SigningPubHash, 32)
		if !ok || hashes[string(h)] {
			return nil, zero, "InvalidGroupManifest"
		}
		hashes[string(h)] = true
		plain = append(plain, gv2GroupRoot{DeviceID: r.DeviceID, Votes: r.Votes})
	}
	if _, errName := gv2ValidateWeightedQuorum(plain, a.Threshold); errName != "" {
		return nil, zero, errName
	}
	if a.RecoveryCommitment != nil {
		if _, ok := decodeB64Len(*a.RecoveryCommitment, 32); !ok {
			return nil, zero, "InvalidGroupManifest"
		}
	}
	jcs, err := gv2JCS(raw)
	if err != nil {
		return nil, zero, "InvalidGroupManifest"
	}
	h := sha256.Sum256(append([]byte("tendril-group-v2-genesis\x00"), jcs...))
	return &a, h, ""
}

func gv2ValidateRecoveryAnchor(raw []byte) (*gv2RecoveryAnchor, [32]byte, string) {
	var zero [32]byte
	var a gv2RecoveryAnchor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, zero, "InvalidGroupManifest"
	}
	if a.V != gv2Version {
		return nil, zero, "InvalidGroupManifest"
	}
	if _, ok := decodeB64Len(a.Salt, 16); !ok {
		return nil, zero, "InvalidGroupManifest"
	}
	hashes := map[string]bool{}
	plain := make([]gv2GroupRoot, 0, len(a.RecoveryRoots))
	for _, r := range a.RecoveryRoots {
		if !validDeviceID(r.DeviceID) {
			return nil, zero, "InvalidGroupManifest"
		}
		h, ok := decodeB64Len(r.SigningPubHash, 32)
		if !ok || hashes[string(h)] {
			return nil, zero, "InvalidGroupManifest"
		}
		hashes[string(h)] = true
		plain = append(plain, gv2GroupRoot{DeviceID: r.DeviceID, Votes: r.Votes})
	}
	if _, errName := gv2ValidateWeightedQuorum(plain, a.Threshold); errName != "" {
		return nil, zero, errName
	}
	jcs, err := gv2JCS(raw)
	if err != nil {
		return nil, zero, "InvalidGroupManifest"
	}
	h := sha256.Sum256(append([]byte("tendril-group-v2-recovery\x00"), jcs...))
	return &a, h, ""
}

func gv2CheckSortedUniqueSigs(sigs []gv2Sig, minLen, maxLen int) string {
	if len(sigs) < minLen || len(sigs) > maxLen {
		return "InvalidGroupManifest"
	}
	for i, s := range sigs {
		if !validDeviceID(s.DeviceID) {
			return "InvalidGroupManifest"
		}
		if i > 0 && s.DeviceID <= sigs[i-1].DeviceID {
			return "InvalidGroupManifest"
		}
	}
	return ""
}

func gv2KeyMatchesMember(pub []byte, m gv2Member) bool {
	sum := sha256.Sum256(pub)
	return m.SigningPubHash == base64RawURLEncode(sum[:]) && m.RelayPub == base64RawURLEncode(pub[:32])
}

func gv2ValidateManifestSteps1To5(raw []byte, now int64, allowIntermediateExpiry, hasPrior bool) (*gv2Manifest, [32]byte, map[string]gv2Member, map[string]bool, string) {
	var zero [32]byte
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	if compact.Len() > gv2MaxManifestLen {
		return nil, zero, nil, nil, "GroupManifestTooLarge"
	}
	if gv2HasNullField(raw, "genesis", "prev_epoch_hash", "root_signing_pubs", "recovery_commitment", "recovery", "rendezvous_key_hash", "edge_bootstrap_hash") {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	var m gv2Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	if hasPrior && m.V == 1 {
		return nil, zero, nil, nil, "GroupVersionDowngrade"
	}
	if m.V != gv2Version || !validGroupID(m.GroupID) || m.Seq == 0 || m.Seq > gv2MaxSeq || m.RootEpoch == 0 || m.RootEpoch > gv2MaxSeq || m.RvSeq > gv2MaxSeq || (m.MinWireVersion != 1 && m.MinWireVersion != 2) || !gv2ValidName(m.Name) || m.SigScheme != gv2SigScheme {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	if m.RootSigningPubs != nil && len(m.RootSigningPubs) == 0 {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	genBytes, ok := decodeB64Len(m.GenesisHash, 32)
	if !ok {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	var genHash [32]byte
	copy(genHash[:], genBytes)
	if m.RecoveryCommitment != nil {
		if _, ok := decodeB64Len(*m.RecoveryCommitment, 32); !ok {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
	}
	ts, err1 := parseStrictUTC(m.TS)
	exp, err2 := parseStrictUTC(m.ExpiresAt)
	if err1 != nil || err2 != nil || !exp.After(ts) || exp.Unix()-ts.Unix() > gv2MaxManifestValidity {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	if !allowIntermediateExpiry && (now >= exp.Unix() || ts.Unix() > now+gv2Skew) {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	if _, errName := gv2ValidateWeightedQuorum(m.Roots, m.Threshold); errName != "" {
		return nil, zero, nil, nil, errName
	}
	if len(m.Members) == 0 || len(m.Members) > gv2MaxMembers {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	members := map[string]gv2Member{}
	hashes := map[string]bool{}
	for _, mem := range m.Members {
		if !validDeviceID(mem.DeviceID) || !gv2ValidName(mem.Name) {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		if mem.Mode != "root" && mem.Mode != "mesh" && mem.Mode != "spoke" && mem.Mode != "observer" {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		sp, ok := decodeB64Len(mem.StaticPub, 32)
		if !ok || !gv2ValidX25519Pub(sp) || goDeviceID(sp) != mem.DeviceID {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		if _, ok := decodeB64Len(mem.SigningPubHash, 32); !ok {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		rp, ok := decodeB64Len(mem.RelayPub, 32)
		if !ok || bytes.Equal(rp, make([]byte, 32)) {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		if len(mem.Endpoints) > groupMaxEndpoints || len(mem.Caps) > groupMaxCaps {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		for _, ep := range mem.Endpoints {
			if ep == "" || len(ep) > groupMaxEndpointLen {
				return nil, zero, nil, nil, "InvalidGroupManifest"
			}
		}
		for _, c := range mem.Caps {
			if err := groupScopeOK(c, m.GroupID); err != nil {
				if err.Error() == "InvalidCapability" {
					return nil, zero, nil, nil, "InvalidGroupManifest"
				}
				return nil, zero, nil, nil, err.Error()
			}
		}
		if _, dup := members[mem.DeviceID]; dup || hashes[mem.SigningPubHash] {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		members[mem.DeviceID] = mem
		hashes[mem.SigningPubHash] = true
	}
	rootIDs := map[string]bool{}
	for _, r := range m.Roots {
		mem, ok := members[r.DeviceID]
		if !ok || mem.Mode != "root" {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		rootIDs[r.DeviceID] = true
	}
	for id, mem := range members {
		if mem.Mode == "root" && !rootIDs[id] {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
	}
	if len(m.RevokedMembers) > gv2MaxRevoked {
		return nil, zero, nil, nil, "InvalidGroupManifest"
	}
	revoked := map[string]bool{}
	for i, id := range m.RevokedMembers {
		if !validDeviceID(id) || (i > 0 && id <= m.RevokedMembers[i-1]) {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		if _, ok := members[id]; ok {
			return nil, zero, nil, nil, "GroupMemberRevoked"
		}
		revoked[id] = true
	}
	if m.MinWireVersion == 1 {
		if m.RvSeq != 0 || m.RendezvousKeyHash != nil || m.EdgeBootstrapHash != nil {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
	} else {
		if m.RvSeq == 0 || m.RendezvousKeyHash == nil || m.EdgeBootstrapHash == nil {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		if _, ok := decodeB64Len(*m.RendezvousKeyHash, 32); !ok {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
		if _, ok := decodeB64Len(*m.EdgeBootstrapHash, 32); !ok {
			return nil, zero, nil, nil, "InvalidGroupManifest"
		}
	}
	return &m, genHash, members, revoked, ""
}

func gv2VerifyManifest(raw []byte, now int64, allowIntermediateExpiry, ignoreSeqJump bool, prior *gv2PriorCtx) (*gv2Manifest, []byte, map[string][]byte, string) {
	m, genHash, members, newRevoked, errName := gv2ValidateManifestSteps1To5(raw, now, allowIntermediateExpiry, prior != nil)
	if errName != "" {
		return nil, nil, nil, errName
	}
	rootKeys := map[string][]byte{}
	oldRootWeights := map[string]uint32{}
	var oldThreshold uint16
	dualQuorum := false
	idempotentReplay := false
	priorRootIDs := map[string]bool{}
	var signedCur []byte

	if prior != nil {
		local := prior.manifest
		if m.GenesisHash != local.GenesisHash || m.GroupID != local.GroupID || m.GroupID != "grp_"+hex.EncodeToString(genHash[:8]) {
			return nil, nil, nil, "GroupUnauthorized"
		}
		if m.MinWireVersion < local.MinWireVersion {
			return nil, nil, nil, "GroupWireDowngrade"
		}
		for _, r := range local.Roots {
			priorRootIDs[r.DeviceID] = true
			if _, ok := prior.pinnedRootPubs[r.DeviceID]; !ok {
				return nil, nil, nil, "InvalidGroupManifest"
			}
		}
		if m.Seq < local.Seq {
			return nil, nil, nil, "GroupSeqRollback"
		}
		var err error
		signedCur, err = gv2ManifestSignedBytes(raw)
		if err != nil {
			return nil, nil, nil, "InvalidGroupManifest"
		}
		if m.Seq == local.Seq {
			if m.RootEpoch != local.RootEpoch {
				return nil, nil, nil, "GroupEpochMismatch"
			}
			if len(prior.raw) == 0 {
				return nil, nil, nil, "InvalidGroupManifest"
			}
			signedLocal, err := gv2ManifestSignedBytes(prior.raw)
			if err != nil {
				return nil, nil, nil, "InvalidGroupManifest"
			}
			if !bytes.Equal(signedCur, signedLocal) {
				return nil, nil, nil, "GroupManifestFork"
			}
			idempotentReplay = true
		}
		if !idempotentReplay && m.Genesis != nil {
			return nil, nil, nil, "InvalidGroupManifest"
		}
		localMembers := map[string]gv2Member{}
		for _, lm := range local.Members {
			localMembers[lm.DeviceID] = lm
		}
		for _, cm := range m.Members {
			if lm, ok := localMembers[cm.DeviceID]; ok {
				if lm.StaticPub != cm.StaticPub || lm.SigningPubHash != cm.SigningPubHash || lm.RelayPub != cm.RelayPub {
					return nil, nil, nil, "InvalidGroupManifest"
				}
			}
		}
		oldRevoked := map[string]bool{}
		for _, id := range local.RevokedMembers {
			oldRevoked[id] = true
			if !newRevoked[id] {
				return nil, nil, nil, "InvalidGroupManifest"
			}
		}
		newRootIDs := map[string]bool{}
		for _, r := range m.Roots {
			newRootIDs[r.DeviceID] = true
		}
		for id := range localMembers {
			if _, alive := members[id]; !alive && !newRevoked[id] {
				deferred := m.Recovery != nil && priorRootIDs[id] && !newRootIDs[id]
				if !deferred {
					return nil, nil, nil, "InvalidGroupManifest"
				}
			}
		}
		if local.MinWireVersion == 2 {
			if m.RvSeq < local.RvSeq {
				return nil, nil, nil, "GroupRendezvousMismatch"
			}
			demoted := false
			for id, lm := range localMembers {
				if lm.Mode == "root" || lm.Mode == "mesh" {
					if cm, ok := members[id]; ok && (cm.Mode == "spoke" || cm.Mode == "observer") {
						demoted = true
					}
				}
			}
			if m.RvSeq == local.RvSeq {
				if len(newRevoked) != len(oldRevoked) || demoted || *m.RendezvousKeyHash != *local.RendezvousKeyHash || *m.EdgeBootstrapHash != *local.EdgeBootstrapHash {
					return nil, nil, nil, "GroupRendezvousMismatch"
				}
			} else if *m.RendezvousKeyHash == *local.RendezvousKeyHash || *m.EdgeBootstrapHash == *local.EdgeBootstrapHash {
				return nil, nil, nil, "GroupRendezvousMismatch"
			}
		}

		if m.RootEpoch == local.RootEpoch {
			recSame := (m.RecoveryCommitment == nil && local.RecoveryCommitment == nil) ||
				(m.RecoveryCommitment != nil && local.RecoveryCommitment != nil && *m.RecoveryCommitment == *local.RecoveryCommitment)
			if m.Threshold != local.Threshold || !reflect.DeepEqual(m.Roots, local.Roots) || !recSame {
				return nil, nil, nil, "GroupEpochMismatch"
			}
			if !idempotentReplay {
				if m.Genesis != nil || m.PrevEpochHash != nil || m.RootSigningPubs != nil || m.Recovery != nil {
					return nil, nil, nil, "InvalidGroupManifest"
				}
				if m.Seq > local.Seq && !ignoreSeqJump && m.Seq-local.Seq > gv2MaxSeqJump {
					return nil, nil, nil, "InvalidGroupManifest"
				}
				if len(m.Sigs) > gv2MaxRoots {
					return nil, nil, nil, "InvalidGroupManifest"
				}
			}
			for _, r := range m.Roots {
				pub := prior.pinnedRootPubs[r.DeviceID]
				if !gv2KeyMatchesMember(pub, members[r.DeviceID]) {
					return nil, nil, nil, "InvalidGroupManifest"
				}
				rootKeys[r.DeviceID] = pub
			}
		} else if m.RootEpoch == local.RootEpoch+1 {
			if m.PrevEpochHash == nil {
				return nil, nil, nil, "GroupEpochChainInvalid"
			}
			prevBytes, ok := decodeB64Len(*m.PrevEpochHash, 32)
			if !ok || !bytes.Equal(prevBytes, prior.localEpochOpeningHash[:]) {
				return nil, nil, nil, "GroupEpochChainInvalid"
			}
			strictlyNew := map[string]bool{}
			for _, r := range m.Roots {
				if !priorRootIDs[r.DeviceID] {
					strictlyNew[r.DeviceID] = true
				}
			}
			if len(strictlyNew) == 0 {
				if m.RootSigningPubs != nil {
					return nil, nil, nil, "InvalidGroupManifest"
				}
			} else {
				if len(m.RootSigningPubs) != len(strictlyNew) {
					return nil, nil, nil, "InvalidGroupManifest"
				}
				for id := range strictlyNew {
					enc, ok := m.RootSigningPubs[id]
					if !ok {
						return nil, nil, nil, "InvalidGroupManifest"
					}
					pub, ok := gv2ValidHybridPub(enc)
					if !ok || !gv2KeyMatchesMember(pub, members[id]) {
						return nil, nil, nil, "InvalidGroupManifest"
					}
					rootKeys[id] = pub
				}
			}
			for _, r := range m.Roots {
				if priorRootIDs[r.DeviceID] {
					pub := prior.pinnedRootPubs[r.DeviceID]
					if !gv2KeyMatchesMember(pub, members[r.DeviceID]) {
						return nil, nil, nil, "InvalidGroupManifest"
					}
					rootKeys[r.DeviceID] = pub
				}
			}
			if m.Recovery != nil {
				recRaw, err := json.Marshal(m.Recovery.Anchor)
				if err != nil {
					return nil, nil, nil, "GroupRecoveryInvalid"
				}
				_, recHash, recErr := gv2ValidateRecoveryAnchor(recRaw)
				if recErr != "" {
					return nil, nil, nil, "GroupRecoveryInvalid"
				}
				if prior.localRecoveryCommitment == nil || !bytes.Equal(recHash[:], prior.localRecoveryCommitment[:]) {
					return nil, nil, nil, "GroupRecoveryInvalid"
				}
				for oldID := range priorRootIDs {
					if !newRootIDs[oldID] && !newRevoked[oldID] {
						return nil, nil, nil, "GroupRecoveryInvalid"
					}
				}
				if m.RecoveryCommitment != nil {
					curRec, ok := decodeB64Len(*m.RecoveryCommitment, 32)
					if ok && bytes.Equal(curRec, prior.localRecoveryCommitment[:]) {
						return nil, nil, nil, "GroupRecoveryInvalid"
					}
				}
			} else {
				dualQuorum = true
				oldThreshold = local.Threshold
				for _, r := range local.Roots {
					oldRootWeights[r.DeviceID] = uint32(r.Votes)
				}
			}
		} else {
			return nil, nil, nil, "GroupEpochMismatch"
		}
	} else {
		if m.Seq != 1 || m.RootEpoch != 1 {
			return nil, nil, nil, "GroupEpochMismatch"
		}
		if m.PrevEpochHash != nil || m.Recovery != nil || m.Genesis == nil {
			return nil, nil, nil, "InvalidGroupManifest"
		}
		var topFields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &topFields); err != nil {
			return nil, nil, nil, "InvalidGroupManifest"
		}
		gen, derivedGen, errName := gv2ValidateGenesisAnchor(topFields["genesis"])
		if errName != "" {
			return nil, nil, nil, errName
		}
		if derivedGen != genHash || m.GroupID != "grp_"+hex.EncodeToString(derivedGen[:8]) || gen.Threshold != m.Threshold {
			return nil, nil, nil, "InvalidGroupManifest"
		}
		recSame := (gen.RecoveryCommitment == nil && m.RecoveryCommitment == nil) ||
			(gen.RecoveryCommitment != nil && m.RecoveryCommitment != nil && *gen.RecoveryCommitment == *m.RecoveryCommitment)
		if !recSame || len(gen.InitialRoots) != len(m.Roots) {
			return nil, nil, nil, "InvalidGroupManifest"
		}
		for i, gr := range gen.InitialRoots {
			if gr.DeviceID != m.Roots[i].DeviceID || gr.Votes != m.Roots[i].Votes || gr.SigningPubHash != members[gr.DeviceID].SigningPubHash {
				return nil, nil, nil, "InvalidGroupManifest"
			}
		}
		if len(m.RootSigningPubs) != len(m.Roots) {
			return nil, nil, nil, "InvalidGroupManifest"
		}
		for _, r := range m.Roots {
			enc, ok := m.RootSigningPubs[r.DeviceID]
			if !ok {
				return nil, nil, nil, "InvalidGroupManifest"
			}
			pub, ok := gv2ValidHybridPub(enc)
			if !ok || !gv2KeyMatchesMember(pub, members[r.DeviceID]) {
				return nil, nil, nil, "InvalidGroupManifest"
			}
			rootKeys[r.DeviceID] = pub
		}
	}

	if idempotentReplay && prior != nil {
		recSigsEqual := (m.Recovery == nil && prior.manifest.Recovery == nil) ||
			(m.Recovery != nil && prior.manifest.Recovery != nil && reflect.DeepEqual(m.Recovery.Sigs, prior.manifest.Recovery.Sigs))
		if reflect.DeepEqual(m.Sigs, prior.manifest.Sigs) && recSigsEqual {
			return m, signedCur, rootKeys, ""
		}
	}

	if errName := gv2CheckSortedUniqueSigs(m.Sigs, 1, gv2MaxSigsPerManifest); errName != "" {
		return nil, nil, nil, errName
	}
	newWeights := map[string]uint32{}
	for _, r := range m.Roots {
		newWeights[r.DeviceID] = uint32(r.Votes)
	}
	var priorChecks, newChecks, recoveryChecks []gv2SigCheck
	var oldSum, newSum uint32
	for _, s := range m.Sigs {
		inOld := dualQuorum && oldRootWeights[s.DeviceID] > 0
		if !inOld && newWeights[s.DeviceID] == 0 {
			return nil, nil, nil, "GroupUnauthorized"
		}
		if inOld {
			oldSum += oldRootWeights[s.DeviceID]
		}
		if w := newWeights[s.DeviceID]; w > 0 {
			newSum += w
		}
		sigBytes, err := base64RawURL(s.Sig)
		if err != nil {
			return nil, nil, nil, "InvalidSignature"
		}
		if priorRootIDs[s.DeviceID] {
			priorChecks = append(priorChecks, gv2SigCheck{pub: prior.pinnedRootPubs[s.DeviceID], sig: sigBytes})
		} else {
			newChecks = append(newChecks, gv2SigCheck{pub: rootKeys[s.DeviceID], sig: sigBytes})
		}
	}
	var recReq, recGot uint32
	if m.Recovery != nil {
		if errName := gv2CheckSortedUniqueSigs(m.Recovery.Sigs, 1, gv2MaxRoots); errName != "" {
			return nil, nil, nil, errName
		}
		if len(m.Recovery.SigningPubs) != len(m.Recovery.Sigs) {
			return nil, nil, nil, "GroupRecoveryInvalid"
		}
		anchorRoots := map[string]gv2GenesisRoot{}
		for _, ar := range m.Recovery.Anchor.RecoveryRoots {
			anchorRoots[ar.DeviceID] = ar
		}
		for _, s := range m.Recovery.Sigs {
			enc, ok := m.Recovery.SigningPubs[s.DeviceID]
			if !ok {
				return nil, nil, nil, "GroupRecoveryInvalid"
			}
			pub, ok := gv2ValidHybridPub(enc)
			if !ok {
				return nil, nil, nil, "GroupRecoveryInvalid"
			}
			ar, ok := anchorRoots[s.DeviceID]
			if !ok {
				return nil, nil, nil, "GroupRecoveryInvalid"
			}
			h := sha256.Sum256(pub)
			if base64RawURLEncode(h[:]) != ar.SigningPubHash {
				return nil, nil, nil, "GroupRecoveryInvalid"
			}
			sigBytes, err := base64RawURL(s.Sig)
			if err != nil {
				return nil, nil, nil, "InvalidSignature"
			}
			recGot += uint32(ar.Votes)
			recoveryChecks = append(recoveryChecks, gv2SigCheck{pub: pub, sig: sigBytes})
		}
		recReq = uint32(m.Recovery.Anchor.Threshold)
	}
	if dualQuorum && oldSum < uint32(oldThreshold) {
		return nil, nil, nil, "GroupQuorumInsufficient"
	}
	if newSum < uint32(m.Threshold) {
		return nil, nil, nil, "GroupQuorumInsufficient"
	}
	if m.Recovery != nil && recGot < recReq {
		return nil, nil, nil, "GroupQuorumInsufficient"
	}

	signedBytes, err := gv2ManifestSignedBytes(raw)
	if err != nil {
		return nil, nil, nil, "InvalidGroupManifest"
	}
	mainChecks := append(priorChecks, newChecks...)
	if errName := gv2VerifyHybridTwoPass(signedBytes, mainChecks); errName != "" {
		return nil, signedBytes, nil, errName
	}
	if m.Recovery != nil {
		recSigned := append([]byte("tendril-group-v2-recovery-exec\x00"), signedBytes...)
		if errName := gv2VerifyHybridTwoPass(recSigned, recoveryChecks); errName != "" {
			return nil, signedBytes, nil, errName
		}
	}
	return m, signedBytes, rootKeys, ""
}

func gv2VerifyGrant(raw []byte, target *gv2Manifest, pinnedRootPubs map[string][]byte, subjectID string, subjectStatic []byte, now int64) ([]byte, string) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, "InvalidGroupManifest"
	}
	if compact.Len() > gv2MaxGrantLen {
		return nil, "GroupBundleTooLarge"
	}
	var g gv2Grant
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, "InvalidGroupManifest"
	}
	if g.V != gv2Version || !validGroupID(g.GroupID) || !validDeviceID(g.Subject) {
		return nil, "InvalidGroupManifest"
	}
	if g.GroupID != target.GroupID || g.GenesisHash != target.GenesisHash {
		return nil, "GroupUnauthorized"
	}
	if g.RootEpoch == 0 || g.RootEpoch > gv2MaxSeq {
		return nil, "InvalidGroupManifest"
	}
	if g.Mode != "spoke" && g.Mode != "observer" && g.Mode != "operator" {
		return nil, "GroupModeDenied"
	}
	sp, ok := decodeB64Len(g.SubjectStaticPub, 32)
	if !ok || !gv2ValidX25519Pub(sp) || goDeviceID(sp) != g.Subject {
		return nil, "InvalidGroupManifest"
	}
	if len(g.Caps) > groupMaxCaps {
		return nil, "InvalidGroupManifest"
	}
	for _, c := range g.Caps {
		if err := groupScopeOK(c, g.GroupID); err != nil {
			if err.Error() == "InvalidCapability" {
				return nil, "InvalidGroupManifest"
			}
			return nil, err.Error()
		}
	}
	if _, ok := decodeB64Len(g.Nonce, 16); !ok {
		return nil, "InvalidGroupManifest"
	}
	nb, err1 := parseStrictUTC(g.NotBefore)
	na, err2 := parseStrictUTC(g.NotAfter)
	if err1 != nil || err2 != nil || !na.After(nb) || na.Unix()-nb.Unix() > gv2MaxGrantValidity {
		return nil, "InvalidGroupManifest"
	}
	manExp, err := parseStrictUTC(target.ExpiresAt)
	if err != nil {
		return nil, "InvalidGroupManifest"
	}
	if now < nb.Unix()-gv2Skew || now >= na.Unix() || now >= manExp.Unix() {
		return nil, "GroupUnauthorized"
	}
	for _, m := range target.Members {
		if m.DeviceID == g.Subject {
			return nil, "GroupModeDenied"
		}
	}
	for _, r := range target.RevokedMembers {
		if r == g.Subject {
			return nil, "GroupMemberRevoked"
		}
	}
	if g.Subject != subjectID || !bytes.Equal(sp, subjectStatic) {
		return nil, "GroupUnauthorized"
	}
	if errName := gv2CheckSortedUniqueSigs(g.Sigs, 1, gv2MaxRoots); errName != "" {
		return nil, errName
	}
	if g.RootEpoch > target.RootEpoch {
		return nil, "GroupUnauthorized"
	}
	weights := map[string]uint32{}
	for _, r := range target.Roots {
		weights[r.DeviceID] = uint32(r.Votes)
	}
	currentEpoch := g.RootEpoch == target.RootEpoch
	var sum uint32
	var checks []gv2SigCheck
	for _, s := range g.Sigs {
		sigBytes, ok := decodeB64Len(s.Sig, 64+mldsa65.SignatureSize)
		if !ok {
			return nil, "InvalidSignature"
		}
		w := weights[s.DeviceID]
		if currentEpoch && w == 0 {
			return nil, "GroupUnauthorized"
		}
		if w == 0 {
			continue
		}
		sum += w
		checks = append(checks, gv2SigCheck{pub: pinnedRootPubs[s.DeviceID], sig: sigBytes})
	}
	if sum < uint32(target.Threshold) {
		return nil, "GroupQuorumInsufficient"
	}
	signed, err := gv2SignedBytesWithoutSigs(raw, "tendril-grant-v2\x00")
	if err != nil {
		return nil, "InvalidGroupManifest"
	}
	if errName := gv2VerifyHybridTwoPass(signed, checks); errName != "" {
		return nil, errName
	}
	return signed, ""
}

func gv2VerifyCRL(raw []byte, target *gv2Manifest, pinnedRootPubs map[string][]byte, activeRaw json.RawMessage, now int64) ([]byte, string) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, "InvalidGroupManifest"
	}
	if compact.Len() > gv2MaxCRLLen {
		return nil, "GroupBundleTooLarge"
	}
	var c gv2CRL
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, "InvalidGroupManifest"
	}
	if c.V != gv2Version || !validGroupID(c.GroupID) || c.Seq == 0 || c.Seq > gv2MaxSeq {
		return nil, "InvalidGroupManifest"
	}
	if c.GroupID != target.GroupID || c.GenesisHash != target.GenesisHash {
		return nil, "GroupUnauthorized"
	}
	if len(c.RevokedDevices) > gv2MaxCRLDevices || len(c.RevokedNonces) > gv2MaxCRLNonces {
		return nil, "InvalidGroupManifest"
	}
	for i, id := range c.RevokedDevices {
		if !validDeviceID(id) || (i > 0 && id <= c.RevokedDevices[i-1]) {
			return nil, "InvalidGroupManifest"
		}
	}
	for i, n := range c.RevokedNonces {
		if _, ok := decodeB64Len(n, 16); !ok || (i > 0 && n <= c.RevokedNonces[i-1]) {
			return nil, "InvalidGroupManifest"
		}
	}
	ts, err := parseStrictUTC(c.TS)
	if err != nil || ts.Unix() > now+gv2Skew {
		return nil, "InvalidGroupManifest"
	}
	if c.RootEpoch != target.RootEpoch {
		return nil, "GroupEpochMismatch"
	}
	signed, err := gv2SignedBytesWithoutSigs(raw, "tendril-crl-v2\x00")
	if err != nil {
		return nil, "InvalidGroupManifest"
	}
	if len(bytes.TrimSpace(activeRaw)) > 0 {
		var active gv2CRL
		if err := json.Unmarshal(activeRaw, &active); err != nil {
			return nil, "InvalidGroupManifest"
		}
		switch {
		case c.RootEpoch < active.RootEpoch || (c.RootEpoch == active.RootEpoch && c.Seq < active.Seq):
			return nil, "GroupSeqRollback"
		case c.RootEpoch == active.RootEpoch && c.Seq == active.Seq:
			activeSigned, err := gv2SignedBytesWithoutSigs(activeRaw, "tendril-crl-v2\x00")
			if err != nil {
				return nil, "InvalidGroupManifest"
			}
			if !bytes.Equal(activeSigned, signed) {
				return nil, "GroupManifestFork"
			}
			if reflect.DeepEqual(active.Sigs, c.Sigs) {
				return signed, ""
			}
		}
	}
	if errName := gv2CheckSortedUniqueSigs(c.Sigs, 1, gv2MaxRoots); errName != "" {
		return nil, errName
	}
	weights := map[string]uint32{}
	for _, r := range target.Roots {
		weights[r.DeviceID] = uint32(r.Votes)
	}
	var sum uint32
	var checks []gv2SigCheck
	for _, s := range c.Sigs {
		w := weights[s.DeviceID]
		if w == 0 {
			return nil, "GroupUnauthorized"
		}
		sigBytes, ok := decodeB64Len(s.Sig, 64+mldsa65.SignatureSize)
		if !ok {
			return nil, "InvalidSignature"
		}
		sum += w
		checks = append(checks, gv2SigCheck{pub: pinnedRootPubs[s.DeviceID], sig: sigBytes})
	}
	if sum < uint32(target.Threshold) {
		return nil, "GroupQuorumInsufficient"
	}
	if errName := gv2VerifyHybridTwoPass(signed, checks); errName != "" {
		return nil, errName
	}
	return signed, ""
}

func gv2VerifySyncSummary(raw []byte) string {
	if len(raw) > gv2MaxSyncSummaryLen {
		return "GroupBundleTooLarge"
	}
	if gv2HasNullField(raw, "crl_epoch", "crl_seq") {
		return "InvalidGroupManifest"
	}
	var s gv2SyncSummary
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return "InvalidGroupManifest"
	}
	if s.V != gv2Version || !validGroupID(s.GroupID) || s.RootEpoch == 0 || s.RootEpoch > gv2MaxSeq || s.Seq == 0 || s.Seq > gv2MaxSeq {
		return "InvalidGroupManifest"
	}
	if (s.CRLEpoch == nil) != (s.CRLSeq == nil) {
		return "InvalidGroupManifest"
	}
	if s.CRLEpoch != nil && (*s.CRLEpoch == 0 || *s.CRLEpoch > gv2MaxSeq || *s.CRLSeq == 0 || *s.CRLSeq > gv2MaxSeq) {
		return "InvalidGroupManifest"
	}
	return ""
}

func gv2ValidateEpochBatchBounds(raw []byte) string {
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return "InvalidGroupManifest"
	}
	if compact.Len() > gv2MaxBundleLen {
		return "GroupBundleTooLarge"
	}
	var b gv2EpochBatch
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return "InvalidGroupManifest"
	}
	if b.V != gv2Version || !validGroupID(b.GroupID) {
		return "InvalidGroupManifest"
	}
	if len(b.EpochManifests) > gv2MaxEpochBatchLen {
		return "InvalidGroupManifest"
	}
	return ""
}

func gv2EvalOverlap(oldRoots []gv2GroupRoot, oldThr uint16, newRoots []gv2GroupRoot, newThr uint16, preSigned []string) gv2ProposalExpected {
	oldIDs := map[string]bool{}
	for _, r := range oldRoots {
		oldIDs[r.DeviceID] = true
	}
	newWeights := map[string]uint32{}
	var strictlyNewTotal uint32
	for _, r := range newRoots {
		newWeights[r.DeviceID] = uint32(r.Votes)
		if !oldIDs[r.DeviceID] {
			strictlyNewTotal += uint32(r.Votes)
		}
	}
	var preSignedWeight uint32
	for _, id := range preSigned {
		preSignedWeight += newWeights[id]
	}
	n := len(oldRoots)
	hasMin := false
	var minOverlap uint32
	for mask := 0; mask < (1 << n); mask++ {
		var oldSum, ovNew uint32
		for i, r := range oldRoots {
			if mask&(1<<i) != 0 {
				oldSum += uint32(r.Votes)
				ovNew += newWeights[r.DeviceID]
			}
		}
		if oldSum >= uint32(oldThr) && (!hasMin || ovNew < minOverlap) {
			hasMin = true
			minOverlap = ovNew
		}
	}
	var deficit uint32
	if uint32(newThr) > minOverlap {
		deficit = uint32(newThr) - minOverlap
	}
	clamped := strictlyNewTotal < deficit
	req := strictlyNewTotal
	if deficit < req {
		req = deficit
	}
	var overlapNeeded uint32
	if uint32(newThr) > preSignedWeight {
		overlapNeeded = uint32(newThr) - preSignedWeight
	}
	var overlapTotal uint32
	var overlapRoots []gv2GroupRoot
	for _, r := range oldRoots {
		if _, ok := newWeights[r.DeviceID]; ok {
			overlapRoots = append(overlapRoots, r)
			overlapTotal += newWeights[r.DeviceID]
		}
	}
	critical := []string{}
	for _, r := range overlapRoots {
		without := overlapTotal - newWeights[r.DeviceID]
		if preSignedWeight+without < uint32(newThr) {
			critical = append(critical, r.DeviceID)
		}
	}
	return gv2ProposalExpected{
		RequiredPreSignedNewWeight: req,
		Clamped:                    clamped,
		OverlapNewWeightNeeded:     overlapNeeded,
		CriticalOverlapRoots:       critical,
	}
}

func gv2VerifyCheckpointManifest(t *testing.T, raw []byte, batchRaw []byte, cpEpoch uint64, cpHashHex string, cpPubs map[string]string, now int64) (*gv2PriorCtx, [32]byte) {
	t.Helper()
	if gv2HasNullField(batchRaw, "checkpoint_signing_pubs", "tip", "quorum_grant") {
		t.Fatal("checkpoint batch contains null optional field")
	}
	m, genHash, members, _, errName := gv2ValidateManifestSteps1To5(raw, now, true, false)
	if errName != "" {
		t.Fatalf("checkpoint validate failed: %s", errName)
	}
	if m.Recovery != nil {
		t.Fatal("checkpoint recovery manifests are not supported by Go checkpoint verifier")
	}
	if m.RootEpoch != cpEpoch || m.Genesis != nil || m.PrevEpochHash == nil {
		t.Fatalf("checkpoint epoch/genesis/prev_epoch_hash invalid")
	}
	if _, ok := decodeB64Len(*m.PrevEpochHash, 32); !ok {
		t.Fatal("checkpoint prev_epoch_hash invalid")
	}
	signed, err := gv2ManifestSignedBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	eh := sha256.Sum256(signed)
	if hex.EncodeToString(eh[:]) != cpHashHex {
		t.Fatalf("checkpoint epoch hash mismatch")
	}
	if m.GroupID != "grp_"+hex.EncodeToString(genHash[:8]) {
		t.Fatalf("checkpoint group_id mismatch")
	}
	rootIDs := map[string]bool{}
	weights := map[string]uint32{}
	for _, r := range m.Roots {
		rootIDs[r.DeviceID] = true
		weights[r.DeviceID] = uint32(r.Votes)
	}
	allKeys := map[string][]byte{}
	manifestKeyIDs := map[string]bool{}
	for id, enc := range m.RootSigningPubs {
		if !rootIDs[id] {
			t.Fatalf("checkpoint root_signing_pubs contains non-root key %s", id)
		}
		pub, ok := gv2ValidHybridPub(enc)
		if !ok || !gv2KeyMatchesMember(pub, members[id]) {
			t.Fatalf("checkpoint inline root key mismatch for %s", id)
		}
		manifestKeyIDs[id] = true
		allKeys[id] = pub
	}
	var batchFields map[string]json.RawMessage
	if err := json.Unmarshal(batchRaw, &batchFields); err != nil {
		t.Fatal(err)
	}
	_, cpPubsPresent := batchFields["checkpoint_signing_pubs"]
	missing := map[string]bool{}
	for id := range rootIDs {
		if !manifestKeyIDs[id] {
			missing[id] = true
		}
	}
	if len(missing) == 0 {
		if cpPubsPresent {
			t.Fatal("checkpoint_signing_pubs must be omitted when all root keys are inline")
		}
	} else {
		if !cpPubsPresent || len(cpPubs) == 0 || len(cpPubs) != len(missing) {
			t.Fatal("checkpoint_signing_pubs must exactly match roots absent from root_signing_pubs")
		}
		for id := range missing {
			enc, found := cpPubs[id]
			if !found {
				t.Fatalf("checkpoint missing key for carried-over root %s", id)
			}
			pub, ok := gv2ValidHybridPub(enc)
			if !ok || !gv2KeyMatchesMember(pub, members[id]) {
				t.Fatalf("checkpoint key mismatch for %s", id)
			}
			allKeys[id] = pub
		}
	}
	if errName := gv2CheckSortedUniqueSigs(m.Sigs, 1, gv2MaxSigsPerManifest); errName != "" {
		t.Fatalf("checkpoint sigs invalid: %s", errName)
	}
	var sum uint32
	nonRootSigs := 0
	var checks []gv2SigCheck
	for _, s := range m.Sigs {
		sigBytes, ok := decodeB64Len(s.Sig, 64+mldsa65.SignatureSize)
		if !ok {
			t.Fatalf("checkpoint bad sig len for %s", s.DeviceID)
		}
		if w := weights[s.DeviceID]; w > 0 {
			sum += w
			checks = append(checks, gv2SigCheck{pub: allKeys[s.DeviceID], sig: sigBytes})
		} else {
			nonRootSigs++
			if nonRootSigs > gv2MaxRoots {
				t.Fatalf("checkpoint too many non-root sigs: %d", nonRootSigs)
			}
		}
	}
	if sum < uint32(m.Threshold) {
		t.Fatalf("checkpoint quorum insufficient: %d < %d", sum, m.Threshold)
	}
	if errName := gv2VerifyHybridTwoPass(signed, checks); errName != "" {
		t.Fatalf("checkpoint sig verify failed: %s", errName)
	}
	return &gv2PriorCtx{
		raw:                   raw,
		manifest:              m,
		pinnedRootPubs:        allKeys,
		localEpochOpeningHash: eh,
	}, genHash
}

func TestGroupsV2(t *testing.T) {
	type keyEntry struct {
		DeviceID        string `json:"device_id"`
		StaticScalarHex string `json:"static_scalar_hex"`
		StaticPubHex    string `json:"static_pub_hex"`
		SigningPubHex   string `json:"signing_pub_hex"`
	}
	type manifestEntry struct {
		ID             string          `json:"id"`
		Label          string          `json:"label"`
		Manifest       json.RawMessage `json:"manifest"`
		SignedBytesHex string          `json:"signed_bytes_hex"`
		EpochHashHex   string          `json:"epoch_hash_hex"`
		WireLen        int             `json:"wire_len"`
	}
	type ctxEntry struct {
		Manifest                json.RawMessage   `json:"manifest"`
		PinnedRootKeyRefs       map[string]string `json:"pinned_root_key_refs"`
		LocalEpochOpeningHash   string            `json:"local_epoch_opening_hash_hex"`
		LocalRecoveryCommitment *string           `json:"local_recovery_commitment_hex"`
	}
	var v struct {
		NowUnix int64               `json:"now_unix"`
		Domains map[string]string   `json:"domains"`
		Limits  map[string]uint64   `json:"limits"`
		Keys    map[string]keyEntry `json:"keys"`
		Genesis []struct {
			ID                string          `json:"id"`
			Label             string          `json:"label"`
			Anchor            json.RawMessage `json:"anchor"`
			JCS               string          `json:"jcs"`
			GenesisHashHex    string          `json:"genesis_hash_hex"`
			GenesisHashB64URL string          `json:"genesis_hash_b64url"`
			GroupID           string          `json:"group_id"`
		} `json:"genesis"`
		Manifests   []manifestEntry `json:"manifests"`
		EpochChains struct {
			ProgressiveChain struct {
				ID             string          `json:"id"`
				GenesisHashHex string          `json:"genesis_hash_hex"`
				Epochs         []manifestEntry `json:"epochs"`
			} `json:"progressive_chain"`
			EvictionReplacement struct {
				ID       string        `json:"id"`
				PriorKey string        `json:"prior_key"`
				Manifest manifestEntry `json:"manifest"`
			} `json:"eviction_replacement"`
			ExpiredIntermediateCatchup struct {
				ID                     string          `json:"id"`
				GenesisHashHex         string          `json:"genesis_hash_hex"`
				IntermediateBatch      json.RawMessage `json:"intermediate_batch"`
				FinalBatch             json.RawMessage `json:"final_batch"`
				ExpectedTipSignedBytes string          `json:"expected_tip_signed_bytes_hex"`
			} `json:"expired_intermediate_catchup"`
			SeqJumpTip struct {
				ID                     string          `json:"id"`
				PriorKey               string          `json:"prior_key"`
				Batch                  json.RawMessage `json:"batch"`
				ExpectedTipSignedBytes string          `json:"expected_tip_signed_bytes_hex"`
			} `json:"seq_jump_tip"`
			CheckpointOnboarding struct {
				ID                     string          `json:"id"`
				GenesisHashHex         string          `json:"genesis_hash_hex"`
				CheckpointRootEpoch    uint64          `json:"checkpoint_root_epoch"`
				CheckpointEpochHashHex string          `json:"checkpoint_epoch_opening_hash_hex"`
				Batch                  json.RawMessage `json:"batch"`
				ExpectedTipSignedBytes string          `json:"expected_tip_signed_bytes_hex"`
			} `json:"checkpoint_onboarding"`
			OverlapPreconditions []struct {
				ID              string              `json:"id"`
				Label           string              `json:"label"`
				OldRoots        []gv2GroupRoot      `json:"old_roots"`
				OldThreshold    uint16              `json:"old_threshold"`
				NewRoots        []gv2GroupRoot      `json:"new_roots"`
				NewThreshold    uint16              `json:"new_threshold"`
				PreSignedNewIDs []string            `json:"pre_signed_new_ids"`
				Expected        gv2ProposalExpected `json:"expected"`
			} `json:"overlap_preconditions"`
		} `json:"epoch_chains"`
		Recovery struct {
			Anchor struct {
				ID                  string          `json:"id"`
				Anchor              json.RawMessage `json:"anchor"`
				JCS                 string          `json:"jcs"`
				RecoveryCommitHex   string          `json:"recovery_commitment_hex"`
				RecoveryCommitB64   string          `json:"recovery_commitment_b64url"`
			} `json:"anchor"`
			Transition struct {
				ID                    string          `json:"id"`
				PriorKey              string          `json:"prior_key"`
				Manifest              json.RawMessage `json:"manifest"`
				ManifestSignedHex     string          `json:"manifest_signed_bytes_hex"`
				RecoverySignedHex     string          `json:"recovery_signed_bytes_hex"`
				NewRecoveryCommitHex  string          `json:"new_recovery_commitment_hex"`
				NewRecoveryAnchor     json.RawMessage `json:"new_recovery_anchor"`
			} `json:"transition"`
		} `json:"recovery"`
		Grants []struct {
			ID             string          `json:"id"`
			Label          string          `json:"label"`
			TargetKey      string          `json:"target_key"`
			SubjectKeyRef  string          `json:"subject_key_ref"`
			Grant          json.RawMessage `json:"grant"`
			SignedBytesHex string          `json:"signed_bytes_hex"`
		} `json:"grants"`
		CRL struct {
			ID             string          `json:"id"`
			TargetKey      string          `json:"target_key"`
			CRL            json.RawMessage `json:"crl"`
			SignedBytesHex string          `json:"signed_bytes_hex"`
		} `json:"crl"`
		SyncSummary struct {
			ID          string `json:"id"`
			BareJSON    string `json:"bare_json"`
			WithCRLJSON string `json:"with_crl_json"`
		} `json:"sync_summary"`
		KDF []struct {
			ID                  string `json:"id"`
			Kind                string `json:"kind"`
			GroupRendezvousKey  string `json:"group_rendezvous_key_hex"`
			SaltGenesisHashHex  string `json:"salt_genesis_hash_hex"`
			GroupID             string `json:"group_id"`
			EdgeBootstrapHex    string `json:"edge_bootstrap_hex"`
			RvSeq               uint64 `json:"rv_seq"`
			MemberDeviceID      string `json:"member_device_id"`
			DomainHex           string `json:"domain_hex"`
			InfoHex             string `json:"info_hex"`
			OutputHex           string `json:"output_hex"`
			OutputB64URL        string `json:"output_b64url"`
			FrameHex            string `json:"frame_hex"`
			FrameLen            int    `json:"frame_len"`
		} `json:"kdf"`
		Contexts  map[string]ctxEntry `json:"contexts"`
		Negatives []struct {
			ID                  string          `json:"id"`
			Name                string          `json:"name"`
			Kind                string          `json:"kind"`
			ExpectedError       string          `json:"expected_error"`
			PriorKey            *string         `json:"prior_key"`
			TargetKey           string          `json:"target_key"`
			SubjectDeviceID     string          `json:"subject_device_id"`
			SubjectStaticPubHex string          `json:"subject_static_pub_hex"`
			ActiveCRL           json.RawMessage `json:"active_crl"`
			Payload             json.RawMessage `json:"payload"`
			RawJSON             string          `json:"raw_json"`
		} `json:"negatives"`
	}
	loadVector(t, "groups_v2.json", &v)

	var rawDoc any
	loadVector(t, "groups_v2.json", &rawDoc)
	var allIDs []string
	gv2CollectIDs(rawDoc, &allIDs)
	seenIDs := map[string]bool{}
	for _, id := range allIDs {
		if seenIDs[id] {
			t.Fatalf("duplicate GV2 ID: %s", id)
		}
		seenIDs[id] = true
	}

	wantDomains := map[string]string{
		"genesis_hex":             hex.EncodeToString([]byte("tendril-group-v2-genesis\x00")),
		"manifest_hex":            hex.EncodeToString([]byte("tendril-group-v2\x00")),
		"recovery_commitment_hex": hex.EncodeToString([]byte("tendril-group-v2-recovery\x00")),
		"recovery_exec_hex":       hex.EncodeToString([]byte("tendril-group-v2-recovery-exec\x00")),
		"grant_hex":               hex.EncodeToString([]byte("tendril-grant-v2\x00")),
		"crl_hex":                 hex.EncodeToString([]byte("tendril-crl-v2\x00")),
		"rv_key_hash_hex":         hex.EncodeToString([]byte("tendril-group-v2-rv-id\x00")),
		"edge_bootstrap_hash_hex": hex.EncodeToString([]byte("tendril-group-v2-edge-id\x00")),
		"edge_bootstrap_info_hex": hex.EncodeToString([]byte("tendril-group-v2-edge-bootstrap\x00")),
		"edge_mailbox_info_hex":   hex.EncodeToString([]byte("tendril-group-v2-edge-mailbox\x00")),
	}
	if !reflect.DeepEqual(v.Domains, wantDomains) {
		t.Fatalf("domains mismatch: got %+v, want %+v", v.Domains, wantDomains)
	}
	wantLimits := map[string]uint64{
		"max_roots":                  gv2MaxRoots,
		"max_root_weight":            gv2MaxRootWeight,
		"max_sigs_per_manifest":      gv2MaxSigsPerManifest,
		"max_members":                gv2MaxMembers,
		"max_revoked":                gv2MaxRevoked,
		"max_manifest_len":           gv2MaxManifestLen,
		"max_quorum_grant_len":       gv2MaxGrantLen,
		"max_quorum_crl_len":         gv2MaxCRLLen,
		"max_sync_summary_len":       gv2MaxSyncSummaryLen,
		"max_bundle_len":             gv2MaxBundleLen,
		"max_bundle_chunk_payload":   65486,
		"max_bundle_chunks":          32,
		"min_non_final_chunk_len":    1024,
		"max_inflight_bundles":       1,
		"max_epoch_batch_len":        gv2MaxEpochBatchLen,
		"max_pending_catchups":       8,
		"max_catchup_epochs":         128,
		"max_seq":                    gv2MaxSeq,
		"max_seq_jump":               gv2MaxSeqJump,
		"max_manifest_validity_secs": gv2MaxManifestValidity,
		"max_grant_validity_secs":    gv2MaxGrantValidity,
		"max_crl_devices":            gv2MaxCRLDevices,
		"max_crl_nonces":             gv2MaxCRLNonces,
		"max_edge_peers_total":       1024,
		"frame_0f_len":               gv2Frame0FLen,
	}
	if !reflect.DeepEqual(v.Limits, wantLimits) {
		t.Fatalf("limits mismatch: got %+v, want %+v", v.Limits, wantLimits)
	}

	// Verify keys
	for label, k := range v.Keys {
		scalar := mustHex(t, k.StaticScalarHex)
		pub, err := curve25519.X25519(scalar, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(pub) != k.StaticPubHex || goDeviceID(pub) != k.DeviceID {
			t.Fatalf("key %s static/device_id mismatch", label)
		}
	}

	buildCtx := func(name string) *gv2PriorCtx {
		ce, ok := v.Contexts[name]
		if !ok {
			t.Fatalf("missing context %s", name)
		}
		var m gv2Manifest
		if err := json.Unmarshal(ce.Manifest, &m); err != nil {
			t.Fatalf("context %s unmarshal: %v", name, err)
		}
		pubs := map[string][]byte{}
		for devID, ref := range ce.PinnedRootKeyRefs {
			pubs[devID] = mustHex(t, v.Keys[ref].SigningPubHex)
		}
		var eh [32]byte
		copy(eh[:], mustHex(t, ce.LocalEpochOpeningHash))
		var rec *[32]byte
		if ce.LocalRecoveryCommitment != nil {
			var rh [32]byte
			copy(rh[:], mustHex(t, *ce.LocalRecoveryCommitment))
			rec = &rh
		}
		return &gv2PriorCtx{
			raw:                     ce.Manifest,
			manifest:                &m,
			pinnedRootPubs:          pubs,
			localEpochOpeningHash:   eh,
			localRecoveryCommitment: rec,
		}
	}

	// Idempotent replay checks (omitted optionals on ch_e2, genesis present on man_1_with_rec)
	chE2ReplayCtx := buildCtx("ch_e2")
	if _, _, _, errName := gv2VerifyManifest(chE2ReplayCtx.raw, v.NowUnix+10, false, false, chE2ReplayCtx); errName != "" {
		t.Fatalf("ch_e2 idempotent replay failed: %s", errName)
	}
	man1ReplayCtx := buildCtx("man_1_with_rec")
	if _, _, _, errName := gv2VerifyManifest(man1ReplayCtx.raw, v.NowUnix, false, false, man1ReplayCtx); errName != "" {
		t.Fatalf("man_1 idempotent replay failed: %s", errName)
	}

	// 1. GV2-GEN-*
	if len(v.Genesis) != 3 {
		t.Fatalf("expected 3 genesis vectors, got %d", len(v.Genesis))
	}
	for _, g := range v.Genesis {
		_, h, errName := gv2ValidateGenesisAnchor(g.Anchor)
		if errName != "" {
			t.Fatalf("%s failed: %s", g.ID, errName)
		}
		jcs, err := gv2JCS(g.Anchor)
		if err != nil || string(jcs) != g.JCS {
			t.Fatalf("%s JCS mismatch", g.ID)
		}
		if hex.EncodeToString(h[:]) != g.GenesisHashHex || base64RawURLEncode(h[:]) != g.GenesisHashB64URL {
			t.Fatalf("%s genesis_hash mismatch", g.ID)
		}
		if "grp_"+hex.EncodeToString(h[:8]) != g.GroupID {
			t.Fatalf("%s group_id mismatch", g.ID)
		}
	}
	if v.Genesis[0].GenesisHashHex == v.Genesis[1].GenesisHashHex || v.Genesis[0].GroupID == v.Genesis[1].GroupID {
		t.Fatal("salt isolation failed between GV2-GEN-001 and GV2-GEN-002")
	}

	// 2. GV2-MAN-*
	for _, me := range v.Manifests {
		_, signed, _, errName := gv2VerifyManifest(me.Manifest, v.NowUnix, false, false, nil)
		if errName != "" {
			t.Fatalf("%s (%s) rejected: %s", me.ID, me.Label, errName)
		}
		if hex.EncodeToString(signed) != me.SignedBytesHex {
			t.Fatalf("%s signed_bytes mismatch", me.ID)
		}
		eh := sha256.Sum256(signed)
		if hex.EncodeToString(eh[:]) != me.EpochHashHex {
			t.Fatalf("%s epoch_hash mismatch", me.ID)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, me.Manifest); err != nil {
			t.Fatal(err)
		}
		if compact.Len() != me.WireLen {
			t.Fatalf("%s wire_len %d != %d", me.ID, compact.Len(), me.WireLen)
		}
	}

	// 3. GV2-EPOCH-*
	var progPrior *gv2PriorCtx
	for i, me := range v.EpochChains.ProgressiveChain.Epochs {
		m, signed, rootKeys, errName := gv2VerifyManifest(me.Manifest, v.NowUnix+int64(i*10), false, false, progPrior)
		if errName != "" {
			t.Fatalf("%s rejected: %s", me.ID, errName)
		}
		if hex.EncodeToString(signed) != me.SignedBytesHex {
			t.Fatalf("%s signed_bytes mismatch", me.ID)
		}
		eh := sha256.Sum256(signed)
		if hex.EncodeToString(eh[:]) != me.EpochHashHex {
			t.Fatalf("%s epoch_hash mismatch", me.ID)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, me.Manifest); err != nil {
			t.Fatal(err)
		}
		if compact.Len() != me.WireLen {
			t.Fatalf("%s wire_len %d != %d", me.ID, compact.Len(), me.WireLen)
		}
		progPrior = &gv2PriorCtx{
			raw:                   me.Manifest,
			manifest:              m,
			pinnedRootPubs:        rootKeys,
			localEpochOpeningHash: eh,
		}
	}

	evPrior := buildCtx(v.EpochChains.EvictionReplacement.PriorKey)
	evEntry := v.EpochChains.EvictionReplacement.Manifest
	if _, signed, _, errName := gv2VerifyManifest(evEntry.Manifest, v.NowUnix+20, false, false, evPrior); errName != "" || hex.EncodeToString(signed) != evEntry.SignedBytesHex {
		t.Fatalf("%s failed: %s", evEntry.ID, errName)
	} else {
		evHash := sha256.Sum256(signed)
		if hex.EncodeToString(evHash[:]) != evEntry.EpochHashHex {
			t.Fatalf("%s epoch_hash mismatch", evEntry.ID)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, evEntry.Manifest); err != nil {
			t.Fatal(err)
		}
		if compact.Len() != evEntry.WireLen {
			t.Fatalf("%s wire_len %d != %d", evEntry.ID, compact.Len(), evEntry.WireLen)
		}
	}

	// Expired intermediate catch-up
	var interBatch, finalBatch gv2EpochBatch
	if err := json.Unmarshal(v.EpochChains.ExpiredIntermediateCatchup.IntermediateBatch, &interBatch); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(v.EpochChains.ExpiredIntermediateCatchup.FinalBatch, &finalBatch); err != nil {
		t.Fatal(err)
	}
	if len(interBatch.Tip) != 0 || len(finalBatch.EpochManifests) != 0 || interBatch.GroupID != finalBatch.GroupID {
		t.Fatalf("%s batch shape mismatch", v.EpochChains.ExpiredIntermediateCatchup.ID)
	}
	var stage *gv2PriorCtx
	for i, raw := range interBatch.EpochManifests {
		m, signed, keys, errName := gv2VerifyManifest(raw, v.NowUnix, true, true, stage)
		if errName != "" {
			t.Fatalf("%s stage[%d] rejected: %s", v.EpochChains.ExpiredIntermediateCatchup.ID, i, errName)
		}
		if m.GroupID != interBatch.GroupID {
			t.Fatalf("%s stage[%d] group_id mismatch", v.EpochChains.ExpiredIntermediateCatchup.ID, i)
		}
		if i == 0 {
			genBytes, ok := decodeB64Len(m.GenesisHash, 32)
			if !ok || hex.EncodeToString(genBytes) != v.EpochChains.ExpiredIntermediateCatchup.GenesisHashHex {
				t.Fatalf("%s genesis_hash mismatch", v.EpochChains.ExpiredIntermediateCatchup.ID)
			}
		} else {
			prevTS, _ := parseStrictUTC(stage.manifest.TS)
			curTS, _ := parseStrictUTC(m.TS)
			if m.RootEpoch != stage.manifest.RootEpoch+1 || m.Seq <= stage.manifest.Seq || curTS.Before(prevTS) {
				t.Fatalf("%s stage[%d] chain progression invalid", v.EpochChains.ExpiredIntermediateCatchup.ID, i)
			}
		}
		stage = &gv2PriorCtx{raw: raw, manifest: m, pinnedRootPubs: keys, localEpochOpeningHash: sha256.Sum256(signed)}
	}
	if tipM, signed, _, errName := gv2VerifyManifest(finalBatch.Tip, v.NowUnix, false, true, stage); errName != "" || hex.EncodeToString(signed) != v.EpochChains.ExpiredIntermediateCatchup.ExpectedTipSignedBytes {
		t.Fatalf("%s tip failed: %s", v.EpochChains.ExpiredIntermediateCatchup.ID, errName)
	} else {
		prevTS, _ := parseStrictUTC(stage.manifest.TS)
		tipTS, _ := parseStrictUTC(tipM.TS)
		if tipM.GroupID != finalBatch.GroupID || tipM.RootEpoch != stage.manifest.RootEpoch+1 || tipM.Seq <= stage.manifest.Seq || tipTS.Before(prevTS) {
			t.Fatalf("%s tip progression invalid", v.EpochChains.ExpiredIntermediateCatchup.ID)
		}
	}

	// Seq jump > 65_536
	var jumpBatch gv2EpochBatch
	if err := json.Unmarshal(v.EpochChains.SeqJumpTip.Batch, &jumpBatch); err != nil {
		t.Fatal(err)
	}
	jumpPrior := buildCtx(v.EpochChains.SeqJumpTip.PriorKey)
	if _, _, _, errName := gv2VerifyManifest(jumpBatch.Tip, v.NowUnix+5, false, false, jumpPrior); errName != "InvalidGroupManifest" {
		t.Fatalf("%s expected direct jump rejection, got %s", v.EpochChains.SeqJumpTip.ID, errName)
	}
	if _, signed, _, errName := gv2VerifyManifest(jumpBatch.Tip, v.NowUnix+5, false, true, jumpPrior); errName != "" || hex.EncodeToString(signed) != v.EpochChains.SeqJumpTip.ExpectedTipSignedBytes {
		t.Fatalf("%s batch jump failed: %s", v.EpochChains.SeqJumpTip.ID, errName)
	}

	// Checkpoint onboarding
	var cpBatch gv2EpochBatch
	if err := json.Unmarshal(v.EpochChains.CheckpointOnboarding.Batch, &cpBatch); err != nil {
		t.Fatal(err)
	}
	cpStage, cpGen := gv2VerifyCheckpointManifest(
		t,
		cpBatch.EpochManifests[0],
		v.EpochChains.CheckpointOnboarding.Batch,
		v.EpochChains.CheckpointOnboarding.CheckpointRootEpoch,
		v.EpochChains.CheckpointOnboarding.CheckpointEpochHashHex,
		cpBatch.CheckpointSigningPubs,
		v.NowUnix+25,
	)
	if cpBatch.GroupID != cpStage.manifest.GroupID {
		t.Fatalf("%s batch group_id mismatch", v.EpochChains.CheckpointOnboarding.ID)
	}
	if hex.EncodeToString(cpGen[:]) != v.EpochChains.CheckpointOnboarding.GenesisHashHex {
		t.Fatalf("%s genesis mismatch", v.EpochChains.CheckpointOnboarding.ID)
	}
	if tipM, signed, _, errName := gv2VerifyManifest(cpBatch.Tip, v.NowUnix+25, false, true, cpStage); errName != "" || hex.EncodeToString(signed) != v.EpochChains.CheckpointOnboarding.ExpectedTipSignedBytes {
		t.Fatalf("%s tip failed: %s", v.EpochChains.CheckpointOnboarding.ID, errName)
	} else if tipM.RootEpoch != v.EpochChains.CheckpointOnboarding.CheckpointRootEpoch+1 {
		t.Fatalf("%s tip root_epoch = %d, want %d", v.EpochChains.CheckpointOnboarding.ID, tipM.RootEpoch, v.EpochChains.CheckpointOnboarding.CheckpointRootEpoch+1)
	}

	// R12 overlap preconditions
	for _, oc := range v.EpochChains.OverlapPreconditions {
		got := gv2EvalOverlap(oc.OldRoots, oc.OldThreshold, oc.NewRoots, oc.NewThreshold, oc.PreSignedNewIDs)
		if !reflect.DeepEqual(got, oc.Expected) {
			t.Fatalf("%s (%s): got %+v, want %+v", oc.ID, oc.Label, got, oc.Expected)
		}
	}

	// 4. GV2-REC-*
	_, recCommit, errName := gv2ValidateRecoveryAnchor(v.Recovery.Anchor.Anchor)
	if errName != "" {
		t.Fatalf("%s failed: %s", v.Recovery.Anchor.ID, errName)
	}
	recJCS, err := gv2JCS(v.Recovery.Anchor.Anchor)
	if err != nil || string(recJCS) != v.Recovery.Anchor.JCS {
		t.Fatalf("%s JCS mismatch", v.Recovery.Anchor.ID)
	}
	if hex.EncodeToString(recCommit[:]) != v.Recovery.Anchor.RecoveryCommitHex || base64RawURLEncode(recCommit[:]) != v.Recovery.Anchor.RecoveryCommitB64 {
		t.Fatalf("%s recovery_commitment mismatch", v.Recovery.Anchor.ID)
	}
	recPrior := buildCtx(v.Recovery.Transition.PriorKey)
	_, recManSigned, _, errName := gv2VerifyManifest(v.Recovery.Transition.Manifest, v.NowUnix+15, false, false, recPrior)
	if errName != "" {
		t.Fatalf("%s rejected: %s", v.Recovery.Transition.ID, errName)
	}
	if hex.EncodeToString(recManSigned) != v.Recovery.Transition.ManifestSignedHex {
		t.Fatalf("%s manifest signed bytes mismatch", v.Recovery.Transition.ID)
	}
	recExec := append([]byte("tendril-group-v2-recovery-exec\x00"), recManSigned...)
	if hex.EncodeToString(recExec) != v.Recovery.Transition.RecoverySignedHex {
		t.Fatalf("%s recovery signed bytes mismatch", v.Recovery.Transition.ID)
	}
	_, newRecCommit, errName := gv2ValidateRecoveryAnchor(v.Recovery.Transition.NewRecoveryAnchor)
	if errName != "" || hex.EncodeToString(newRecCommit[:]) != v.Recovery.Transition.NewRecoveryCommitHex {
		t.Fatalf("%s new recovery commitment mismatch", v.Recovery.Transition.ID)
	}

	// 5. GV2-GRANT-*, GV2-CRL-*, GV2-SYNC-*
	for _, gv := range v.Grants {
		ctx := buildCtx(gv.TargetKey)
		sub := v.Keys[gv.SubjectKeyRef]
		signed, errName := gv2VerifyGrant(gv.Grant, ctx.manifest, ctx.pinnedRootPubs, sub.DeviceID, mustHex(t, sub.StaticPubHex), v.NowUnix+10)
		if errName != "" {
			t.Fatalf("%s (%s) rejected: %s", gv.ID, gv.Label, errName)
		}
		if hex.EncodeToString(signed) != gv.SignedBytesHex {
			t.Fatalf("%s signed bytes mismatch", gv.ID)
		}
	}

	crlCtx := buildCtx(v.CRL.TargetKey)
	crlSigned, errName := gv2VerifyCRL(v.CRL.CRL, crlCtx.manifest, crlCtx.pinnedRootPubs, nil, v.NowUnix)
	if errName != "" || hex.EncodeToString(crlSigned) != v.CRL.SignedBytesHex {
		t.Fatalf("%s failed: %s", v.CRL.ID, errName)
	}
	if _, errName := gv2VerifyCRL(v.CRL.CRL, crlCtx.manifest, crlCtx.pinnedRootPubs, v.CRL.CRL, v.NowUnix); errName != "" {
		t.Fatalf("%s idempotent replay failed: %s", v.CRL.ID, errName)
	}

	if errName := gv2VerifySyncSummary([]byte(v.SyncSummary.BareJSON)); errName != "" {
		t.Fatalf("%s bare rejected: %s", v.SyncSummary.ID, errName)
	}
	var bareSync gv2SyncSummary
	if err := json.Unmarshal([]byte(v.SyncSummary.BareJSON), &bareSync); err != nil {
		t.Fatal(err)
	}
	bareRoundTrip, err := json.Marshal(bareSync)
	if err != nil {
		t.Fatal(err)
	}
	if bareSync.V != gv2Version || bareSync.GroupID != crlCtx.manifest.GroupID || bareSync.RootEpoch != 1 || bareSync.Seq != 1 || bareSync.CRLEpoch != nil || bareSync.CRLSeq != nil {
		t.Fatalf("%s bare fields mismatch: %+v", v.SyncSummary.ID, bareSync)
	}
	if string(bareRoundTrip) != v.SyncSummary.BareJSON {
		t.Fatalf("%s bare round-trip mismatch: %s != %s", v.SyncSummary.ID, bareRoundTrip, v.SyncSummary.BareJSON)
	}
	if errName := gv2VerifySyncSummary([]byte(v.SyncSummary.WithCRLJSON)); errName != "" {
		t.Fatalf("%s with_crl rejected: %s", v.SyncSummary.ID, errName)
	}
	var crlSync gv2SyncSummary
	if err := json.Unmarshal([]byte(v.SyncSummary.WithCRLJSON), &crlSync); err != nil {
		t.Fatal(err)
	}
	if crlSync.V != gv2Version || crlSync.GroupID != crlCtx.manifest.GroupID || crlSync.RootEpoch != 1 || crlSync.Seq != 1 || crlSync.CRLEpoch == nil || *crlSync.CRLEpoch != 1 || crlSync.CRLSeq == nil || *crlSync.CRLSeq != 1 {
		t.Fatalf("%s with_crl fields mismatch: %+v", v.SyncSummary.ID, crlSync)
	}
	crlSyncRT, err := json.Marshal(crlSync)
	if err != nil {
		t.Fatal(err)
	}
	if string(crlSyncRT) != v.SyncSummary.WithCRLJSON {
		t.Fatalf("%s with_crl round-trip mismatch: %s != %s", v.SyncSummary.ID, crlSyncRT, v.SyncSummary.WithCRLJSON)
	}

	// 6. GV2-KDF-*
	for _, kv := range v.KDF {
		switch kv.Kind {
		case "edge_bootstrap":
			info := []byte("tendril-group-v2-edge-bootstrap\x00" + kv.GroupID)
			if hex.EncodeToString(info) != kv.InfoHex {
				t.Fatalf("%s info mismatch", kv.ID)
			}
			got := hkdf32(t, mustHex(t, kv.GroupRendezvousKey), mustHex(t, kv.SaltGenesisHashHex), info)
			if hex.EncodeToString(got) != kv.OutputHex {
				t.Fatalf("%s output mismatch", kv.ID)
			}
		case "group_edge_mailbox":
			info := []byte("tendril-group-v2-edge-mailbox\x00" + kv.MemberDeviceID)
			if hex.EncodeToString(info) != kv.InfoHex {
				t.Fatalf("%s info mismatch", kv.ID)
			}
			var salt [8]byte
			binary.BigEndian.PutUint64(salt[:], kv.RvSeq)
			got := hkdf32(t, mustHex(t, kv.EdgeBootstrapHex), salt[:], info)
			if hex.EncodeToString(got) != kv.OutputHex {
				t.Fatalf("%s output mismatch", kv.ID)
			}
		case "rendezvous_key_hash":
			dom := mustHex(t, kv.DomainHex)
			if !bytes.Equal(dom, []byte("tendril-group-v2-rv-id\x00")) {
				t.Fatalf("%s domain mismatch", kv.ID)
			}
			in := append(append([]byte{}, dom...), []byte(kv.GroupID)...)
			in = append(in, mustHex(t, kv.GroupRendezvousKey)...)
			sum := sha256.Sum256(in)
			if hex.EncodeToString(sum[:]) != kv.OutputHex || base64RawURLEncode(sum[:]) != kv.OutputB64URL {
				t.Fatalf("%s hash mismatch", kv.ID)
			}
		case "edge_bootstrap_hash":
			dom := mustHex(t, kv.DomainHex)
			if !bytes.Equal(dom, []byte("tendril-group-v2-edge-id\x00")) {
				t.Fatalf("%s domain mismatch", kv.ID)
			}
			in := append(append([]byte{}, dom...), []byte(kv.GroupID)...)
			in = append(in, mustHex(t, kv.EdgeBootstrapHex)...)
			sum := sha256.Sum256(in)
			if hex.EncodeToString(sum[:]) != kv.OutputHex || base64RawURLEncode(sum[:]) != kv.OutputB64URL {
				t.Fatalf("%s hash mismatch", kv.ID)
			}
		case "frame_0f":
			frame := append([]byte(kv.GroupID), 0, 0, 0, 0, 0, 0, 0, 0)
			binary.BigEndian.PutUint64(frame[20:28], kv.RvSeq)
			frame = append(frame, mustHex(t, kv.EdgeBootstrapHex)...)
			if len(frame) != gv2Frame0FLen || kv.FrameLen != gv2Frame0FLen || hex.EncodeToString(frame) != kv.FrameHex {
				t.Fatalf("%s 0x0F frame mismatch", kv.ID)
			}
		default:
			t.Fatalf("unknown kdf kind %s", kv.Kind)
		}
	}

	// 7. GV2-NEG-*
	if len(v.Negatives) != 50 {
		t.Fatalf("expected 50 negative vectors, got %d", len(v.Negatives))
	}
	for _, neg := range v.Negatives {
		var got string
		switch neg.Kind {
		case "manifest":
			var prior *gv2PriorCtx
			if neg.PriorKey != nil {
				prior = buildCtx(*neg.PriorKey)
			}
			_, _, _, got = gv2VerifyManifest(neg.Payload, v.NowUnix+25, false, false, prior)
		case "genesis_anchor":
			_, _, got = gv2ValidateGenesisAnchor(neg.Payload)
		case "recovery_anchor":
			_, _, got = gv2ValidateRecoveryAnchor(neg.Payload)
		case "grant":
			ctx := buildCtx(neg.TargetKey)
			_, got = gv2VerifyGrant(neg.Payload, ctx.manifest, ctx.pinnedRootPubs, neg.SubjectDeviceID, mustHex(t, neg.SubjectStaticPubHex), v.NowUnix+10)
		case "crl":
			ctx := buildCtx(neg.TargetKey)
			_, got = gv2VerifyCRL(neg.Payload, ctx.manifest, ctx.pinnedRootPubs, neg.ActiveCRL, v.NowUnix)
		case "sync_summary":
			got = gv2VerifySyncSummary([]byte(neg.RawJSON))
		default:
			t.Fatalf("%s unknown negative kind %s", neg.ID, neg.Kind)
		}
		if got != neg.ExpectedError {
			t.Fatalf("%s (%s): got %q, want %q", neg.ID, neg.Name, got, neg.ExpectedError)
		}
	}

	// 8. Parametric oversize byte-limit and count-bound negatives (kept out of JSON fixture)
	compactJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	manCtx := buildCtx("man_2")
	var baseManMap map[string]any
	if err := json.Unmarshal(manCtx.raw, &baseManMap); err != nil {
		t.Fatal(err)
	}

	// Manifest > gv2MaxManifestLen (exact +1 byte compact JSON)
	baseManCompact := compactJSON(t, baseManMap)
	manNameLen := len(baseManMap["name"].(string))
	baseManMap["name"] = strings.Repeat("a", gv2MaxManifestLen+1-len(baseManCompact)+manNameLen)
	bigManBytes := compactJSON(t, baseManMap)
	if len(bigManBytes) != gv2MaxManifestLen+1 {
		t.Fatalf("big manifest len = %d, want %d", len(bigManBytes), gv2MaxManifestLen+1)
	}
	if _, _, _, got := gv2VerifyManifest(bigManBytes, v.NowUnix, false, false, nil); got != "GroupManifestTooLarge" {
		t.Fatalf("oversize manifest: got %q, want %q", got, "GroupManifestTooLarge")
	}

	// Grant > gv2MaxGrantLen (exact +1 byte compact JSON)
	var baseGrantMap map[string]any
	if err := json.Unmarshal(v.Grants[0].Grant, &baseGrantMap); err != nil {
		t.Fatal(err)
	}
	baseGrantCompact := compactJSON(t, baseGrantMap)
	grantNonceLen := len(baseGrantMap["nonce"].(string))
	baseGrantMap["nonce"] = strings.Repeat("a", gv2MaxGrantLen+1-len(baseGrantCompact)+grantNonceLen)
	bigGrantBytes := compactJSON(t, baseGrantMap)
	if len(bigGrantBytes) != gv2MaxGrantLen+1 {
		t.Fatalf("big grant len = %d, want %d", len(bigGrantBytes), gv2MaxGrantLen+1)
	}
	sub := v.Keys[v.Grants[0].SubjectKeyRef]
	if _, got := gv2VerifyGrant(bigGrantBytes, manCtx.manifest, manCtx.pinnedRootPubs, sub.DeviceID, mustHex(t, sub.StaticPubHex), v.NowUnix); got != "GroupBundleTooLarge" {
		t.Fatalf("oversize grant: got %q, want %q", got, "GroupBundleTooLarge")
	}

	// CRL > gv2MaxCRLLen (exact +1 byte compact JSON)
	var baseCRLMap map[string]any
	if err := json.Unmarshal(v.CRL.CRL, &baseCRLMap); err != nil {
		t.Fatal(err)
	}
	baseCRLCompact := compactJSON(t, baseCRLMap)
	revDevs := baseCRLMap["revoked_devices"].([]any)
	firstLen := len(revDevs[0].(string))
	revDevs[0] = strings.Repeat("a", gv2MaxCRLLen+1-len(baseCRLCompact)+firstLen)
	bigCRLBytes := compactJSON(t, baseCRLMap)
	if len(bigCRLBytes) != gv2MaxCRLLen+1 {
		t.Fatalf("big crl len = %d, want %d", len(bigCRLBytes), gv2MaxCRLLen+1)
	}
	if _, got := gv2VerifyCRL(bigCRLBytes, manCtx.manifest, manCtx.pinnedRootPubs, nil, v.NowUnix); got != "GroupBundleTooLarge" {
		t.Fatalf("oversize crl: got %q, want %q", got, "GroupBundleTooLarge")
	}

	// members = 257 (> gv2MaxMembers)
	var manyMembersMan gv2Manifest
	if err := json.Unmarshal(manCtx.raw, &manyMembersMan); err != nil {
		t.Fatal(err)
	}
	templateMember := manyMembersMan.Members[3]
	manyMembersMan.Members = make([]gv2Member, gv2MaxMembers+1)
	for i := range manyMembersMan.Members {
		manyMembersMan.Members[i] = templateMember
	}
	manyMembersBytes := compactJSON(t, manyMembersMan)
	if len(manyMembersBytes) > gv2MaxManifestLen {
		t.Fatalf("many members manifest exceeds byte cap: %d > %d", len(manyMembersBytes), gv2MaxManifestLen)
	}
	if _, _, _, got := gv2VerifyManifest(manyMembersBytes, v.NowUnix, false, false, nil); got != "InvalidGroupManifest" {
		t.Fatalf("members=257: got %q, want %q", got, "InvalidGroupManifest")
	}

	// revoked = 1025 (> gv2MaxRevoked)
	var manyRevokedMan gv2Manifest
	if err := json.Unmarshal(manCtx.raw, &manyRevokedMan); err != nil {
		t.Fatal(err)
	}
	manyRevokedMan.RevokedMembers = make([]string, gv2MaxRevoked+1)
	for i := range manyRevokedMan.RevokedMembers {
		manyRevokedMan.RevokedMembers[i] = "dev_" + hex.EncodeToString([]byte{0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
	}
	manyRevokedBytes := compactJSON(t, manyRevokedMan)
	if len(manyRevokedBytes) > gv2MaxManifestLen {
		t.Fatalf("many revoked manifest exceeds byte cap: %d > %d", len(manyRevokedBytes), gv2MaxManifestLen)
	}
	if _, _, _, got := gv2VerifyManifest(manyRevokedBytes, v.NowUnix, false, false, nil); got != "InvalidGroupManifest" {
		t.Fatalf("revoked=1025: got %q, want %q", got, "InvalidGroupManifest")
	}

	// batch = 17 (> gv2MaxEpochBatchLen)
	overManifests := make([]json.RawMessage, gv2MaxEpochBatchLen+1)
	for i := range overManifests {
		overManifests[i] = manCtx.raw
	}
	overBatchBytes := compactJSON(t, map[string]any{
		"v":               gv2Version,
		"group_id":        manCtx.manifest.GroupID,
		"epoch_manifests": overManifests,
	})
	if len(overBatchBytes) > gv2MaxBundleLen {
		t.Fatalf("over batch exceeds byte cap: %d > %d", len(overBatchBytes), gv2MaxBundleLen)
	}
	if got := gv2ValidateEpochBatchBounds(overBatchBytes); got != "InvalidGroupManifest" {
		t.Fatalf("batch=17: got %q, want %q", got, "InvalidGroupManifest")
	}
}
