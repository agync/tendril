package tendril

/*
#include <stdlib.h>
#include "tendril.h"
*/
import "C"

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"unsafe"
)

// Sender authentication context constants for Endpoint.GroupV2IngestLocalGrant.
const (
	GroupV2SenderBound           uint8 = 0
	GroupV2SenderBoundRoutedMesh uint8 = 1
	GroupV2SenderUnboundPaired   uint8 = 2
)

// GroupV2Error reports a groups-v2 FFI error along with its stable machine code when present.
type GroupV2Error struct {
	Code    string
	Message string
	RC      int
}

func (e *GroupV2Error) Error() string {
	return fmt.Sprintf("tendril ffi error (%d): %s", e.RC, e.Message)
}

func groupV2Err(rc C.int32_t) error {
	msg, code := failure()
	if refused := refusalFromCode(code, msg); refused != nil {
		return refused
	}
	if msg == "" {
		msg = fmt.Sprintf("code %d", int(rc))
	}
	if code != "" {
		return &GroupV2Error{Code: code, Message: msg, RC: int(rc)}
	}
	return fmt.Errorf("tendril ffi error (%d): %s", int(rc), msg)
}

// GroupV2Event is one event from GroupV2.PollEvent. Event is one of "app_data",
// "manifest_updated", "crl_updated", "grant_updated", "member_joined", "member_revoked", or
// "audit".
type GroupV2Event struct {
	Event          string          `json:"event"`
	SenderDeviceID string          `json:"sender_device_id,omitempty"`
	PayloadB64     string          `json:"payload_b64,omitempty"`
	RootEpoch      uint64          `json:"root_epoch,omitempty"`
	Seq            uint64          `json:"seq,omitempty"`
	Mode           string          `json:"mode,omitempty"`
	DeviceID       string          `json:"device_id,omitempty"`
	Audit          json.RawMessage `json:"audit,omitempty"`
}

// Payload decodes the application payload of an "app_data" event.
func (e *GroupV2Event) Payload() ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(e.PayloadB64)
}

// VerifiedMemberPinV2 is one active verified inline member pin (public fields only).
type VerifiedMemberPinV2 struct {
	DeviceID       string   `json:"device_id"`
	Mode           string   `json:"mode"`
	StaticPub      string   `json:"static_pub"`
	SigningPubHash string   `json:"signing_pub_hash"`
	Caps           []string `json:"caps"`
}

// GroupV2DeriveGenesis derives group_id and base64url genesis_hash from a GenesisAnchor JSON object.
func GroupV2DeriveGenesis(genesisAnchorJSON string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cAnchor, err := toCStr(genesisAnchorJSON, "genesisAnchorJSON")
	if err != nil {
		return "", err
	}
	defer C.free(unsafe.Pointer(cAnchor))
	var out *C.char
	if rc := C.tendril_group_v2_derive_genesis_json(cAnchor, &out); rc != C.TENDRIL_OK {
		return "", groupV2Err(rc)
	}
	return takeOutCStr(out), nil
}

// GroupV2AssembleManifest assembles a signed GroupManifestV2 wire JSON from proposal and shares.
func GroupV2AssembleManifest(proposalJSON, sharesJSON string) (string, error) {
	return groupV2Assemble(proposalJSON, sharesJSON, "proposalJSON", func(cp, cs *C.char, out **C.char) C.int32_t {
		return C.tendril_group_v2_assemble_manifest(cp, cs, out)
	})
}

// GroupV2AssembleGrant assembles a signed QuorumGrant wire JSON from unsigned grant and shares.
func GroupV2AssembleGrant(grantUnsignedJSON, sharesJSON string) (string, error) {
	return groupV2Assemble(grantUnsignedJSON, sharesJSON, "grantUnsignedJSON", func(cp, cs *C.char, out **C.char) C.int32_t {
		return C.tendril_group_v2_assemble_grant(cp, cs, out)
	})
}

// GroupV2AssembleCrl assembles a signed QuorumRevocationList wire JSON from unsigned CRL and shares.
func GroupV2AssembleCrl(crlUnsignedJSON, sharesJSON string) (string, error) {
	return groupV2Assemble(crlUnsignedJSON, sharesJSON, "crlUnsignedJSON", func(cp, cs *C.char, out **C.char) C.int32_t {
		return C.tendril_group_v2_assemble_crl(cp, cs, out)
	})
}

func groupV2Assemble(
	proposalJSON, sharesJSON, proposalName string,
	call func(*C.char, *C.char, **C.char) C.int32_t,
) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cp, err := toCStr(proposalJSON, proposalName)
	if err != nil {
		return "", err
	}
	defer C.free(unsafe.Pointer(cp))
	cs, err := toCStr(sharesJSON, "sharesJSON")
	if err != nil {
		return "", err
	}
	defer C.free(unsafe.Pointer(cs))
	var out *C.char
	if rc := call(cp, cs, &out); rc != C.TENDRIL_OK {
		return "", groupV2Err(rc)
	}
	return takeOutCStr(out), nil
}

// GroupV2InitSingle initializes a 1-of-1 v2 quorum group rooted at this endpoint and returns its
// signed manifest wire JSON.
func (ep *Endpoint) GroupV2InitSingle(
	name string,
	minWireVersion uint8,
	endpoints []string,
	ttlSecs uint64,
) (string, error) {
	var manifest string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cName, err := toCStr(name, "name")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cName))
		var out *C.char
		var rc C.int32_t
		if err := optJSONList(endpoints, "endpoints", func(ce *C.char) error {
			rc = C.tendril_group_v2_init_single(h, cName, C.uint8_t(minWireVersion), ce, C.uint64_t(ttlSecs), &out)
			return nil
		}); err != nil {
			return err
		}
		if rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		manifest = takeOutCStr(out)
		return nil
	})
	return manifest, err
}

// GroupV2RemoveMember removes and permanently revokes a non-root member from a v2 quorum group.
// Returns JSON `{"status":"signed","manifest":...}` when the local root meets quorum (atomically
// rotating 0x0B secrets for min_wire_version == 2), or `{"status":"proposal","proposal":...}` for
// multi-root min_wire_version == 1 groups. Multi-root min_wire_version == 2 groups fail closed
// with code "group_unauthorized".
func (ep *Endpoint) GroupV2RemoveMember(
	groupID, peerID string,
	ttlSecs uint64,
	supersedeSigned bool,
) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cgid, err := toCStr(groupID, "groupID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cgid))
		cpeer, err := toCStr(peerID, "peerID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cpeer))
		var supersede C.uint8_t
		if supersedeSigned {
			supersede = 1
		}
		var out *C.char
		if rc := C.tendril_group_v2_remove_member(
			h, cgid, cpeer, C.uint64_t(ttlSecs), supersede, &out,
		); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2ValidateProposal runs read-only R12 epoch-overlap validation for a manifest proposal.
func (ep *Endpoint) GroupV2ValidateProposal(proposalJSON, preSignedSharesJSON string) (string, error) {
	return ep.groupV2ProposalOp(proposalJSON, preSignedSharesJSON, func(h *C.TendrilEndpoint, cp, cs *C.char, out **C.char) C.int32_t {
		return C.tendril_group_v2_validate_proposal(h, cp, cs, out)
	})
}

// GroupV2PrepareAndSignManifest persists R12 signing guards under .groups.lock + fsync and signs
// one manifest share.
func (ep *Endpoint) GroupV2PrepareAndSignManifest(proposalJSON, preSignedSharesJSON string) (string, error) {
	return ep.groupV2ProposalOp(proposalJSON, preSignedSharesJSON, func(h *C.TendrilEndpoint, cp, cs *C.char, out **C.char) C.int32_t {
		return C.tendril_group_v2_prepare_and_sign_manifest(h, cp, cs, out)
	})
}

func (ep *Endpoint) groupV2ProposalOp(
	proposalJSON, preSignedSharesJSON string,
	call func(*C.TendrilEndpoint, *C.char, *C.char, **C.char) C.int32_t,
) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cp, err := toCStr(proposalJSON, "proposalJSON")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cp))
		var out *C.char
		var rc C.int32_t
		if err := withOptCStr(preSignedSharesJSON, "preSignedSharesJSON", func(cs *C.char) error {
			rc = call(h, cp, cs, &out)
			return nil
		}); err != nil {
			return err
		}
		if rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2SignGrant signs a QuorumGrantUnsigned share with this endpoint's signing key.
func (ep *Endpoint) GroupV2SignGrant(grantUnsignedJSON string) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cg, err := toCStr(grantUnsignedJSON, "grantUnsignedJSON")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cg))
		var out *C.char
		if rc := C.tendril_group_v2_sign_grant(h, cg, &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2SignCrl signs a QuorumRevocationListUnsigned share with this endpoint's signing key.
func (ep *Endpoint) GroupV2SignCrl(crlUnsignedJSON string) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cc, err := toCStr(crlUnsignedJSON, "crlUnsignedJSON")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cc))
		var out *C.char
		if rc := C.tendril_group_v2_sign_crl(h, cc, &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2RegisterPinnedGenesis registers an out-of-band pinned genesis_hash and optional
// checkpoint (when checkpointHashB64 is non-empty, checkpointEpoch must be >= 1).
func (ep *Endpoint) GroupV2RegisterPinnedGenesis(
	genesisHashB64 string,
	checkpointEpoch uint64,
	checkpointHashB64 string,
) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cg, err := toCStr(genesisHashB64, "genesisHashB64")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cg))
		var out *C.char
		var rc C.int32_t
		if err := withOptCStr(checkpointHashB64, "checkpointHashB64", func(cc *C.char) error {
			rc = C.tendril_group_v2_register_pinned_genesis(h, cg, C.uint64_t(checkpointEpoch), cc, &out)
			return nil
		}); err != nil {
			return err
		}
		if rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2IngestManifest strictly parses and ingests a signed GroupManifestV2.
func (ep *Endpoint) GroupV2IngestManifest(manifestJSON, boundGroupID, pairedSenderID string) (string, error) {
	return ep.groupV2IngestBound(manifestJSON, boundGroupID, pairedSenderID, "manifestJSON", func(h *C.TendrilEndpoint, cd, cb, cp *C.char, out **C.char) C.int32_t {
		return C.tendril_group_v2_ingest_manifest(h, cd, cb, cp, out)
	})
}

// GroupV2IngestEpochBatch strictly parses and ingests a single-page EpochBatch.
func (ep *Endpoint) GroupV2IngestEpochBatch(batchJSON, boundGroupID, pairedSenderID string) (string, error) {
	return ep.groupV2IngestBound(batchJSON, boundGroupID, pairedSenderID, "batchJSON", func(h *C.TendrilEndpoint, cd, cb, cp *C.char, out **C.char) C.int32_t {
		return C.tendril_group_v2_ingest_epoch_batch(h, cd, cb, cp, out)
	})
}

func (ep *Endpoint) groupV2IngestBound(
	docJSON, boundGroupID, pairedSenderID, docName string,
	call func(*C.TendrilEndpoint, *C.char, *C.char, *C.char, **C.char) C.int32_t,
) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cd, err := toCStr(docJSON, docName)
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cd))
		var out *C.char
		var rc C.int32_t
		if err := withOptCStr(boundGroupID, "boundGroupID", func(cb *C.char) error {
			return withOptCStr(pairedSenderID, "pairedSenderID", func(cp *C.char) error {
				rc = call(h, cd, cb, cp, &out)
				return nil
			})
		}); err != nil {
			return err
		}
		if rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2IngestCrl strictly parses and ingests a signed QuorumRevocationList.
func (ep *Endpoint) GroupV2IngestCrl(crlJSON string) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cc, err := toCStr(crlJSON, "crlJSON")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cc))
		var out *C.char
		if rc := C.tendril_group_v2_ingest_crl(h, cc, &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2IngestLocalGrant strictly parses and ingests a local QuorumGrant.
func (ep *Endpoint) GroupV2IngestLocalGrant(grantJSON, senderPeerID string, senderKind uint8) (string, error) {
	var res string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cg, err := toCStr(grantJSON, "grantJSON")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cg))
		cs, err := toCStr(senderPeerID, "senderPeerID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cs))
		var out *C.char
		if rc := C.tendril_group_v2_ingest_local_grant(h, cg, cs, C.uint8_t(senderKind), &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		res = takeOutCStr(out)
		return nil
	})
	return res, err
}

// GroupV2Forget removes a stored v2 group record while retaining durable R12 signing guards.
func (ep *Endpoint) GroupV2Forget(groupID string) error {
	return ep.withHandle(func(h *C.TendrilEndpoint) error {
		cg, err := toCStr(groupID, "groupID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cg))
		if rc := C.tendril_group_v2_forget(h, cg); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return nil
	})
}

// GroupV2List lists stored v2 group IDs.
func (ep *Endpoint) GroupV2List() ([]string, error) {
	var ids []string
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		var out *C.char
		if rc := C.tendril_group_v2_list_json(h, &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return json.Unmarshal([]byte(takeOutCStr(out)), &ids)
	})
	return ids, err
}

// OpenGroupV2 opens the v2 quorum group pool for groupID.
func (ep *Endpoint) OpenGroupV2(groupID, listenAddr string, meshRoutesEdges bool) (*GroupV2, error) {
	var grp *GroupV2
	err := ep.withHandle(func(h *C.TendrilEndpoint) error {
		cgid, err := toCStr(groupID, "groupID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cgid))
		var meshFlag C.uint8_t
		if meshRoutesEdges {
			meshFlag = 1
		}
		var raw *C.TendrilGroupV2
		var rc C.int32_t
		if err := withOptCStr(listenAddr, "listenAddr", func(cl *C.char) error {
			rc = C.tendril_group_v2_open(h, cgid, cl, meshFlag, &raw)
			return nil
		}); err != nil {
			return err
		}
		if rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		grp = &GroupV2{ptr: raw}
		runtime.SetFinalizer(grp, (*GroupV2).Close)
		return nil
	})
	return grp, err
}

// GroupV2 wraps an opaque C TendrilGroupV2 handle.
type GroupV2 struct {
	mu  sync.RWMutex
	ptr *C.TendrilGroupV2
}

// Close closes the group v2 handle's sessions and frees it. It is idempotent and wakes any parked
// PollEvent with io.EOF.
func (g *GroupV2) Close() error {
	g.mu.RLock()
	h := g.ptr
	if h != nil {
		C.tendril_group_v2_close(h)
	}
	runtime.KeepAlive(g)
	g.mu.RUnlock()

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ptr != nil {
		C.tendril_group_v2_free(g.ptr)
		g.ptr = nil
		runtime.SetFinalizer(g, nil)
	}
	return nil
}

func (g *GroupV2) withHandle(fn func(*C.TendrilGroupV2) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	g.mu.RLock()
	defer g.mu.RUnlock()
	defer runtime.KeepAlive(g)
	if g.ptr == nil {
		return errors.New("tendril: group v2 closed")
	}
	return fn(g.ptr)
}

// LocalEndpoint returns the endpoint bound by OpenGroupV2's listenAddr, or "" when none was set.
func (g *GroupV2) LocalEndpoint() (string, error) {
	var endpoint string
	err := g.withHandle(func(h *C.TendrilGroupV2) error {
		var out *C.char
		if rc := C.tendril_group_v2_local_endpoint(h, &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		endpoint = takeOutCStr(out)
		return nil
	})
	return endpoint, err
}

// SetMeshRoutesEdges toggles whether a mesh node routes edge peer traffic.
func (g *GroupV2) SetMeshRoutesEdges(enabled bool) error {
	return g.withHandle(func(h *C.TendrilGroupV2) error {
		var flag C.uint8_t
		if enabled {
			flag = 1
		}
		if rc := C.tendril_group_v2_set_mesh_routes_edges(h, flag); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return nil
	})
}

// VerifiedMemberPins returns active verified inline member pins (public fields only).
func (g *GroupV2) VerifiedMemberPins() ([]VerifiedMemberPinV2, error) {
	var pins []VerifiedMemberPinV2
	err := g.withHandle(func(h *C.TendrilGroupV2) error {
		var out *C.char
		if rc := C.tendril_group_v2_verified_member_pins_json(h, &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return json.Unmarshal([]byte(takeOutCStr(out)), &pins)
	})
	return pins, err
}

// Sync syncs manifests, CRLs, and eligible secrets across reachable v2 group peers.
func (g *GroupV2) Sync() (*BroadcastReport, error) {
	var report BroadcastReport
	err := g.withHandle(func(h *C.TendrilGroupV2) error {
		var out *C.char
		if rc := C.tendril_group_v2_sync(h, &out); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return json.Unmarshal([]byte(takeOutCStr(out)), &report)
	})
	if err != nil {
		return nil, err
	}
	return &report, nil
}

// SendTo sends data to one authorized v2 group peer.
func (g *GroupV2) SendTo(peerID string, data []byte, requiredCap string) error {
	defer runtime.KeepAlive(data)
	return g.withHandle(func(h *C.TendrilGroupV2) error {
		cpeer, err := toCStr(peerID, "peerID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cpeer))
		var ptr *C.uint8_t
		if len(data) > 0 {
			ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
		}
		var rc C.int32_t
		if err := withOptCStr(requiredCap, "requiredCap", func(cc *C.char) error {
			rc = C.tendril_group_v2_send_to(h, cpeer, cc, ptr, C.size_t(len(data)))
			return nil
		}); err != nil {
			return err
		}
		if rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return nil
	})
}

// Broadcast sends data to every reachable authorized v2 group peer.
func (g *GroupV2) Broadcast(data []byte, requiredCap string) (*BroadcastReport, error) {
	defer runtime.KeepAlive(data)
	var report BroadcastReport
	err := g.withHandle(func(h *C.TendrilGroupV2) error {
		var ptr *C.uint8_t
		if len(data) > 0 {
			ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
		}
		var out *C.char
		var rc C.int32_t
		if err := withOptCStr(requiredCap, "requiredCap", func(cc *C.char) error {
			rc = C.tendril_group_v2_broadcast(h, cc, ptr, C.size_t(len(data)), &out)
			return nil
		}); err != nil {
			return err
		}
		if rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return json.Unmarshal([]byte(takeOutCStr(out)), &report)
	})
	if err != nil {
		return nil, err
	}
	return &report, nil
}

// PushQuorumGrant strictly parses and pushes a QuorumGrant to peerID.
func (g *GroupV2) PushQuorumGrant(peerID, grantJSON string) error {
	return g.withHandle(func(h *C.TendrilGroupV2) error {
		cpeer, err := toCStr(peerID, "peerID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cpeer))
		cg, err := toCStr(grantJSON, "grantJSON")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cg))
		if rc := C.tendril_group_v2_push_quorum_grant(h, cpeer, cg); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return nil
	})
}

// PollEvent waits up to timeoutMs for the next v2 group event. It returns (nil, nil) on timeout
// and io.EOF once the pool or handle is closed.
func (g *GroupV2) PollEvent(timeoutMs uint64) (*GroupV2Event, error) {
	var ev *GroupV2Event
	err := g.withHandle(func(h *C.TendrilGroupV2) error {
		var out *C.char
		rc := C.tendril_group_v2_poll_event(h, C.uint64_t(timeoutMs), &out)
		switch rc {
		case C.TENDRIL_OK:
			var parsed GroupV2Event
			if err := json.Unmarshal([]byte(takeOutCStr(out)), &parsed); err != nil {
				return err
			}
			ev = &parsed
			return nil
		case C.TENDRIL_WOULD_BLOCK:
			return nil
		case C.TENDRIL_EOF:
			return io.EOF
		default:
			return groupV2Err(rc)
		}
	})
	return ev, err
}

// AuthorizePeer returns nil when peerID currently holds capability in the v2 group.
func (g *GroupV2) AuthorizePeer(peerID, capability string) error {
	return g.withHandle(func(h *C.TendrilGroupV2) error {
		cpeer, err := toCStr(peerID, "peerID")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(cpeer))
		ccap, err := toCStr(capability, "capability")
		if err != nil {
			return err
		}
		defer C.free(unsafe.Pointer(ccap))
		if rc := C.tendril_group_v2_authorize_peer(h, cpeer, ccap); rc != C.TENDRIL_OK {
			return groupV2Err(rc)
		}
		return nil
	})
}
