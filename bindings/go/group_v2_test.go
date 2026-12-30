package tendril_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"testing"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

func assertNoV2Secrets(t *testing.T, s string) {
	t.Helper()
	for _, needle := range []string{
		"group_rendezvous_key",
		"edge_bootstrap_key",
		"pair_bootstrap",
		"signing_priv",
		"static_priv",
	} {
		if strings.Contains(s, needle) {
			t.Fatalf("secret field %q leaked in %s", needle, s)
		}
	}
}

func waitGroupV2Event(t *testing.T, g *tendril.GroupV2, want string) *tendril.GroupV2Event {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ev, err := g.PollEvent(250)
		if err != nil {
			t.Fatalf("PollEvent: %v", err)
		}
		if ev != nil && ev.Event == want {
			return ev
		}
	}
	t.Fatalf("timed out waiting for %s event", want)
	return nil
}

func TestGroupV2LifecycleEpochEquivocationGrantCrlAndClose(t *testing.T) {
	r1, r2, r3, edge := newGroupNode(t), newGroupNode(t), newGroupNode(t), newGroupNode(t)
	enroll(t, r1, r2)
	enroll(t, r1, r3)
	enroll(t, r1, edge)

	anchorJSON, err := json.Marshal(map[string]any{
		"v":         2,
		"salt":      base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef")),
		"threshold": 1,
		"initial_roots": []map[string]any{{
			"device_id":        r1.info.DeviceID,
			"signing_pub_hash": r1.info.SigningPubHash,
			"votes":            1,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	derivedJSON, err := tendril.GroupV2DeriveGenesis(string(anchorJSON))
	if err != nil {
		t.Fatalf("GroupV2DeriveGenesis: %v", err)
	}
	var derived map[string]any
	if err := json.Unmarshal([]byte(derivedJSON), &derived); err != nil {
		t.Fatal(err)
	}
	if gid, _ := derived["group_id"].(string); !strings.HasPrefix(gid, "grp_") {
		t.Fatalf("unexpected derived group_id: %v", derived)
	}

	r1Addr, r2Addr, r3Addr := freeAddr(t), freeAddr(t), freeAddr(t)
	m1JSON, err := r1.ep.GroupV2InitSingle("go-v2", 2, []string{r1Addr}, 86400)
	if err != nil {
		t.Fatalf("GroupV2InitSingle: %v", err)
	}
	assertNoV2Secrets(t, m1JSON)
	var m1 map[string]any
	if err := json.Unmarshal([]byte(m1JSON), &m1); err != nil {
		t.Fatal(err)
	}
	gid := m1["group_id"].(string)
	ghB64 := m1["genesis_hash"].(string)

	ids, err := r1.ep.GroupV2List()
	if err != nil || len(ids) != 1 || ids[0] != gid {
		t.Fatalf("GroupV2List = %v, %v", ids, err)
	}
	if err := r1.ep.GroupV2Forget(gid); err == nil {
		t.Fatal("active root must not forget group")
	}

	// Pin genesis on peers before joining.
	for _, n := range []*groupNode{r2, r3, edge} {
		evicted, err := n.ep.GroupV2RegisterPinnedGenesis(ghB64, 0, "")
		if err != nil || evicted != "null" {
			t.Fatalf("pin genesis: %q, %v", evicted, err)
		}
	}

	// Build epoch-2 proposal (1-of-1 -> 2-of-3) preserving rv_seq=1 secrets.
	// Use a fresh 2-of-3 genesis for Go tests to avoid recomputing epoch_hash in Go.
	now := time.Now().UTC()
	roots := []map[string]any{
		{"device_id": r1.info.DeviceID, "votes": 1},
		{"device_id": r2.info.DeviceID, "votes": 1},
		{"device_id": r3.info.DeviceID, "votes": 1},
	}
	sort.Slice(roots, func(i, j int) bool {
		return roots[i]["device_id"].(string) < roots[j]["device_id"].(string)
	})
	initRoots := []map[string]any{
		{"device_id": r1.info.DeviceID, "signing_pub_hash": r1.info.SigningPubHash, "votes": 1},
		{"device_id": r2.info.DeviceID, "signing_pub_hash": r2.info.SigningPubHash, "votes": 1},
		{"device_id": r3.info.DeviceID, "signing_pub_hash": r3.info.SigningPubHash, "votes": 1},
	}
	sort.Slice(initRoots, func(i, j int) bool {
		return initRoots[i]["device_id"].(string) < initRoots[j]["device_id"].(string)
	})
	cAnchor := map[string]any{
		"v":             2,
		"salt":          base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210")),
		"threshold":     2,
		"initial_roots": initRoots,
	}
	cAnchorJSON, _ := json.Marshal(cAnchor)
	cDerivedJSON, err := tendril.GroupV2DeriveGenesis(string(cAnchorJSON))
	if err != nil {
		t.Fatalf("derive council genesis: %v", err)
	}
	var cDerived map[string]string
	if err := json.Unmarshal([]byte(cDerivedJSON), &cDerived); err != nil {
		t.Fatal(err)
	}
	cGid := cDerived["group_id"]
	cGh := cDerived["genesis_hash"]
	caps := []string{"group.send:" + cGid, "group.recv:" + cGid}
	members := []map[string]any{
		{
			"device_id":        r1.info.DeviceID,
			"static_pub":       r1.info.StaticPub,
			"name":             "r1",
			"mode":             "root",
			"signing_pub_hash": r1.info.SigningPubHash,
			"relay_pub":        r1.info.RelayPub,
			"endpoints":        []string{"direct:" + r1Addr},
			"caps":             caps,
		},
		{
			"device_id":        r2.info.DeviceID,
			"static_pub":       r2.info.StaticPub,
			"name":             "r2",
			"mode":             "root",
			"signing_pub_hash": r2.info.SigningPubHash,
			"relay_pub":        r2.info.RelayPub,
			"endpoints":        []string{"direct:" + r2Addr},
			"caps":             caps,
		},
		{
			"device_id":        r3.info.DeviceID,
			"static_pub":       r3.info.StaticPub,
			"name":             "r3",
			"mode":             "root",
			"signing_pub_hash": r3.info.SigningPubHash,
			"relay_pub":        r3.info.RelayPub,
			"endpoints":        []string{"direct:" + r3Addr},
			"caps":             caps,
		},
	}
	sort.Slice(members, func(i, j int) bool {
		return members[i]["device_id"].(string) < members[j]["device_id"].(string)
	})
	m1Body := map[string]any{
		"v":                2,
		"group_id":         cGid,
		"genesis_hash":     cGh,
		"name":             "go-council",
		"seq":              1,
		"root_epoch":       1,
		"rv_seq":           0,
		"min_wire_version": 1,
		"ts":               now.Format("2006-01-02T15:04:05Z"),
		"expires_at":       now.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z"),
		"sig_scheme":       "hybrid-ed25519-mldsa65-v1",
		"threshold":        2,
		"roots":            roots,
		"genesis":          cAnchor,
		"root_signing_pubs": map[string]string{
			r1.info.DeviceID: r1.info.SigningPub,
			r2.info.DeviceID: r2.info.SigningPub,
			r3.info.DeviceID: r3.info.SigningPub,
		},
		"members":         members,
		"revoked_members": []string{},
	}
	m1BodyJSON, _ := json.Marshal(m1Body)
	for _, n := range []*groupNode{r1, r2, r3, edge} {
		if _, err := n.ep.GroupV2RegisterPinnedGenesis(cGh, 0, ""); err != nil {
			t.Fatalf("pin council genesis: %v", err)
		}
	}
	if _, err := r1.ep.GroupV2ValidateProposal(string(m1BodyJSON), ""); err != nil {
		t.Fatalf("GroupV2ValidateProposal: %v", err)
	}
	s1, err := r1.ep.GroupV2PrepareAndSignManifest(string(m1BodyJSON), "")
	if err != nil {
		t.Fatalf("sign r1: %v", err)
	}
	s2, err := r2.ep.GroupV2PrepareAndSignManifest(string(m1BodyJSON), "")
	if err != nil {
		t.Fatalf("sign r2: %v", err)
	}

	// R12 equivocation refusal: conflicting proposal at same (root_epoch=1, seq=1).
	conflict := make(map[string]any, len(m1Body))
	for k, v := range m1Body {
		conflict[k] = v
	}
	conflict["name"] = "go-council-fork"
	conflictJSON, _ := json.Marshal(conflict)
	_, eqErr := r1.ep.GroupV2PrepareAndSignManifest(string(conflictJSON), "")
	var gv2Err *tendril.GroupV2Error
	if !errors.As(eqErr, &gv2Err) || gv2Err.Code != "group_equivocation" {
		t.Fatalf("expected group_equivocation, got %v", eqErr)
	}

	assembled, err := tendril.GroupV2AssembleManifest(string(m1BodyJSON), "["+s1+","+s2+"]")
	if err != nil {
		t.Fatalf("GroupV2AssembleManifest: %v", err)
	}
	assertNoV2Secrets(t, assembled)
	for _, n := range []*groupNode{r1, r2, r3} {
		if _, err := n.ep.GroupV2IngestManifest(assembled, "", ""); err != nil {
			t.Fatalf("ingest council manifest: %v", err)
		}
	}

	// QuorumGrant for edge, delivered inside an EpochBatch so onboarding satisfies core checks.
	grantUnsigned, _ := json.Marshal(map[string]any{
		"v":                  2,
		"group_id":           cGid,
		"genesis_hash":       cGh,
		"root_epoch":         1,
		"subject":            edge.info.DeviceID,
		"mode":               "spoke",
		"subject_static_pub": edge.info.StaticPub,
		"caps":               caps,
		"not_before":         now.Add(-5 * time.Second).Format("2006-01-02T15:04:05Z"),
		"not_after":          now.Add(time.Hour).Format("2006-01-02T15:04:05Z"),
		"nonce":              base64.RawURLEncoding.EncodeToString([]byte("nonce01234567890")),
	})
	gs1, err := r1.ep.GroupV2SignGrant(string(grantUnsigned))
	if err != nil {
		t.Fatalf("GroupV2SignGrant r1: %v", err)
	}
	gs2, err := r2.ep.GroupV2SignGrant(string(grantUnsigned))
	if err != nil {
		t.Fatalf("GroupV2SignGrant r2: %v", err)
	}
	grantJSON, err := tendril.GroupV2AssembleGrant(string(grantUnsigned), "["+gs1+","+gs2+"]")
	if err != nil {
		t.Fatalf("GroupV2AssembleGrant: %v", err)
	}
	var tipObj, grantObj any
	_ = json.Unmarshal([]byte(assembled), &tipObj)
	_ = json.Unmarshal([]byte(grantJSON), &grantObj)
	edgeBatchJSON, _ := json.Marshal(map[string]any{
		"v":               2,
		"group_id":        cGid,
		"epoch_manifests": []any{},
		"tip":             tipObj,
		"quorum_grant":    grantObj,
	})
	if _, err := edge.ep.GroupV2IngestEpochBatch(string(edgeBatchJSON), "", ""); err != nil {
		t.Fatalf("GroupV2IngestEpochBatch edge: %v", err)
	}
	if _, err := edge.ep.GroupV2IngestLocalGrant(grantJSON, r1.info.DeviceID, tendril.GroupV2SenderUnboundPaired); err != nil {
		t.Fatalf("GroupV2IngestLocalGrant: %v", err)
	}

	g1, err := r1.ep.OpenGroupV2(cGid, r1Addr, true)
	if err != nil {
		t.Fatalf("OpenGroupV2 r1: %v", err)
	}
	defer g1.Close()
	g2, err := r2.ep.OpenGroupV2(cGid, r2Addr, false)
	if err != nil {
		t.Fatalf("OpenGroupV2 r2: %v", err)
	}
	defer g2.Close()
	g3, err := r3.ep.OpenGroupV2(cGid, r3Addr, false)
	if err != nil {
		t.Fatalf("OpenGroupV2 r3: %v", err)
	}
	defer g3.Close()
	ge, err := edge.ep.OpenGroupV2(cGid, "", false)
	if err != nil {
		t.Fatalf("OpenGroupV2 edge: %v", err)
	}
	defer ge.Close()

	if epAddr, err := g1.LocalEndpoint(); err != nil || epAddr != r1Addr {
		t.Fatalf("LocalEndpoint = %q, %v", epAddr, err)
	}
	if err := g2.SetMeshRoutesEdges(true); err != nil {
		t.Fatalf("SetMeshRoutesEdges: %v", err)
	}
	pins, err := g1.VerifiedMemberPins()
	if err != nil || len(pins) != 3 {
		t.Fatalf("VerifiedMemberPins = %+v, %v", pins, err)
	}
	if _, err := g1.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	rep, err := g1.Broadcast([]byte("hello-go-v2"), "")
	if err != nil || len(rep.Delivered) < 2 {
		t.Fatalf("Broadcast = %+v, %v", rep, err)
	}
	ev2 := waitGroupV2Event(t, g2, "app_data")
	p2, err := ev2.Payload()
	if err != nil || string(p2) != "hello-go-v2" {
		t.Fatalf("unexpected payload %q, %v", p2, err)
	}
	if err := g1.SendTo(r2.info.DeviceID, []byte("dm-go-v2"), ""); err != nil {
		t.Fatalf("SendTo: %v", err)
	}
	evDm := waitGroupV2Event(t, g2, "app_data")
	pdm, err := evDm.Payload()
	if err != nil || string(pdm) != "dm-go-v2" {
		t.Fatalf("unexpected dm payload %q, %v", pdm, err)
	}
	if err := ge.SendTo(r1.info.DeviceID, []byte("edge-hello"), ""); err != nil {
		t.Fatalf("edge SendTo: %v", err)
	}
	_ = waitGroupV2Event(t, g1, "app_data")
	if err := g1.PushQuorumGrant(edge.info.DeviceID, grantJSON); err != nil {
		t.Fatalf("PushQuorumGrant: %v", err)
	}
	if err := g1.AuthorizePeer(edge.info.DeviceID, "group.send:"+cGid); err != nil {
		t.Fatalf("AuthorizePeer edge: %v", err)
	}

	// Revoke edge via CRL and verify group_member_revoked.
	crlUnsigned, _ := json.Marshal(map[string]any{
		"v":               2,
		"group_id":        cGid,
		"genesis_hash":    cGh,
		"root_epoch":      1,
		"seq":             1,
		"revoked_devices": []string{edge.info.DeviceID},
		"revoked_nonces":  []string{},
		"ts":              now.Add(2 * time.Second).Format("2006-01-02T15:04:05Z"),
	})
	cs1, err := r1.ep.GroupV2SignCrl(string(crlUnsigned))
	if err != nil {
		t.Fatalf("GroupV2SignCrl r1: %v", err)
	}
	cs2, err := r2.ep.GroupV2SignCrl(string(crlUnsigned))
	if err != nil {
		t.Fatalf("GroupV2SignCrl r2: %v", err)
	}
	crlJSON, err := tendril.GroupV2AssembleCrl(string(crlUnsigned), "["+cs1+","+cs2+"]")
	if err != nil {
		t.Fatalf("GroupV2AssembleCrl: %v", err)
	}
	if _, err := r1.ep.GroupV2IngestCrl(crlJSON); err != nil {
		t.Fatalf("GroupV2IngestCrl: %v", err)
	}
	authErr := g1.AuthorizePeer(edge.info.DeviceID, "group.send:"+cGid)
	if !errors.As(authErr, &gv2Err) || gv2Err.Code != "group_member_revoked" {
		t.Fatalf("expected group_member_revoked, got %v", authErr)
	}

	// Verify g3 received the broadcast so its queue is drained before testing parked Close wakeup.
	ev3 := waitGroupV2Event(t, g3, "app_data")
	p3, err := ev3.Payload()
	if err != nil || string(p3) != "hello-go-v2" {
		t.Fatalf("unexpected g3 payload %q, %v", p3, err)
	}

	// Close wakes parked PollEvent with io.EOF, and post-close calls fail.
	polled := make(chan error, 1)
	go func() {
		for {
			ev, err := g3.PollEvent(30_000)
			if ev != nil && err == nil {
				continue
			}
			polled <- err
			return
		}
	}()
	time.Sleep(150 * time.Millisecond)
	if err := g3.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-polled:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parked PollEvent did not wake")
	}
	if err := g3.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := g3.Sync(); err == nil {
		t.Fatal("Sync after Close must fail")
	}
}

func TestGroupV2RemoveMember(t *testing.T) {
	r1, r2, member := newGroupNode(t), newGroupNode(t), newGroupNode(t)

	// 1. Single-root wire_v2: add mesh member at seq=2, then remove at seq=3 with rv_seq 1->2.
	m1JSON, err := r1.ep.GroupV2InitSingle("go-rm-v2", 2, nil, 86400)
	if err != nil {
		t.Fatalf("GroupV2InitSingle: %v", err)
	}
	var m1 map[string]any
	if err := json.Unmarshal([]byte(m1JSON), &m1); err != nil {
		t.Fatal(err)
	}
	gid := m1["group_id"].(string)
	oldRvHash := m1["rendezvous_key_hash"].(string)
	oldEdgeHash := m1["edge_bootstrap_hash"].(string)

	m2Body := make(map[string]any, len(m1))
	for k, v := range m1 {
		if k == "sigs" || k == "genesis" || k == "root_signing_pubs" {
			continue
		}
		m2Body[k] = v
	}
	m2Body["seq"] = 2
	rawMembers := m1["members"].([]any)
	members := make([]map[string]any, 0, len(rawMembers)+1)
	for _, item := range rawMembers {
		members = append(members, item.(map[string]any))
	}
	members = append(members, map[string]any{
		"device_id":        member.info.DeviceID,
		"static_pub":       member.info.StaticPub,
		"name":             "mesh",
		"mode":             "mesh",
		"signing_pub_hash": member.info.SigningPubHash,
		"relay_pub":        member.info.RelayPub,
		"endpoints":        []string{},
		"caps":             []string{"group.send:" + gid, "group.recv:" + gid},
	})
	sort.Slice(members, func(i, j int) bool {
		return members[i]["device_id"].(string) < members[j]["device_id"].(string)
	})
	m2Body["members"] = members
	m2BodyJSON, err := json.Marshal(m2Body)
	if err != nil {
		t.Fatal(err)
	}
	addShare, err := r1.ep.GroupV2PrepareAndSignManifest(string(m2BodyJSON), "")
	if err != nil {
		t.Fatalf("sign seq=2: %v", err)
	}
	m2Signed, err := tendril.GroupV2AssembleManifest(string(m2BodyJSON), "["+addShare+"]")
	if err != nil {
		t.Fatalf("assemble seq=2: %v", err)
	}
	if _, err := r1.ep.GroupV2IngestManifest(m2Signed, "", ""); err != nil {
		t.Fatalf("ingest seq=2: %v", err)
	}

	rmJSON, err := r1.ep.GroupV2RemoveMember(gid, member.info.DeviceID, 3600, false)
	if err != nil {
		t.Fatalf("GroupV2RemoveMember single-root: %v", err)
	}
	assertNoV2Secrets(t, rmJSON)
	var rm map[string]any
	if err := json.Unmarshal([]byte(rmJSON), &rm); err != nil {
		t.Fatal(err)
	}
	if rm["status"] != "signed" {
		t.Fatalf("expected status=signed, got %v", rm["status"])
	}
	manifest := rm["manifest"].(map[string]any)
	if int(manifest["seq"].(float64)) != 3 || int(manifest["rv_seq"].(float64)) != 2 {
		t.Fatalf("unexpected seq/rv_seq: %v/%v", manifest["seq"], manifest["rv_seq"])
	}
	if manifest["rendezvous_key_hash"].(string) == oldRvHash {
		t.Fatal("rendezvous_key_hash did not rotate")
	}
	if manifest["edge_bootstrap_hash"].(string) == oldEdgeHash {
		t.Fatal("edge_bootstrap_hash did not rotate")
	}
	revoked := manifest["revoked_members"].([]any)
	if len(revoked) != 1 || revoked[0].(string) != member.info.DeviceID {
		t.Fatalf("unexpected revoked_members: %v", revoked)
	}

	assertCode := func(err error, want string) {
		t.Helper()
		var gv2Err *tendril.GroupV2Error
		if !errors.As(err, &gv2Err) || gv2Err.Code != want {
			t.Fatalf("expected GroupV2Error(%q), got %v", want, err)
		}
	}
	_, err = r1.ep.GroupV2RemoveMember(gid, member.info.DeviceID, 3600, false)
	assertCode(err, "group_member_revoked")
	_, err = r1.ep.GroupV2RemoveMember(gid, r1.info.DeviceID, 3600, false)
	assertCode(err, "group_unauthorized")
	_, err = r1.ep.GroupV2RemoveMember(gid, "dev_0000000000000000", 3600, false)
	assertCode(err, "peer_not_found")
	_, err = r1.ep.GroupV2RemoveMember("grp_missing", member.info.DeviceID, 3600, false)
	assertCode(err, "group_not_found")
	_, err = r1.ep.GroupV2RemoveMember(gid, member.info.DeviceID, 0, false)
	assertCode(err, "invalid_group_manifest")

	// 2. Multi-root 2-of-2 helper for wire_v1 (returns signable proposal) and wire_v2 (refused).
	now := time.Now().UTC()
	makeCouncil := func(salt string, wire uint8) string {
		t.Helper()
		initRoots := []map[string]any{
			{"device_id": r1.info.DeviceID, "signing_pub_hash": r1.info.SigningPubHash, "votes": 1},
			{"device_id": r2.info.DeviceID, "signing_pub_hash": r2.info.SigningPubHash, "votes": 1},
		}
		sort.Slice(initRoots, func(i, j int) bool {
			return initRoots[i]["device_id"].(string) < initRoots[j]["device_id"].(string)
		})
		anchor := map[string]any{
			"v":             2,
			"salt":          base64.RawURLEncoding.EncodeToString([]byte(salt)),
			"threshold":     2,
			"initial_roots": initRoots,
		}
		anchorJSON, _ := json.Marshal(anchor)
		derivedJSON, err := tendril.GroupV2DeriveGenesis(string(anchorJSON))
		if err != nil {
			t.Fatalf("derive council: %v", err)
		}
		var derived map[string]string
		if err := json.Unmarshal([]byte(derivedJSON), &derived); err != nil {
			t.Fatal(err)
		}
		cGid, cGh := derived["group_id"], derived["genesis_hash"]
		caps := []string{"group.send:" + cGid, "group.recv:" + cGid}
		roots := []map[string]any{
			{"device_id": r1.info.DeviceID, "votes": 1},
			{"device_id": r2.info.DeviceID, "votes": 1},
		}
		sort.Slice(roots, func(i, j int) bool {
			return roots[i]["device_id"].(string) < roots[j]["device_id"].(string)
		})
		cMembers := []map[string]any{
			{
				"device_id":        r1.info.DeviceID,
				"static_pub":       r1.info.StaticPub,
				"name":             "r1",
				"mode":             "root",
				"signing_pub_hash": r1.info.SigningPubHash,
				"relay_pub":        r1.info.RelayPub,
				"endpoints":        []string{},
				"caps":             caps,
			},
			{
				"device_id":        r2.info.DeviceID,
				"static_pub":       r2.info.StaticPub,
				"name":             "r2",
				"mode":             "root",
				"signing_pub_hash": r2.info.SigningPubHash,
				"relay_pub":        r2.info.RelayPub,
				"endpoints":        []string{},
				"caps":             caps,
			},
			{
				"device_id":        member.info.DeviceID,
				"static_pub":       member.info.StaticPub,
				"name":             "mesh",
				"mode":             "mesh",
				"signing_pub_hash": member.info.SigningPubHash,
				"relay_pub":        member.info.RelayPub,
				"endpoints":        []string{},
				"caps":             caps,
			},
		}
		sort.Slice(cMembers, func(i, j int) bool {
			return cMembers[i]["device_id"].(string) < cMembers[j]["device_id"].(string)
		})
		body := map[string]any{
			"v":                2,
			"group_id":         cGid,
			"genesis_hash":     cGh,
			"name":             "go-rm-council",
			"seq":              1,
			"root_epoch":       1,
			"rv_seq":           0,
			"min_wire_version": wire,
			"ts":               now.Format("2006-01-02T15:04:05Z"),
			"expires_at":       now.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z"),
			"sig_scheme":       "hybrid-ed25519-mldsa65-v1",
			"threshold":        2,
			"roots":            roots,
			"genesis":          anchor,
			"root_signing_pubs": map[string]string{
				r1.info.DeviceID: r1.info.SigningPub,
				r2.info.DeviceID: r2.info.SigningPub,
			},
			"members":         cMembers,
			"revoked_members": []string{},
		}
		if wire == 2 {
			body["rv_seq"] = 1
			body["rendezvous_key_hash"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			edgeH := make([]byte, 32)
			edgeH[0] = 1
			body["edge_bootstrap_hash"] = base64.RawURLEncoding.EncodeToString(edgeH)
		}
		bodyJSON, _ := json.Marshal(body)
		for _, n := range []*groupNode{r1, r2} {
			if _, err := n.ep.GroupV2RegisterPinnedGenesis(cGh, 0, ""); err != nil {
				t.Fatalf("pin council: %v", err)
			}
		}
		s1, err := r1.ep.GroupV2PrepareAndSignManifest(string(bodyJSON), "")
		if err != nil {
			t.Fatalf("sign r1: %v", err)
		}
		s2, err := r2.ep.GroupV2PrepareAndSignManifest(string(bodyJSON), "")
		if err != nil {
			t.Fatalf("sign r2: %v", err)
		}
		signed, err := tendril.GroupV2AssembleManifest(string(bodyJSON), "["+s1+","+s2+"]")
		if err != nil {
			t.Fatalf("assemble council: %v", err)
		}
		for _, n := range []*groupNode{r1, r2} {
			if _, err := n.ep.GroupV2IngestManifest(signed, "", ""); err != nil {
				t.Fatalf("ingest council: %v", err)
			}
		}
		return cGid
	}

	c1Gid := makeCouncil("go-rm-council-v1", 1)
	propWrapJSON, err := r1.ep.GroupV2RemoveMember(c1Gid, member.info.DeviceID, 3600, false)
	if err != nil {
		t.Fatalf("GroupV2RemoveMember multi-root v1: %v", err)
	}
	assertNoV2Secrets(t, propWrapJSON)
	var propWrap map[string]any
	if err := json.Unmarshal([]byte(propWrapJSON), &propWrap); err != nil {
		t.Fatal(err)
	}
	if propWrap["status"] != "proposal" {
		t.Fatalf("expected status=proposal, got %v", propWrap["status"])
	}
	propJSON, err := json.Marshal(propWrap["proposal"])
	if err != nil {
		t.Fatal(err)
	}
	ps1, err := r1.ep.GroupV2PrepareAndSignManifest(string(propJSON), "")
	if err != nil {
		t.Fatalf("co-sign r1: %v", err)
	}
	ps2, err := r2.ep.GroupV2PrepareAndSignManifest(string(propJSON), "")
	if err != nil {
		t.Fatalf("co-sign r2: %v", err)
	}
	m2Council, err := tendril.GroupV2AssembleManifest(string(propJSON), "["+ps1+","+ps2+"]")
	if err != nil {
		t.Fatalf("assemble removal: %v", err)
	}
	if _, err := r1.ep.GroupV2IngestManifest(m2Council, "", ""); err != nil {
		t.Fatalf("ingest removal: %v", err)
	}

	c2Gid := makeCouncil("go-rm-council-v2", 2)
	_, err = r1.ep.GroupV2RemoveMember(c2Gid, member.info.DeviceID, 3600, false)
	assertCode(err, "group_unauthorized")
}
