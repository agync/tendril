import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import tendril from "../index.js";

const {
  Endpoint,
  groupV2DeriveGenesis,
  groupV2AssembleManifest,
  groupV2AssembleGrant,
  groupV2AssembleCrl,
} = tendril;

function b64urlEncode(buf) {
  return Buffer.from(buf).toString("base64url");
}

function b64urlDecode(text) {
  return Buffer.from(text, "base64url");
}

function freeAddr() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(`127.0.0.1:${port}`));
    });
  });
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-group-v2-"));
}

function rfc3339(offsetSecs = 0) {
  return new Date(Date.now() + offsetSecs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function assertNoSecrets(text) {
  for (const needle of [
    "group_rendezvous_key",
    "edge_bootstrap_key",
    "pair_bootstrap",
    "signing_priv",
    "static_priv",
  ]) {
    assert.ok(!text.includes(needle), `secret leaked: ${needle}`);
  }
}

async function pair(host, cli) {
  const info = JSON.parse(host.infoJson());
  const addr = await host.serveDirect("127.0.0.1:0");
  const token = host.mintEnrollmentToken(info.host_id, null, 900);
  const accepted = host.pairAccept(8000);
  const res = JSON.parse(
    await cli.enrollInitiate(
      addr,
      info.host_id,
      b64urlDecode(info.static_pub),
      b64urlDecode(info.signing_pub),
      token,
      null,
      null,
      "node-v2",
      "machine"
    )
  );
  const acc = JSON.parse(await accepted);
  assert.equal(res.status, "active");
  assert.equal(acc.status, "active");
}

async function waitEvent(group, want, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const raw = await group.pollEvent(250);
    if (raw === null || raw === undefined) continue;
    const ev = JSON.parse(raw);
    if (ev.event === want) return ev;
  }
  throw new Error(`no ${want} event within ${timeoutMs}ms`);
}

test("groups-v2 lifecycle, ceremony, equivocation, grant, CRL, and close", async () => {
  const dirs = [tmpDir(), tmpDir(), tmpDir(), tmpDir()];
  const [r1, r2, r3, edge] = dirs.map((d) => new Endpoint(d));
  try {
    await pair(r1, r2);
    await pair(r1, r3);
    await pair(r1, edge);
    const [i1, i2, i3, ie] = [r1, r2, r3, edge].map((ep) => JSON.parse(ep.infoJson()));
    const [a1, a2, a3] = await Promise.all([freeAddr(), freeAddr(), freeAddr()]);

    // Single-root init_single v2.
    const m1Raw = await r1.groupV2InitSingle("node-single-v2", 2, [a1], 86400);
    assertNoSecrets(m1Raw);
    const m1 = JSON.parse(m1Raw);
    assert.ok(JSON.parse(await r1.groupV2ListJson()).includes(m1.group_id));
    await assert.rejects(
      () => r1.groupV2Forget(m1.group_id),
      (err) => err.code === "group_unauthorized"
    );

    // 2-of-3 council genesis.
    const initRoots = [i1, i2, i3]
      .map((i) => ({ device_id: i.device_id, signing_pub_hash: i.signing_pub_hash, votes: 1 }))
      .sort((a, b) => a.device_id.localeCompare(b.device_id));
    const anchor = {
      v: 2,
      salt: b64urlEncode("0123456789abcdef"),
      threshold: 2,
      initial_roots: initRoots,
    };
    const derived = JSON.parse(groupV2DeriveGenesis(JSON.stringify(anchor)));
    const gid = derived.group_id;
    const gh = derived.genesis_hash;
    const caps = [`group.send:${gid}`, `group.recv:${gid}`];
    const roots = [i1, i2, i3]
      .map((i) => ({ device_id: i.device_id, votes: 1 }))
      .sort((a, b) => a.device_id.localeCompare(b.device_id));
    const members = [
      [i1, "r1", a1],
      [i2, "r2", a2],
      [i3, "r3", a3],
    ]
      .map(([i, name, addr]) => ({
        device_id: i.device_id,
        static_pub: i.static_pub,
        name,
        mode: "root",
        signing_pub_hash: i.signing_pub_hash,
        relay_pub: i.relay_pub,
        endpoints: [`direct:${addr}`],
        caps,
      }))
      .sort((a, b) => a.device_id.localeCompare(b.device_id));
    const rootSigningPubs = {};
    for (const i of [i1, i2, i3]) rootSigningPubs[i.device_id] = i.signing_pub;
    const body = {
      v: 2,
      group_id: gid,
      genesis_hash: gh,
      name: "node-council",
      seq: 1,
      root_epoch: 1,
      rv_seq: 0,
      min_wire_version: 1,
      ts: rfc3339(0),
      expires_at: rfc3339(86400),
      sig_scheme: "hybrid-ed25519-mldsa65-v1",
      threshold: 2,
      roots,
      genesis: anchor,
      root_signing_pubs: rootSigningPubs,
      members,
      revoked_members: [],
    };
    const bodyJson = JSON.stringify(body);
    for (const ep of [r1, r2, r3, edge]) {
      assert.equal(await ep.groupV2RegisterPinnedGenesis(gh, 0, null), "null");
    }

    await r1.groupV2ValidateProposal(bodyJson, null);
    const s1 = await r1.groupV2PrepareAndSignManifest(bodyJson, null);
    const s2 = await r2.groupV2PrepareAndSignManifest(bodyJson, null);

    // R12 equivocation refusal.
    const forkJson = JSON.stringify({ ...body, name: "node-council-fork" });
    await assert.rejects(
      () => r1.groupV2PrepareAndSignManifest(forkJson, null),
      (err) => err.code === "group_equivocation"
    );

    // Oversize manifest proposal vs shares codes.
    assert.throws(
      () => groupV2AssembleManifest(" ".repeat(256 * 1024 + 1), "[]"),
      (err) => err.code === "group_manifest_too_large"
    );
    assert.throws(
      () => groupV2AssembleManifest(bodyJson, " ".repeat(2 * 1024 * 1024 + 1)),
      (err) => err.code === "group_bundle_too_large"
    );

    const manifestJson = groupV2AssembleManifest(bodyJson, `[${s1},${s2}]`);
    assertNoSecrets(manifestJson);
    for (const ep of [r1, r2, r3]) {
      await ep.groupV2IngestManifest(manifestJson);
    }

    const grantUnsigned = JSON.stringify({
      v: 2,
      group_id: gid,
      genesis_hash: gh,
      root_epoch: 1,
      subject: ie.device_id,
      mode: "spoke",
      subject_static_pub: ie.static_pub,
      caps,
      not_before: rfc3339(-5),
      not_after: rfc3339(3600),
      nonce: b64urlEncode("nodenonce0123456"),
    });
    const gs1 = await r1.groupV2SignGrant(grantUnsigned);
    const gs2 = await r2.groupV2SignGrant(grantUnsigned);
    const grantJson = groupV2AssembleGrant(grantUnsigned, `[${gs1},${gs2}]`);
    const batchJson = JSON.stringify({
      v: 2,
      group_id: gid,
      epoch_manifests: [],
      tip: JSON.parse(manifestJson),
      quorum_grant: JSON.parse(grantJson),
    });
    await edge.groupV2IngestEpochBatch(batchJson);
    await edge.groupV2IngestLocalGrant(grantJson, i1.device_id, 2);

    const g1 = await r1.groupV2Open(gid, a1, false, true);
    const g2 = await r2.groupV2Open(gid, a2, false, false);
    const g3 = await r3.groupV2Open(gid, a3, false, false);
    const ge = await edge.groupV2Open(gid, null, false, false);
    try {
      assert.equal(g1.groupId, gid);
      assert.equal(g1.localEndpoint, a1);
      assert.equal(JSON.parse(g1.verifiedMemberPinsJson()).length, 3);
      g2.setMeshRoutesEdges(true);
      await g1.sync();
      const rep = JSON.parse(await g1.broadcast(Buffer.from("hello-node-v2")));
      assert.ok(rep.delivered.length >= 2, JSON.stringify(rep));
      const ev2 = await waitEvent(g2, "app_data");
      assert.equal(b64urlDecode(ev2.payload_b64).toString(), "hello-node-v2");
      await g1.sendTo(i2.device_id, Buffer.from("dm-node-v2"));
      const dm = await waitEvent(g2, "app_data");
      assert.equal(b64urlDecode(dm.payload_b64).toString(), "dm-node-v2");

      await ge.sendTo(i1.device_id, Buffer.from("edge-hi"));
      await waitEvent(g1, "app_data");
      await g1.pushQuorumGrant(ie.device_id, grantJson);
      assert.equal(g1.authorizePeer(ie.device_id, `group.send:${gid}`), true);

      const crlUnsigned = JSON.stringify({
        v: 2,
        group_id: gid,
        genesis_hash: gh,
        root_epoch: 1,
        seq: 1,
        revoked_devices: [ie.device_id],
        revoked_nonces: [],
        ts: rfc3339(2),
      });
      const cs1 = await r1.groupV2SignCrl(crlUnsigned);
      const cs2 = await r2.groupV2SignCrl(crlUnsigned);
      const crlJson = groupV2AssembleCrl(crlUnsigned, `[${cs1},${cs2}]`);
      await r1.groupV2IngestCrl(crlJson);
      assert.throws(
        () => g1.authorizePeer(ie.device_id, `group.send:${gid}`),
        (err) => err.code === "group_member_revoked"
      );

      await g3.close();
      await assert.rejects(() => g3.sync(), (err) => err.code === "closed");
    } finally {
      await ge.close();
      await g3.close();
      await g2.close();
      await g1.close();
    }
  } finally {
    edge.close();
    r3.close();
    r2.close();
    r1.close();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("endpoint close closes open v2 groups", async () => {
  const dir = tmpDir();
  const ep = new Endpoint(dir, null);
  try {
    const gid = JSON.parse(await ep.groupV2InitSingle("node-close-v2", 1, [], 3600)).group_id;
    const g = await ep.groupV2Open(gid, null, false, false);
    ep.close();
    await assert.rejects(() => g.sync(), /closed/);
    await assert.rejects(() => g.pollEvent(10), /closed/);
  } finally {
    ep.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("groups-v2 removeMember single-root wire_v2 and multi-root", async () => {
  const dirs = [tmpDir(), tmpDir(), tmpDir()];
  const [r1, r2, member] = dirs.map((d) => new Endpoint(d));
  const byDeviceId = (a, b) =>
    a.device_id < b.device_id ? -1 : a.device_id > b.device_id ? 1 : 0;
  try {
    const [i1, i2, im] = [r1, r2, member].map((ep) => JSON.parse(ep.infoJson()));

    // 1. Single-root wire_v2: add mesh member at seq=2, remove at seq=3 with rv_seq 1->2.
    const m1 = JSON.parse(await r1.groupV2InitSingle("node-rm-v2", 2, [], 86400));
    const gid = m1.group_id;
    const oldRvHash = m1.rendezvous_key_hash;
    const oldEdgeHash = m1.edge_bootstrap_hash;
    const { sigs: _sigs, genesis: _gen, root_signing_pubs: _rsp, ...m2Base } = m1;
    const m2Body = {
      ...m2Base,
      seq: 2,
      members: [
        ...m1.members,
        {
          device_id: im.device_id,
          static_pub: im.static_pub,
          name: "mesh",
          mode: "mesh",
          signing_pub_hash: im.signing_pub_hash,
          relay_pub: im.relay_pub,
          endpoints: [],
          caps: [`group.send:${gid}`, `group.recv:${gid}`],
        },
      ].sort(byDeviceId),
    };
    const m2BodyJson = JSON.stringify(m2Body);
    const addShare = await r1.groupV2PrepareAndSignManifest(m2BodyJson, null);
    const m2Signed = groupV2AssembleManifest(m2BodyJson, `[${addShare}]`);
    await r1.groupV2IngestManifest(m2Signed);

    const rmRaw = await r1.groupV2RemoveMember(gid, im.device_id, 3600, false);
    assertNoSecrets(rmRaw);
    const rm = JSON.parse(rmRaw);
    assert.equal(rm.status, "signed");
    assert.equal(rm.manifest.seq, 3);
    assert.equal(rm.manifest.rv_seq, 2);
    assert.deepEqual(rm.manifest.revoked_members, [im.device_id]);
    assert.notEqual(rm.manifest.rendezvous_key_hash, oldRvHash);
    assert.notEqual(rm.manifest.edge_bootstrap_hash, oldEdgeHash);

    for (const [badGid, badPeer, badTtl, code] of [
      [gid, im.device_id, 3600, "group_member_revoked"],
      [gid, i1.device_id, 3600, "group_unauthorized"],
      [gid, "dev_0000000000000000", 3600, "peer_not_found"],
      ["grp_missing", im.device_id, 3600, "group_not_found"],
      [gid, im.device_id, 0, "invalid_group_manifest"],
    ]) {
      await assert.rejects(
        () => r1.groupV2RemoveMember(badGid, badPeer, badTtl, false),
        (err) => err.code === code
      );
    }

    // 2. Multi-root 2-of-2: wire_v1 returns signable proposal; wire_v2 fails closed.
    const makeCouncil = async (salt, wire) => {
      const initRoots = [i1, i2]
        .map((i) => ({ device_id: i.device_id, signing_pub_hash: i.signing_pub_hash, votes: 1 }))
        .sort(byDeviceId);
      const anchor = {
        v: 2,
        salt: b64urlEncode(salt),
        threshold: 2,
        initial_roots: initRoots,
      };
      const derived = JSON.parse(groupV2DeriveGenesis(JSON.stringify(anchor)));
      const cGid = derived.group_id;
      const cGh = derived.genesis_hash;
      const caps = [`group.send:${cGid}`, `group.recv:${cGid}`];
      const roots = [i1, i2].map((i) => ({ device_id: i.device_id, votes: 1 })).sort(byDeviceId);
      const members = [
        [i1, "r1", "root"],
        [i2, "r2", "root"],
        [im, "mesh", "mesh"],
      ]
        .map(([i, name, mode]) => ({
          device_id: i.device_id,
          static_pub: i.static_pub,
          name,
          mode,
          signing_pub_hash: i.signing_pub_hash,
          relay_pub: i.relay_pub,
          endpoints: [],
          caps,
        }))
        .sort(byDeviceId);
      const body = {
        v: 2,
        group_id: cGid,
        genesis_hash: cGh,
        name: `node-rm-council-v${wire}`,
        seq: 1,
        root_epoch: 1,
        rv_seq: wire === 1 ? 0 : 1,
        min_wire_version: wire,
        ts: rfc3339(0),
        expires_at: rfc3339(86400),
        sig_scheme: "hybrid-ed25519-mldsa65-v1",
        threshold: 2,
        roots,
        genesis: anchor,
        root_signing_pubs: {
          [i1.device_id]: i1.signing_pub,
          [i2.device_id]: i2.signing_pub,
        },
        members,
        revoked_members: [],
      };
      if (wire === 2) {
        body.rendezvous_key_hash = b64urlEncode(Buffer.alloc(32, 0x11));
        body.edge_bootstrap_hash = b64urlEncode(Buffer.alloc(32, 0x22));
      }
      const bodyJson = JSON.stringify(body);
      for (const ep of [r1, r2]) {
        await ep.groupV2RegisterPinnedGenesis(cGh, 0, null);
      }
      const s1 = await r1.groupV2PrepareAndSignManifest(bodyJson, null);
      const s2 = await r2.groupV2PrepareAndSignManifest(bodyJson, null);
      const signed = groupV2AssembleManifest(bodyJson, `[${s1},${s2}]`);
      for (const ep of [r1, r2]) {
        await ep.groupV2IngestManifest(signed);
      }
      return cGid;
    };

    const c1Gid = await makeCouncil("node-rm-council1", 1);
    const propRaw = await r1.groupV2RemoveMember(c1Gid, im.device_id, 3600, false);
    assertNoSecrets(propRaw);
    const propWrap = JSON.parse(propRaw);
    assert.equal(propWrap.status, "proposal");
    assert.equal(propWrap.proposal.seq, 2);
    assert.equal(propWrap.proposal.rv_seq, 0);
    assert.deepEqual(propWrap.proposal.revoked_members, [im.device_id]);
    const propJson = JSON.stringify(propWrap.proposal);
    const ps1 = await r1.groupV2PrepareAndSignManifest(propJson, null);
    const ps2 = await r2.groupV2PrepareAndSignManifest(propJson, null);
    const m2Council = groupV2AssembleManifest(propJson, `[${ps1},${ps2}]`);
    const ingested = JSON.parse(await r1.groupV2IngestManifest(m2Council));
    assert.equal(ingested.seq, 2);

    const c2Gid = await makeCouncil("node-rm-council2", 2);
    await assert.rejects(
      () => r1.groupV2RemoveMember(c2Gid, im.device_id, 3600, false),
      (err) => err.code === "group_unauthorized"
    );
  } finally {
    member.close();
    r2.close();
    r1.close();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});
