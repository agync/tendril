import assert from "node:assert/strict";
import test from "node:test";

import { TendrilWebGroupV2Observer, matchGroupV2FrameOutcomes } from "../src/group.js";

const GID = "grp_0000000000000000";
const LOCAL = "dev_local";
const ROOT = "dev_root";
const PEER = "dev_peer";
const SEND_CAP = `group.send:${GID}`;

function makeBackend(overrides = {}) {
  let state = {
    observerOk: true,
    observerErr: "local observer revoked",
    allowedSenders: new Set([ROOT]),
    revoked: new Set(),
    info: {
      group_id: GID,
      genesis_hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      name: "obs-test",
      root_epoch: 1,
      seq: 2,
      rv_seq: 1,
      min_wire_version: 2,
      threshold: 1,
      expires_at: "2030-01-01T00:00:00Z",
      roots: [{ device_id: ROOT, votes: 1 }],
      members: [],
      revoked_members: [],
      active_crl: null,
      local_mode: "observer",
    },
    pins: [
      {
        device_id: ROOT,
        mode: "root",
        static_pub: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        signing_pub_hash: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        caps: [SEND_CAP],
      },
    ],
    ...overrides,
  };

  const backend = {
    state,
    info: () => state.info,
    verifiedMemberPins: () => state.pins,
    authorize: (peerId, cap) => {
      if (cap !== SEND_CAP || !state.allowedSenders.has(peerId)) {
        throw new Error(`group authorization denied: ${peerId} lacks ${cap}`);
      }
    },
    authorizeInbound: (peerId, cap) => {
      if (cap !== SEND_CAP || !state.allowedSenders.has(peerId)) {
        throw new Error(`group authorization denied: ${peerId} lacks ${cap}`);
      }
    },
    checkLocalObserver: () => {
      if (!state.observerOk) {
        throw new Error(state.observerErr);
      }
    },
    checkPeerRoster: (peerId) => {
      if (state.revoked.has(peerId)) {
        throw Object.assign(new Error(`group member is revoked: ${peerId}`), {
          code: "group_member_revoked",
        });
      }
    },
    localDeviceId: () => LOCAL,
  };
  return backend;
}

function makeSession(peerDeviceId) {
  return { peerDeviceId };
}

test("constructor is gated and surface is strictly observer-only", () => {
  assert.throws(() => new TendrilWebGroupV2Observer(), /openGroupV2Observer/);
  const obs = TendrilWebGroupV2Observer._create(GID, makeBackend());
  assert.equal(obs.groupId, GID);
  assert.equal(obs.isClosed(), false);
  for (const forbidden of [
    "broadcast",
    "send",
    "sendData",
    "create",
    "sign",
    "prepareManifestShare",
    "listen",
    "addMember",
    "removeMember",
  ]) {
    assert.equal(forbidden in obs, false, `unexpected member ${forbidden}`);
    assert.equal(obs[forbidden], undefined, `unexpected property ${forbidden}`);
  }
  obs.close();
});

test("info, verifiedMemberPins, and authorizePeer delegate to backend", () => {
  const backend = makeBackend();
  const obs = TendrilWebGroupV2Observer._create(GID, backend);
  assert.equal(obs.info().group_id, GID);
  assert.equal(obs.verifiedMemberPins().length, 1);
  assert.equal(obs.authorizePeer(ROOT, SEND_CAP), true);
  assert.throws(() => obs.authorizePeer(PEER, SEND_CAP), /group authorization denied/);
  obs.close();
});

test("inbound data enforces authorization and emits audit on denial", async () => {
  const backend = makeBackend();
  const obs = TendrilWebGroupV2Observer._create(GID, backend);
  const events = [];
  obs.on("*", (ev) => events.push(ev));

  await obs.handleSessionEvent(makeSession(ROOT), { event: "data", data_b64: "aGVsbG8" });
  await obs.handleSessionEvent(makeSession(PEER), { event: "data", data_b64: "YmFk" });

  assert.equal(events.length, 2);
  assert.deepEqual(events[0], {
    event: "app_data",
    sender_device_id: ROOT,
    payload_b64: "aGVsbG8",
  });
  assert.equal(events[1].event, "audit");
  assert.equal(events[1].audit.subject, PEER);
  assert.equal(events[1].audit.cap, SEND_CAP);
  assert.equal(events[1].audit.allow, false);

  const polled0 = await obs.pollEvent(10);
  const polled1 = await obs.pollEvent(10);
  assert.equal(polled0.event, "app_data");
  assert.equal(polled1.event, "audit");
  assert.equal(polled1.count, 1);
  obs.close();
});

test("queued and parked app_data from a peer later revoked are dropped with one audit", async () => {
  const backend = makeBackend();
  backend.state.allowedSenders.add(PEER);
  const obs = TendrilWebGroupV2Observer._create(GID, backend);
  const seen = [];
  obs.on("audit", (ev) => seen.push(ev));
  await obs.handleSessionEvent(makeSession(PEER), { event: "data", data_b64: "YQ" });
  await obs.handleSessionEvent(makeSession(ROOT), { event: "data", data_b64: "Yg" });
  await obs.handleSessionEvent(makeSession(PEER), { event: "data", data_b64: "Yw" });
  backend.state.revoked.add(PEER);
  const events = [];
  for (let ev = await obs.pollEvent(10); ev; ev = await obs.pollEvent(10)) {
    events.push(ev);
  }
  assert.deepEqual(
    events.filter((e) => e.event === "app_data").map((e) => e.sender_device_id),
    [ROOT]
  );
  const audits = events.filter((e) => e.event === "audit");
  assert.equal(audits.length, 1);
  assert.equal(audits[0].audit.subject, PEER);
  assert.equal(audits[0].audit.cap, SEND_CAP);
  assert.equal(seen.length, 1);
  obs.close();

  const parked = TendrilWebGroupV2Observer._create(GID, backend);
  const waiting = parked.pollEvent(500);
  await parked.handleSessionEvent(makeSession(PEER), { event: "data", data_b64: "YQ" });
  const ev = await waiting;
  assert.equal(ev.event, "audit");
  assert.equal(ev.audit.subject, PEER);
  assert.equal(ev.audit.cap, SEND_CAP);
  parked.close();
});

test("pollEvent waits after dropping revoked queued data", async () => {
  const backend = makeBackend();
  backend.state.allowedSenders.add(PEER);
  backend.state.revoked.add(PEER);
  const obs = TendrilWebGroupV2Observer._create(GID, backend);
  await obs.handleSessionEvent(makeSession(PEER), { event: "data", data_b64: "YQ" });
  const audit = await obs.pollEvent(50);
  assert.equal(audit.event, "audit");
  assert.equal(audit.audit.subject, PEER);

  obs.on("member_joined", (ev) => {
    ev.event = "app_data";
    ev.sender_device_id = PEER;
    ev.payload_b64 = "YQ";
  });
  obs._onV2Update({
    kind: "manifest_v2",
    group_id: GID,
    outcome: {
      status: "updated",
      root_epoch: 1,
      seq: 5,
      rv_seq: 1,
      newly_joined: ["dev_new"],
      newly_revoked: [],
    },
  });
  const first = await obs.pollEvent(50);
  assert.equal(first.event, "manifest_updated");

  const pollP = obs.pollEvent(200);
  const delivered = new Promise((resolve, reject) => {
    setTimeout(() => {
      obs.handleSessionEvent(makeSession(ROOT), { event: "data", data_b64: "Yg" }).then(
        resolve,
        reject
      );
    }, 50);
  });
  const ev = await pollP;
  await delivered;
  assert.equal(ev.event, "app_data");
  assert.equal(ev.sender_device_id, ROOT);
  assert.equal(ev.payload_b64, "Yg");
  obs.close();
});

test("local revocation, expiry, and demotion detach sessions and emit member_revoked once", async () => {
  for (const reason of ["revoked", "expired", "demoted to mesh"]) {
    const backend = makeBackend();
    const obs = TendrilWebGroupV2Observer._create(GID, backend);
    const seen = [];
    obs.on("member_revoked", (ev) => seen.push(ev));

    let resolveNext;
    const session = {
      peerDeviceId: ROOT,
      pollEvent: () =>
        new Promise((resolve) => {
          resolveNext = resolve;
        }),
    };
    obs.attach(session);

    backend.state.observerOk = false;
    backend.state.observerErr = reason;

    await obs.handleSessionEvent(session, { event: "data", data_b64: "aGVsbG8" });
    await obs.handleSessionEvent(session, { event: "data", data_b64: "c2Vjb25k" });
    assert.throws(() => obs.verifiedMemberPins(), /no longer an active observer/);
    assert.throws(() => obs.authorizePeer(ROOT, SEND_CAP), /no longer an active observer/);
    assert.deepEqual(seen, [{ event: "member_revoked", device_id: LOCAL }]);

    resolveNext({ status: "event", event: "data", data_b64: "bGF0ZQ" });
    await new Promise((r) => setImmediate(r));
    assert.equal(seen.length, 1);
    const ev = await obs.pollEvent(10);
    assert.deepEqual(ev, { event: "member_revoked", device_id: LOCAL });
    assert.equal(await obs.pollEvent(10), null);
    obs.close();
  }
});

test("_onV2Update emits events, detaches revoked peers, ignores other groups and replays", async () => {
  const backend = makeBackend();
  const obs = TendrilWebGroupV2Observer._create(GID, backend);
  const events = [];
  obs.on("*", (ev) => events.push(ev));

  let pollCount = 0;
  const peerSession = {
    peerDeviceId: PEER,
    pollEvent: () => {
      pollCount += 1;
      return new Promise(() => {});
    },
  };
  obs.attach(peerSession);
  assert.equal(pollCount, 1);

  obs._onV2Update({
    kind: "manifest_v2",
    group_id: "grp_ffffffffffffffff",
    outcome: { status: "updated", root_epoch: 1, seq: 9, rv_seq: 1, newly_joined: [], newly_revoked: [PEER] },
  });
  assert.equal(events.length, 0);

  obs._onV2Update({
    kind: "manifest_v2",
    group_id: GID,
    outcome: {
      status: "updated",
      root_epoch: 1,
      seq: 3,
      rv_seq: 1,
      newly_joined: ["dev_new"],
      newly_revoked: [PEER],
    },
  });
  assert.deepEqual(events[0], { event: "manifest_updated", root_epoch: 1, seq: 3, rv_seq: 1 });
  assert.deepEqual(events[1], { event: "member_joined", device_id: "dev_new" });
  assert.deepEqual(events[2], { event: "member_revoked", device_id: PEER });

  events.length = 0;
  obs._onV2Update({
    kind: "quorum_crl",
    group_id: GID,
    outcome: { root_epoch: 1, seq: 1, idempotent_replay: true, revoked_devices: [ROOT] },
  });
  assert.equal(events.length, 0);

  obs._onV2Update({
    kind: "quorum_crl",
    group_id: GID,
    outcome: { root_epoch: 1, seq: 2, idempotent_replay: false, revoked_devices: ["dev_bad"] },
  });
  assert.deepEqual(events[0], { event: "crl_updated", root_epoch: 1, seq: 2 });
  assert.deepEqual(events[1], { event: "member_revoked", device_id: "dev_bad" });

  events.length = 0;
  obs._onV2Update({
    kind: "quorum_grant",
    group_id: GID,
    outcome: { action: "replace", mode: "observer" },
  });
  assert.deepEqual(events[0], { event: "grant_updated", mode: "observer" });

  events.length = 0;
  obs._onV2Update({
    kind: "epoch_batch",
    group_id: GID,
    outcome: { status: "unchanged", root_epoch: 1, seq: 3, rv_seq: 1, grant_updated: true },
  });
  assert.deepEqual(events, [{ event: "grant_updated", mode: "observer" }]);

  events.length = 0;
  obs._onV2Update({
    kind: "epoch_batch",
    group_id: GID,
    outcome: {
      status: "updated",
      root_epoch: 2,
      seq: 4,
      rv_seq: 1,
      grant_updated: true,
      newly_joined: [],
      newly_revoked: [],
    },
  });
  assert.deepEqual(events, [
    { event: "manifest_updated", root_epoch: 2, seq: 4, rv_seq: 1 },
    { event: "grant_updated", mode: "observer" },
  ]);

  events.length = 0;
  obs._onV2Update({ kind: "edge_bootstrap", group_id: GID, rv_seq: 2 });
  assert.deepEqual(events[0], { event: "edge_bootstrap_updated", rv_seq: 2 });

  events.length = 0;
  obs._onV2Update({ kind: "forgotten", group_id: GID });
  assert.deepEqual(events[0], { event: "member_revoked", device_id: LOCAL });
  obs.close();
});

test("queue cap reserves 64 slots for control events and drops excess app_data", async () => {
  const backend = makeBackend();
  const obs = TendrilWebGroupV2Observer._create(GID, backend);
  const rootSession = makeSession(ROOT);

  for (let i = 0; i < 960; i += 1) {
    await obs.handleSessionEvent(rootSession, { event: "data", data_b64: `d${i}` });
  }
  await obs.handleSessionEvent(rootSession, { event: "data", data_b64: "overflow" });
  const listenerAudits = [];
  obs.on("audit", (ev) => listenerAudits.push(ev));
  await obs.handleSessionEvent(rootSession, { event: "data", data_b64: "overflow2" });
  assert.equal(listenerAudits.length, 1);
  assert.match(listenerAudits[0].audit.reason, /queue full/);

  for (let i = 0; i < 64; i += 1) {
    obs._onV2Update({
      kind: "edge_bootstrap",
      group_id: GID,
      rv_seq: i + 1,
    });
  }
  obs._onV2Update({
    kind: "edge_bootstrap",
    group_id: GID,
    rv_seq: 999,
  });

  const drained = [];
  while (true) {
    const ev = await obs.pollEvent(0);
    if (!ev) {
      break;
    }
    drained.push(ev);
  }
  assert.equal(drained.length, 1024);
  assert.equal(drained.filter((e) => e.event === "app_data").length, 960);
  assert.equal(drained.filter((e) => e.event === "edge_bootstrap_updated").length, 64);
  obs.close();
});

test("audits coalesce per sender, outcome, and cap with max 8 distinct queued entries", async () => {
  const backend = makeBackend();
  const obs = TendrilWebGroupV2Observer._create(GID, backend);
  const peerSession = makeSession(PEER);

  for (let i = 0; i < 12; i += 1) {
    await obs.handleSessionEvent(peerSession, {
      event: "audit",
      audit: { subject: PEER, cap: `group.cap${i}:${GID}`, allow: false, reason: `r${i}` },
    });
  }
  await obs.handleSessionEvent(peerSession, {
    event: "audit",
    audit: { subject: PEER, cap: `group.cap0:${GID}`, allow: false, reason: "repeat" },
  });

  const drained = [];
  while (true) {
    const ev = await obs.pollEvent(0);
    if (!ev) {
      break;
    }
    drained.push(ev);
  }
  assert.equal(drained.length, 8);
  assert.equal(drained[0].count, 2);
  assert.equal(drained[0].audit.reason, "repeat");
  obs.close();
});

test("rejected unverified v2 bundle and edge bootstrap events emit audits", async () => {
  const obs = TendrilWebGroupV2Observer._create(GID, makeBackend());
  const session = makeSession(ROOT);

  await obs.handleSessionEvent(session, {
    event: "group_v2_bundle_unverified",
    group_id: GID,
    kind: "quorum_grant",
    applied: false,
    error: "observer mode only",
  });
  await obs.handleSessionEvent(session, {
    event: "group_v2_edge_bootstrap_unverified",
    group_id: GID,
    rv_seq: 3,
    applied: false,
    error: "mismatch",
  });

  const ev0 = await obs.pollEvent(10);
  const ev1 = await obs.pollEvent(10);
  assert.equal(ev0.event, "audit");
  assert.equal(ev0.audit.cap, "group.v2.bundle");
  assert.equal(ev0.audit.reason, "observer mode only");
  assert.equal(ev1.event, "audit");
  assert.equal(ev1.audit.cap, "group.v2.edge_bootstrap");
  assert.equal(ev1.audit.reason, "mismatch");
  obs.close();
});

test("close is idempotent, notifies onClose once, wakes waiters, and blocks subsequent calls", async () => {
  let closedCount = 0;
  const obs = TendrilWebGroupV2Observer._create(GID, makeBackend(), {}, () => {
    closedCount += 1;
  });
  const waiter = obs.pollEvent(5000);
  obs.close();
  obs.close();
  assert.equal(closedCount, 1);
  assert.equal(obs.isClosed(), true);
  assert.equal(await waiter, null);
  assert.equal(await obs.pollEvent(10), null);
  assert.throws(() => obs.info(), /closed/);
  assert.throws(() => obs.verifiedMemberPins(), /closed/);
  assert.throws(() => obs.authorizePeer(ROOT, SEND_CAP), /closed/);
  assert.throws(() => obs.attach(makeSession(ROOT)), /closed/);
});

test("matchGroupV2FrameOutcomes matches by frame_seq across eviction, reorder, and missing seq", () => {
  const bundleEvents = [
    { event: "group_v2_bundle_unverified", frame_seq: 1, group_id: GID, kind: "manifest_v2" },
    { event: "group_v2_bundle_unverified", frame_seq: 3, group_id: GID, kind: "quorum_grant" },
    { event: "group_v2_bundle_unverified", frame_seq: 5, group_id: GID, kind: "quorum_crl" },
    { event: "group_v2_bundle_unverified", group_id: GID, kind: "manifest_v2" },
  ];
  const edgeEvents = [
    { event: "group_v2_edge_bootstrap_unverified", frame_seq: 2, group_id: GID, rv_seq: 1 },
    { event: "group_v2_edge_bootstrap_unverified", frame_seq: 4, group_id: GID, rv_seq: 2 },
  ];

  matchGroupV2FrameOutcomes(bundleEvents, edgeEvents, {
    bundle_outcomes: [
      { frame_seq: 5, status: "applied" },
      { frame_seq: 3, status: "rejected", error: "observer mode only" },
      { frame_seq: 9, status: "applied" },
    ],
    edge_outcomes: [
      { frame_seq: 4, status: "applied" },
      { frame_seq: 6, status: "rejected", error: "unrelated" },
    ],
  });

  assert.equal(bundleEvents[0].applied, false);
  assert.equal(bundleEvents[0].error, "evicted from pending buffer before apply");
  assert.equal(bundleEvents[1].applied, false);
  assert.equal(bundleEvents[1].error, "observer mode only");
  assert.equal(bundleEvents[2].applied, true);
  assert.equal(bundleEvents[2].error, undefined);
  assert.equal(bundleEvents[3].applied, false);
  assert.equal(bundleEvents[3].error, "evicted from pending buffer before apply");

  assert.equal(edgeEvents[0].applied, false);
  assert.equal(edgeEvents[0].error, "evicted from pending buffer before apply");
  assert.equal(edgeEvents[1].applied, true);
  assert.equal(edgeEvents[1].error, undefined);
});
