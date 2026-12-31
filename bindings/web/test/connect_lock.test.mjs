import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { TendrilWebClient, initTendril } from "../src/index.js";
import { RelayStream } from "../src/relay.js";
import { b64url, buildUri, cliOnCopy, deadPort, liveHost, spawnPeer, spawnRelay } from "./live_peer.mjs";
import "./grants_live.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WASM_PATH = path.join(__dirname, "..", "pkg", "tendril_wasm_bg.wasm");

let wasmReady = false;
async function ensureWasm() {
  if (!wasmReady) {
    await initTendril({ module_or_path: fs.readFileSync(WASM_PATH) });
    wasmReady = true;
  }
}

function delay(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function identityInfo(hostId) {
  const { WasmIdentity } = await import("../pkg/tendril_wasm.js");
  const id = WasmIdentity.generate(hostId);
  try {
    return JSON.parse(id.info_json());
  } finally {
    id.free();
  }
}

/** A client whose roster pins `host` (active unless `pending`), with optional legacy hints. */
async function clientWith(host, { pending = false, relayHints = null, ...options } = {}) {
  const { WasmRoster } = await import("../pkg/tendril_wasm.js");
  const roster = new WasmRoster();
  try {
    roster.insert_pinned_host(
      host.host_id,
      host.host_id,
      host.static_pub,
      host.signing_pub,
      0,
      relayHints ? JSON.stringify(relayHints) : null
    );
    let bytes = roster.to_json_bytes();
    if (pending) {
      const json = JSON.parse(new TextDecoder().decode(bytes));
      for (const entry of Object.values(json.entries ?? json.peers ?? {})) {
        entry.state = "pending";
      }
      bytes = new TextEncoder().encode(JSON.stringify(json));
    }
    return await TendrilWebClient.create({ hostId: "lock-client", rosterBytes: bytes, ...options });
  } finally {
    roster.free();
  }
}

function anchors(client) {
  return Object.keys(JSON.parse(client.exportRosterJson()).trust_anchors ?? {});
}

/** WebSockets that stay connecting until the test fails them. */
function installStalledWebSocket() {
  const sockets = [];
  const Original = globalThis.WebSocket;
  class StalledWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      super();
      this.url = url;
      this.readyState = StalledWebSocket.CONNECTING;
      sockets.push(this);
    }
    send() {}
    fail() {
      this.dispatchEvent(new Event("error"));
      this.close();
    }
    close() {
      if (this.readyState === StalledWebSocket.CLOSED) return;
      this.readyState = StalledWebSocket.CLOSED;
      setTimeout(() => this.dispatchEvent(new Event("close")), 0);
    }
  }
  globalThis.WebSocket = StalledWebSocket;
  return {
    sockets,
    restore() {
      globalThis.WebSocket = Original;
    },
  };
}

function within(promise, ms, label) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} blocked for ${ms} ms`)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function waitFor(pred, label, timeoutMs = 2000) {
  const end = Date.now() + timeoutMs;
  while (!pred()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}`);
    await delay(5);
  }
}

async function flushMicrotasks(turns = 20) {
  for (let i = 0; i < turns; i += 1) {
    await Promise.resolve();
  }
}

test("roster mutations run one at a time, FIFO, with the persist inside the critical section", async () => {
  await ensureWasm();
  const host = await identityInfo("lock-fifo-host");
  let inFlight = 0;
  let maxInFlight = 0;
  const persisted = [];
  const client = await clientWith(host, {
    onPersistRoster: async (json) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await delay(5);
      persisted.push(JSON.parse(json));
      inFlight -= 1;
    },
  });
  try {
    const routes = [
      "wss://a.example/v1/relay",
      "wss://b.example/v1/relay",
      "wss://c.example/v1/relay",
    ];
    await Promise.all(routes.map((r) => client.setPeerRoutes(host.host_id, [r])));
    assert.equal(maxInFlight, 1);
    const seen = persisted.map((roster) => {
      const entry = Object.values(roster.entries ?? roster.peers)[0];
      return entry.routes.map((r) => r.hint);
    });
    assert.deepEqual(
      seen,
      routes.map((r) => [r])
    );
    assert.deepEqual(client.peerRoutes(host.host_id).routes, [
      { hint: routes[2], source: "operator" },
    ]);
  } finally {
    client.free();
  }
});

test("a failed persist rolls back only its own mutation, never a queued later one", async () => {
  await ensureWasm();
  const host = await identityInfo("lock-rollback-host");
  const anchor = await identityInfo("lock-anchor");
  let calls = 0;
  const client = await clientWith(host, {
    onPersistRoster: async () => {
      calls += 1;
      if (calls === 1) {
        await delay(20);
        throw new Error("storage quota exceeded");
      }
    },
  });
  try {
    const first = client.setPeerRoutes(host.host_id, ["wss://lost.example/v1/relay"]);
    const second = client.addTrustAnchor("lock-anchor", anchor.signing_pub);
    await assert.rejects(first, /storage quota exceeded/);
    await second;
    assert.deepEqual(client.peerRoutes(host.host_id).routes, []);
    assert.deepEqual(anchors(client), ["lock-anchor"]);
  } finally {
    client.free();
  }
});

test("a persist callback may call client methods without awaiting them; they run after it", async () => {
  await ensureWasm();
  const host = await identityInfo("lock-reentry-host");
  const anchor = await identityInfo("lock-reentry-anchor");
  const log = [];
  let inner = null;
  const client = await clientWith(host, {
    onPersistRoster: async () => {
      log.push("persist-start");
      if (inner === null) {
        inner = client.addTrustAnchor("reentry-anchor", anchor.signing_pub).then(() => {
          log.push("inner-done");
        });
      }
      await delay(5);
      log.push("persist-end");
    },
  });
  try {
    await client.setPeerRoutes(host.host_id, ["wss://outer.example/v1/relay"]);
    log.push("outer-done");
    await inner;
    assert.deepEqual(log, [
      "persist-start",
      "persist-end",
      "outer-done",
      "persist-start",
      "persist-end",
      "inner-done",
    ]);
    assert.deepEqual(anchors(client), ["reentry-anchor"]);
  } finally {
    client.free();
  }
});

test("awaiting a client call inside a persist callback deadlocks and logs a warning after 5 s", async (t) => {
  await ensureWasm();
  const host = await identityInfo("lock-deadlock-host");
  const anchor = await identityInfo("lock-deadlock-anchor");
  const warn = t.mock.method(console, "warn", () => {});
  let entered;
  const inCallback = new Promise((r) => {
    entered = r;
  });
  let nested = false;
  const client = await clientWith(host, {
    onPersistRoster: async () => {
      if (nested) return;
      nested = true;
      t.mock.timers.enable({ apis: ["setTimeout"] });
      const pending = client.addTrustAnchor("deadlock-anchor", anchor.signing_pub);
      entered();
      await pending;
    },
  });
  const outer = client.setPeerRoutes(host.host_id, ["wss://deadlock.example/v1/relay"]);
  let settled = false;
  outer.then(
    () => (settled = true),
    () => (settled = true)
  );
  await inCallback;
  t.mock.timers.tick(4999);
  assert.equal(warn.mock.callCount(), 0);
  t.mock.timers.tick(1);
  assert.equal(warn.mock.callCount(), 1);
  assert.match(warn.mock.calls[0].arguments[0], /persist callbacks must not await client methods/);
  t.mock.timers.reset();
  await delay(10);
  assert.equal(settled, false, "the awaiting callback never completes");
});

test("endpoint-free connect fails before dialing when no stored route is dialable", async () => {
  await ensureWasm();
  const host = await identityInfo("lock-noroute-host");
  const client = await clientWith(host, { relayHints: ["wss://legacy.example/v1/relay"] });
  try {
    await assert.rejects(
      () => client.connect({ targetHostId: host.host_id }),
      (err) =>
        err.message.startsWith(
          `no dialable stored routes for ${host.host_id}; legacy relay hints`
        ) && err.message.endsWith("connect with it as a recovery URI")
    );
    const iroh = `iroh://${"a".repeat(64)}`;
    const irohAddr = `${iroh}?addr=203.0.113.5:4433`;
    await client.setPeerRoutes(host.host_id, ["direct:192.0.2.1:7000", irohAddr]);
    await assert.rejects(
      () => client.connect({ targetHostId: host.host_id }),
      (err) =>
        err.message.includes("direct:192.0.2.1:7000 [browser_unsupported]") &&
        err.message.includes(`${iroh} [p2p_feature_disabled]`) &&
        !err.message.includes("addr=") &&
        err.skipped.some((s) => s.hint === irohAddr) &&
        err.skipped.length === 2
    );
    await assert.rejects(
      () => client.connect({ targetHostId: "missing-host" }),
      (err) => err.code === "peer_not_found"
    );
  } finally {
    client.free();
  }
  const pendingClient = await clientWith(host, { pending: true });
  try {
    await assert.rejects(
      () => pendingClient.connect({ targetHostId: host.host_id }),
      (err) => err.code === "peer_pending"
    );
  } finally {
    pendingClient.free();
  }
});

test("pair and connect never hold the roster lock across socket I/O", async () => {
  await ensureWasm();
  const host = await identityInfo("lock-io-host");
  const anchor = await identityInfo("lock-io-anchor");
  const ws = installStalledWebSocket();
  const client = await clientWith(host, { onPersistRoster: async () => {} });
  try {
    await client.setPeerRoutes(host.host_id, ["wss://stalled.example/v1/relay"]);
    const connecting = client.connect({ targetHostId: host.host_id, timeoutMs: 10000 });
    await waitFor(() => ws.sockets.length === 1, "the connect dial");
    await within(
      client.addTrustAnchor("io-anchor-1", anchor.signing_pub),
      1000,
      "a mutation during connect I/O"
    );
    ws.sockets[0].fail();
    await assert.rejects(connecting, (err) => err.failures.length === 1);

    const pairing = client.pair({
      relayUrl: "wss://stalled.example/v1/relay",
      targetPub: host.relay_pub,
      code: "TND-ABCD-EFGH-JKLM",
      timeoutMs: 10000,
    });
    await waitFor(() => ws.sockets.length === 2, "the pairing dial");
    await within(client.revokeTrustAnchor("io-anchor-1"), 1000, "a mutation during pairing I/O");
    ws.sockets[1].fail();
    await assert.rejects(pairing, /failed connecting to relay/);
  } finally {
    ws.restore();
    client.free();
  }
});

const PKG = "../pkg/tendril_wasm.js";

async function identityBundle(hostId) {
  const { WasmIdentity } = await import(PKG);
  const id = WasmIdentity.generate(hostId);
  try {
    return { info: JSON.parse(id.info_json()), identityJson: id.to_json() };
  } finally {
    id.free();
  }
}

function manualRosterEntry(wire, label, info, secrets = null) {
  return {
    device_id: label,
    name: label,
    kind: "host",
    static_pub: Array.from(Buffer.from(info.static_pub, "base64url")),
    signing_pub: info.signing_pub,
    rotation_seq: 0,
    state: "active",
    min_wire_version: wire,
    ...(secrets ? { v2_secrets: secrets } : {}),
  };
}

/** One real conformance host and its own relay, with the client already pinned in its roster. */
async function manualLiveHost(wire, hostId, clientInfo) {
  const relay = await spawnRelay();
  const peer = spawnPeer();
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), `tendril-web-manual-${wire}-`));
  const secrets = {
    reconnect_secret: b64url(crypto.randomBytes(32)),
    mailbox_secret: b64url(crypto.randomBytes(32)),
  };
  const hostRoster = {
    entries: {
      [clientInfo.host_id]: manualRosterEntry(
        wire,
        clientInfo.host_id,
        clientInfo,
        wire === 2 ? secrets : null
      ),
    },
    crls: {},
  };
  const rosterFile = path.join(stateDir, "roster.json");
  fs.writeFileSync(rosterFile, JSON.stringify(hostRoster));
  fs.chmodSync(rosterFile, 0o600);
  try {
    const hostInfo = await peer.call({ op: "init", state_dir: stateDir, host_id: hostId });
    const seedB64 = JSON.parse(
      fs.readFileSync(path.join(stateDir, "identity.json"), "utf8")
    ).signing_seed_b64;
    const relayUrl = wire === 2 ? relay.wsUrl.replace("/v1/relay", "/v2/relay") : relay.wsUrl;
    const fields = {
      host: hostId,
      code: "TND-AAAA-BBBB-CCCC",
      k: hostInfo.static_pub,
      sh: hostInfo.signing_pub_hash,
      id: hostId,
      rp: hostInfo.relay_pub,
    };
    await peer.call(
      wire === 2
        ? { op: "serve_relay_v2", relay_url: relayUrl, expected_host: "127.0.0.1" }
        : { op: "serve_relay", relay_url: relayUrl, expected_host: "127.0.0.1" }
    );
    return {
      hostInfo,
      peer,
      stateDir,
      seedB64,
      fields,
      relayUrl,
      secrets,
      rosterEntry: manualRosterEntry(wire, hostInfo.host_id, hostInfo, wire === 2 ? secrets : null),
      async connect(client, extra = {}) {
        const opts = {
          targetHostId: hostInfo.host_id,
          targetPub: hostInfo.relay_pub,
          relayUrl,
          expectedHost: "127.0.0.1",
          allowInsecureWs: true,
          ...(wire === 2 ? { useRelayV2: true } : {}),
          ...extra,
        };
        const accepted = peer
          .call(wire === 2 ? { op: "accept_v2", timeout_ms: 8000 } : { op: "connect" })
          .catch((err) => err);
        const sessionP = wire === 2 ? client.connectV2(opts) : client.connect(opts);
        const [session] = await Promise.all([sessionP, accepted]);
        return session;
      },
      close() {
        peer.close();
        relay.child.kill();
        fs.rmSync(stateDir, { recursive: true, force: true });
      },
    };
  } catch (err) {
    peer.close();
    relay.child.kill();
    fs.rmSync(stateDir, { recursive: true, force: true });
    throw err;
  }
}

async function manualClient(wire, hostIds, options = {}) {
  const { rosterMutate = null, ...clientOptions } = options;
  const clientId = await identityBundle("manual-client");
  const hosts = [];
  try {
    for (const hostId of hostIds) {
      hosts.push(await manualLiveHost(wire, hostId, clientId.info));
    }
    const entries = Object.fromEntries(hosts.map((h) => [h.hostInfo.host_id, h.rosterEntry]));
    const roster = { entries, crls: {} };
    if (rosterMutate) {
      rosterMutate(roster, hosts);
    }
    const client = await TendrilWebClient.create({
      identityJson: clientId.identityJson,
      rosterJson: JSON.stringify(roster),
      ...clientOptions,
    });
    return {
      client,
      hosts,
      close() {
        client.free();
        for (const h of hosts) h.close();
      },
    };
  } catch (err) {
    for (const h of hosts) h.close();
    throw err;
  }
}

async function drainInitial(session) {
  for (;;) {
    const ev = await session.pollEvent(0);
    if (ev.status === "would_block") return;
    if (ev.status === "eof") return;
  }
}

async function pairedV2Host(hostId, clientOptions = {}) {
  const relay = await spawnRelay();
  const peer = spawnPeer();
  let client = null;
  try {
    const peerInit = await peer.call({ op: "init", host_id: hostId });
    client = await TendrilWebClient.create({
      hostId: `${hostId}-client`,
      ...clientOptions,
    });
    const v2Relay = relay.wsUrl.replace("/v1/relay", "/v2/relay");
    await peer.call({ op: "serve_relay", relay_url: relay.wsUrl, expected_host: "127.0.0.1" });
    const code = (await peer.call({ op: "issue_code", kind: "remote" })).code;
    peer.send({ op: "pair_v2_accept", timeout_ms: 10000 });
    const browserPair = await client.pairV2({
      relayUrl: relay.wsUrl,
      targetPub: peerInit.relay_pub,
      expectedHost: "127.0.0.1",
      code,
      allowInsecureWs: true,
    });
    const peerPair = await peer.recv();
    if (!peerPair.ok) throw new Error(`pair_v2_accept failed: ${JSON.stringify(peerPair)}`);
    await peer.call({ op: "confirm", peer_id: peerPair.device_id, sas: peerPair.sas });
    await client.confirmPeer(hostId, browserPair.sas);
    const grant = (
      await peer.call({ op: "mint", peer_id: peerPair.device_id, caps: ["fs.read"] })
    ).grant;
    await peer.call({
      op: "serve_relay_v2",
      relay_url: v2Relay,
      expected_host: "127.0.0.1",
      peer_id: peerPair.device_id,
    });
    return {
      client,
      peer,
      relay,
      hostId,
      v2Relay,
      peerInit,
      grantJson: JSON.stringify(grant),
      close() {
        client?.free();
        peer.close();
        relay.child.kill();
      },
    };
  } catch (err) {
    client?.free();
    peer.close();
    relay.child.kill();
    throw err;
  }
}


/**
 * Pairs `client` with a new live host over a signed URI (`rq` 3, one relay route), confirmed and
 * granted `fs.read`.
 */
async function pairLiveHost(client, hostId) {
  const host = await liveHost(hostId);
  const { relay, peer, fields, seedB64 } = host;
  try {
    const peerPair = peer.call({ op: "pair" });
    await client.pair({ pairingUri: buildUri({ ...fields, ep: [relay.wsUrl], rq: 3, seedB64 }) });
    const hostPair = await peerPair;
    await peer.call({ op: "confirm", peer_id: hostPair.device_id, sas: hostPair.sas });
    const grantJson = JSON.stringify(
      (await peer.call({ op: "mint", peer_id: hostPair.device_id, caps: ["fs.read"] })).grant
    );
    return {
      host,
      hostId,
      grantJson,
      /** Connects with the host accepting; `hostAccepts: false` for pre-dial failures. */
      async connect(extra = {}, { hostAccepts = true } = {}) {
        const accepted = hostAccepts ? peer.call({ op: "connect" }).catch((err) => err) : null;
        try {
          return await client.connect({ targetHostId: hostId, grantJson, ...extra });
        } finally {
          await accepted;
        }
      },
    };
  } catch (err) {
    host.close();
    throw err;
  }
}

/**
 * A live host paired with a fresh client (see `pairLiveHost`). Every roster persist yields to
 * the event loop and is then recorded in `persist.log`, so a persist that is not awaited shows
 * up late; with `persist.fail` it throws instead, and it waits for `persist.gate` when set.
 */
async function livePair(hostId, clientOptions = {}) {
  const persist = { log: [], fail: false, gate: null };
  const client = await TendrilWebClient.create({
    hostId: `${hostId}-client`,
    onPersistRoster: async (json) => {
      if (persist.gate) {
        await persist.gate;
      }
      await delay(5);
      if (persist.fail) {
        throw new Error("disk full");
      }
      persist.log.push(JSON.parse(json));
    },
    ...clientOptions,
  });
  try {
    const paired = await pairLiveHost(client, hostId);
    return {
      ...paired,
      client,
      persist,
      close() {
        client.free();
        paired.host.close();
      },
    };
  } catch (err) {
    client.free();
    throw err;
  }
}

/** Replaces the client roster entry of `peerId` in place, standing in for a concurrent change. */
function editEntry(wasmRoster, peerId, edit) {
  const json = JSON.parse(wasmRoster.to_json());
  edit(json.entries[peerId]);
  wasmRoster.replace_from_json(JSON.stringify(json));
}

/** The host's session saw the client close the stream (not a timeout, not data). */
async function assertHostSessionClosed(peer) {
  peer.send({ op: "recv", timeout_ms: 3000 });
  const res = await peer.recv();
  assert.ok(
    res.event === "eof" ||
      res.event === "closed" ||
      (res.ok === false && !/timed out/.test(res.error)),
    JSON.stringify(res)
  );
}

for (const race of [
  {
    name: "a revocation",
    code: "peer_revoked",
    edit: (entry) => {
      entry.state = "revoked";
    },
  },
  {
    name: "a v2 floor raise",
    code: "version_downgrade",
    edit: (entry) => {
      entry.min_wire_version = 2;
    },
  },
]) {
  test(`live: ${race.name} landing between the candidate win and reconciliation fails ${race.code} and closes the winner`, async () => {
    await ensureWasm();
    const { WasmRoster, WasmSessionClient } = await import(PKG);
    const anchor = await identityInfo("race-anchor");
    const fx = await livePair(`race-${race.code}`);
    const realFeed = WasmSessionClient.prototype.feed_bytes;
    const realAdd = WasmRoster.prototype.add_trust_anchor;
    const realReconcile = WasmRoster.prototype.reconcile_rotation_evidence;
    const log = [];
    let holder = null;
    let mutation = null;
    let release = null;
    try {
      // On the candidate win, one mutation holds the roster lock (its persist waits) and the
      // race queues behind it, so the race lands while the connect waits for the lock: without
      // the lock the reconciliation and final check would run first. The stubbed WASM call
      // applies the race.
      WasmSessionClient.prototype.feed_bytes = function (...args) {
        const out = realFeed.apply(this, args);
        if (JSON.parse(out).established && mutation === null) {
          log.push("win");
          fx.persist.gate = new Promise((r) => {
            release = r;
          });
          holder = fx.client.setPeerRoutes(fx.hostId, []);
          mutation = fx.client.addTrustAnchor("race", anchor.signing_pub);
          setTimeout(() => {
            fx.persist.gate = null;
            release();
          }, 200);
        }
        return out;
      };
      WasmRoster.prototype.add_trust_anchor = function (id, pub) {
        realAdd.call(this, id, pub);
        editEntry(this, fx.hostId, race.edit);
        log.push("race");
      };
      WasmRoster.prototype.reconcile_rotation_evidence = function (...args) {
        log.push("reconcile");
        return realReconcile.apply(this, args);
      };
      await assert.rejects(
        () => fx.connect(),
        (err) => err.code === race.code && err.committed === false
      );
      await holder;
      await mutation;
      assert.deepEqual(log, ["win", "race", "reconcile"]);
      await assertHostSessionClosed(fx.host.peer);
    } finally {
      WasmSessionClient.prototype.feed_bytes = realFeed;
      WasmRoster.prototype.add_trust_anchor = realAdd;
      WasmRoster.prototype.reconcile_rotation_evidence = realReconcile;
      fx.close();
    }
  });
}

test("live: fork records from two candidates fail rotation_fork_detected after persisting the revocation", async () => {
  await ensureWasm();
  const { WasmSessionClient } = await import(PKG);
  const fx = await livePair("fork-host");
  const { relay, stateDir } = fx.host;
  // Two rotations of the same pinned key at sequence 1: authentic, divergent evidence.
  const records = ["fork-a", "fork-b"].map(() => {
    const { dir } = cliOnCopy(stateDir, ["rotate"]);
    try {
      return JSON.parse(fs.readFileSync(path.join(dir, "identity.json"), "utf8")).rotation_chain;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  const pinned = () => {
    const entry = JSON.parse(fx.client.exportRosterJson()).entries[fx.hostId];
    return { static_pub: entry.static_pub, rotation_seq: entry.rotation_seq };
  };
  const realPresented = WasmSessionClient.prototype.presented_rotation_json;
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  const shown = new WeakMap();
  const order = [];
  try {
    const dead = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
    await fx.client.clearPeerRoutes(fx.hostId, "signed");
    await fx.client.setPeerRoutes(fx.hostId, [dead, relay.wsUrl]);
    const before = pinned();
    // Each candidate machine presents its own chain: the dead route's the first rotation, the
    // live winner's the second. The winner also verifies its chain into the roster it was handed
    // on its last handshake frame, so that roster must be a clone: the client roster keeps the
    // snapshot pin until the reconciliation.
    WasmSessionClient.prototype.presented_rotation_json = function () {
      if (!shown.has(this)) {
        shown.set(this, JSON.stringify(records[order.filter((o) => o === "candidate").length]));
        order.push("candidate");
      }
      return shown.get(this);
    };
    WasmSessionClient.prototype.feed_bytes = function (bytes, now, elapsed, roster) {
      const out = realFeed.call(this, bytes, now, elapsed, roster);
      if (JSON.parse(out).established) {
        roster.apply_verified_rotation_json(fx.hostId, JSON.stringify(records[1]));
        order.push(`winner-rotated:${JSON.stringify(pinned()) === JSON.stringify(before)}`);
      }
      return out;
    };
    const persisted = fx.persist.log.length;
    // The rejection is observed as it settles, before the host side finishes: the revocation
    // persist must already have completed.
    const accepted = fx.host.peer.call({ op: "connect" }).catch((e) => e);
    const err = await fx.client
      .connect({ targetHostId: fx.hostId, grantJson: fx.grantJson })
      .catch((e) => {
        order.push(`rejected:${fx.persist.log.length - persisted}`);
        return e;
      });
    await accepted;
    assert.equal(err.code, "rotation_fork_detected", err.message);
    assert.deepEqual(order, ["candidate", "winner-rotated:true", "candidate", "rejected:1"]);
    assert.equal(fx.persist.log.at(-1).entries[fx.hostId].state, "revoked");
    assert.equal(fx.client.getPeer(fx.hostId).state, "revoked");
    await assert.rejects(
      () => fx.client.forgetHost(fx.hostId),
      (e) => e.code === "rotation_fork_detected"
    );
    assert.equal(fx.client.getPeer(fx.hostId).state, "revoked");
    await fx.client.forgetHost(fx.hostId, { force: true });
    assert.equal(fx.client.getPeer(fx.hostId), null);
    assert.equal(fx.persist.log.at(-1).entries[fx.hostId], undefined);

    assert.deepEqual(
      err.failures.map((f) => f.hint),
      [dead]
    );
    await assertHostSessionClosed(fx.host.peer);
  } finally {
    WasmSessionClient.prototype.presented_rotation_json = realPresented;
    WasmSessionClient.prototype.feed_bytes = realFeed;
    fx.close();
  }
});

test("live: a CRL a candidate clone ingested is merged and persisted", async () => {
  await ensureWasm();
  const { WasmSessionClient } = await import(PKG);
  const fx = await livePair("crl-host");
  const { dir } = cliOnCopy(fx.host.stateDir, ["revoke-token", "AAAAAAAAAAAAAAAAAAAAAA"]);
  const crl = JSON.parse(fs.readFileSync(path.join(dir, "roster.json"), "utf8")).crls[fx.hostId];
  fs.rmSync(dir, { recursive: true, force: true });
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  const fed = new WeakSet();
  try {
    // Stands in for a CRL frame the candidate fed into its own roster clone.
    WasmSessionClient.prototype.feed_bytes = function (bytes, now, elapsed, roster) {
      if (!fed.has(this)) {
        fed.add(this);
        roster.merge_crl_evidence(JSON.stringify([{ issuer: fx.hostId, crl }]));
      }
      return realFeed.call(this, bytes, now, elapsed, roster);
    };
    assert.equal(fx.client.getPeer(fx.hostId) !== null, true);
    const before = fx.persist.log.length;
    const session = await fx.connect();
    assert.equal(session.isEstablished(), true);
    assert.equal(fx.persist.log.length, before + 1);
    assert.equal(fx.persist.log.at(-1).crls[fx.hostId].seq, crl.seq);
    assert.equal(JSON.parse(fx.client.exportRosterJson()).crls[fx.hostId].seq, crl.seq);
    await session.close(1000, "done");
  } finally {
    WasmSessionClient.prototype.feed_bytes = realFeed;
    fx.close();
  }
});

test("live: route_seq is set before start, and a recovery URI with foreign keys fails host_key_unverified on both paths", async () => {
  await ensureWasm();
  const { WasmSessionClient } = await import(PKG);
  const fx = await livePair("seq-host");
  const { relay, fields } = fx.host;
  const realSeq = WasmSessionClient.prototype.with_route_seq;
  const realStart = WasmSessionClient.prototype.start;
  const calls = [];
  try {
    WasmSessionClient.prototype.with_route_seq = function (seq) {
      calls.push(`route_seq:${seq}`);
      return realSeq.call(this, seq);
    };
    WasmSessionClient.prototype.start = function () {
      calls.push("start");
      return realStart.call(this);
    };
    // Route metadata from a URI sends `route_seq` 0, fixed on the
    // candidate machine before `start()` and so before `msg3`.
    const session = await fx.connect();
    assert.deepEqual(calls, ["route_seq:0", "start"]);
    await session.close(1000, "done");
    await fx.host.peer.call({ op: "recv", timeout_ms: 2000 }).catch(() => {});

    // A recovery URI that names the genuine host and its mailbox but carries another identity's
    // keys: the dial reaches the genuine host, whose keys pass the pin and the final check, so
    // only the route expectation the URI sets can reject it.
    const other = await identityInfo("seq-other-host");
    const foreign = buildUri({
      host: fx.hostId,
      code: "TND-ABCD-EFGH-JKLM",
      k: other.static_pub,
      sh: other.signing_pub_hash,
      id: fx.hostId,
      rp: fields.rp,
      ep: [relay.wsUrl],
    });
    for (const explicit of [{}, { relayUrl: relay.wsUrl, targetPub: fields.rp }]) {
      const err = await fx.connect({ recoveryUri: foreign, ...explicit }).catch((e) => e);
      assert.equal(err?.code, "host_key_unverified", err?.message ?? "connect succeeded");
      await assertHostSessionClosed(fx.host.peer);
    }
  } finally {
    WasmSessionClient.prototype.with_route_seq = realSeq;
    WasmSessionClient.prototype.start = realStart;
    fx.close();
  }
});

test("live: msg3 writes and group hooks run outside the roster lock", async () => {
  await ensureWasm();
  const { WasmSessionClient } = await import(PKG);
  const anchor = await identityInfo("outside-anchor");
  let groupGate = null;
  const fx = await livePair("outside-host", {
    onPersistGroupBook: async () => {
      if (groupGate) {
        await groupGate.promise;
      }
    },
  });
  const { relay, fields, peer } = fx.host;
  const realSend = RelayStream.prototype.send;
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  const realRendezvous = WasmSessionClient.prototype.apply_group_rendezvous;
  const gated = () => {
    let release;
    const promise = new Promise((r) => {
      release = r;
    });
    let entered;
    const reached = new Promise((r) => {
      entered = r;
    });
    return { promise, release, reached, entered };
  };
  try {
    // An explicit connect feeds the client roster under the lock; the first write after that
    // feed (msg3) is held open while an unrelated roster mutation must still complete.
    let fed = false;
    let held = false;
    const msg3Gate = gated();
    WasmSessionClient.prototype.feed_bytes = function (...args) {
      fed = true;
      return realFeed.apply(this, args);
    };
    RelayStream.prototype.send = async function (bytes) {
      if (fed && !held) {
        held = true;
        msg3Gate.entered();
        await msg3Gate.promise;
      }
      return realSend.call(this, bytes);
    };
    const connecting = fx.connect({ relayUrl: relay.wsUrl, targetPub: fields.rp });
    await msg3Gate.reached;
    await within(
      fx.client.addTrustAnchor("outside-1", anchor.signing_pub),
      1000,
      "a roster mutation while msg3 is written"
    );
    msg3Gate.release();
    const session = await connecting;
    RelayStream.prototype.send = realSend;

    // A group rendezvous event runs the group hook after the feed section released: a roster
    // mutation completes while the hook's group persist is held open.
    WasmSessionClient.prototype.feed_bytes = function (...args) {
      const res = JSON.parse(realFeed.apply(this, args));
      res.events = [
        ...(res.events ?? []),
        { event: "group_rendezvous_unverified", group_id: "grp_outside", seq: 1 },
      ];
      return JSON.stringify(res);
    };
    WasmSessionClient.prototype.apply_group_rendezvous = function () {
      groupGate.entered();
      return JSON.stringify({ applied: [{ group_id: "grp_outside", seq: 1 }], rejected: [] });
    };
    groupGate = gated();
    await peer.call({ op: "send", data_utf8: "group" });
    const polled = session.pollEvent(5000);
    await groupGate.reached;
    await within(
      fx.client.revokeTrustAnchor("outside-1"),
      1000,
      "a roster mutation while the group hook runs"
    );
    groupGate.release();
    const ev = await polled;
    assert.equal(ev.status, "event");
    WasmSessionClient.prototype.feed_bytes = realFeed;
    WasmSessionClient.prototype.apply_group_rendezvous = realRendezvous;
    await session.close(1000, "done");
  } finally {
    groupGate?.release();
    RelayStream.prototype.send = realSend;
    WasmSessionClient.prototype.feed_bytes = realFeed;
    WasmSessionClient.prototype.apply_group_rendezvous = realRendezvous;
    fx.close();
  }
});

test("live: a connect that changes nothing persists nothing, and a recovery-route persist failure rolls back", async () => {
  await ensureWasm();
  const fx = await livePair("noop-host");
  const { relay, fields, seedB64, peer } = fx.host;
  try {
    // A transient storage error cannot lock the client through a no-op connect.
    const before = fx.persist.log.length;
    fx.persist.fail = true;
    const session = await fx.connect();
    assert.equal(session.isEstablished(), true);
    await session.close(1000, "done");
    await peer.call({ op: "recv", timeout_ms: 2000 }).catch(() => {});
    fx.persist.fail = false;
    await fx.client.setPeerRoutes(fx.hostId, []);
    assert.equal(fx.persist.log.length, before + 1);

    // Recovery routes are a route-only change: the failed persist rolls them back.
    const newRelay = "wss://moved.example.test/v1/relay";
    const moved = buildUri({ ...fields, ep: [relay.wsUrl, newRelay], rq: 9, seedB64 });
    fx.persist.fail = true;
    await assert.rejects(
      () => fx.connect({ recoveryUri: moved }),
      /failed to persist recovery routes: disk full/
    );
    await assertHostSessionClosed(peer);
    fx.persist.fail = false;
    const view = fx.client.getPeer(fx.hostId);
    assert.equal(view.route_meta.seq, 3);
    assert.equal(
      view.routes.some((r) => r.hint === newRelay),
      false
    );
    await fx.client.setPeerRoutes(fx.hostId, []);
  } finally {
    fx.close();
  }
});

test("live: a session rolls back a route set whose persist fails, and locks the client when evidence cannot be persisted", async () => {
  await ensureWasm();
  const { WasmRoster, WasmSessionClient } = await import(PKG);
  const fx = await livePair("session-persist-host");
  const { peer } = fx.host;
  const announced = "wss://announced.example.test/v1/relay";
  const realTake = WasmSessionClient.prototype.take_route_sets;
  const realApply = WasmRoster.prototype.apply_route_announcement;
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  try {
    const session = await fx.connect();
    let pending = 1;
    WasmSessionClient.prototype.take_route_sets = function () {
      realTake.call(this);
      if (pending > 0) {
        pending -= 1;
        return JSON.stringify(["AA"]);
      }
      return "[]";
    };
    // Stands in for a verified route set: a real route change in the client roster.
    WasmRoster.prototype.apply_route_announcement = function (peerId) {
      this.set_routes(peerId, JSON.stringify([announced]));
      return JSON.stringify({ outcome: "applied", added: [announced], removed: [] });
    };
    fx.persist.fail = true;
    await peer.call({ op: "send", data_utf8: "routes" });
    assert.equal((await session.pollEvent(5000)).status, "event");
    assert.deepEqual(session.lastRouteSet, { outcome: "ignored", reason: "persist_failed" });
    assert.equal(
      fx.client.peerRoutes(fx.hostId).routes.some((r) => r.hint === announced),
      false
    );
    fx.persist.fail = false;
    assert.equal(session.isEstablished(), true);
    await session.sendData("still-up");
    assert.equal((await peer.call({ op: "recv", timeout_ms: 2000 })).data_utf8, "still-up");
    await fx.client.setPeerRoutes(fx.hostId, []);

    // Revocation evidence that cannot be persisted fails the session and locks the client.
    WasmSessionClient.prototype.feed_bytes = function (...args) {
      const res = JSON.parse(realFeed.apply(this, args));
      res.events = [
        ...(res.events ?? []),
        { event: "revocation_updated", issuer: fx.hostId, seq: 1 },
      ];
      return JSON.stringify(res);
    };
    fx.persist.fail = true;
    await peer.call({ op: "send", data_utf8: "revocation" });
    await assert.rejects(
      () => session.pollEvent(5000),
      /failed to persist revocation update: disk full/
    );
    fx.persist.fail = false;
    await assert.rejects(
      () => fx.client.setPeerRoutes(fx.hostId, []),
      /client locked after roster persistence failure/
    );
  } finally {
    WasmSessionClient.prototype.take_route_sets = realTake;
    WasmRoster.prototype.apply_route_announcement = realApply;
    WasmSessionClient.prototype.feed_bytes = realFeed;
    fx.close();
  }
});

test("live: a client lock fails and closes every open session and gates group calls", async () => {
  await ensureWasm();
  const { WasmSessionClient } = await import(PKG);
  const fx = await livePair("lock-all-a");
  const sibling = await pairLiveHost(fx.client, "lock-all-b");
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  const locked = /client locked after roster persistence failure: disk full/;
  const sessionLocked = /session locked after roster persistence failure: disk full/;
  try {
    const sessionB = await sibling.connect();
    const sessionA = await fx.connect();
    assert.equal(sessionB.authorize("fs.read"), true);

    // Revocation evidence on session A that cannot be persisted locks the client.
    WasmSessionClient.prototype.feed_bytes = function (...args) {
      const res = JSON.parse(realFeed.apply(this, args));
      res.events = [
        ...(res.events ?? []),
        { event: "revocation_updated", issuer: fx.hostId, seq: 1 },
      ];
      return JSON.stringify(res);
    };
    fx.persist.fail = true;
    await fx.host.peer.call({ op: "send", data_utf8: "revocation" });
    await assert.rejects(() => sessionA.pollEvent(5000), /failed to persist revocation update/);
    WasmSessionClient.prototype.feed_bytes = realFeed;
    fx.persist.fail = false;

    // The sibling session authorized against the same unpersisted roster: it fails and closes.
    assert.equal(sessionB.isClosed(), true);
    assert.throws(() => sessionB.authorize("fs.read"), sessionLocked);
    assert.throws(() => sessionB.sendData("late"), sessionLocked);
    assert.throws(() => sessionB.rekey(), sessionLocked);
    assert.throws(() => sessionB.ping(), sessionLocked);
    assert.throws(() => sessionB.pollEvent(100), sessionLocked);
    await assertHostSessionClosed(sibling.host.peer);

    assert.throws(
      () => fx.client.groupAuthorizePeer("grp_locked", sibling.hostId, "fs.read"),
      locked
    );
    assert.throws(() => fx.client.openGroup("grp_locked"), locked);
    await assert.rejects(
      () => fx.client.ingestGroupManifest("{}", { peerDeviceId: sibling.hostId }),
      locked
    );
    await assert.rejects(() => sibling.connect({}, { hostAccepts: false }), locked);
  } finally {
    WasmSessionClient.prototype.feed_bytes = realFeed;
    sibling.host.close();
    fx.close();
  }
});

test("live: a session error that changed nothing persists nothing and never locks the client", async () => {
  await ensureWasm();
  const { WasmSessionClient } = await import(PKG);
  const fx = await livePair("unchanged-host");
  const { peer } = fx.host;
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  const realTick = WasmSessionClient.prototype.tick;
  try {
    const session = await fx.connect();
    const persisted = fx.persist.log.length;
    fx.persist.fail = true;
    WasmSessionClient.prototype.tick = function () {
      throw Object.assign(new Error("tick failed"), { code: "protocol_error" });
    };
    await assert.rejects(() => session.tick(), (err) => err.code === "protocol_error");
    WasmSessionClient.prototype.tick = realTick;

    WasmSessionClient.prototype.feed_bytes = function () {
      throw Object.assign(new Error("bad frame"), { code: "protocol_error" });
    };
    await peer.call({ op: "send", data_utf8: "bad" });
    await assert.rejects(() => session.pollEvent(5000), (err) => err.code === "protocol_error");
    WasmSessionClient.prototype.feed_bytes = realFeed;
    fx.persist.fail = false;

    assert.equal(fx.persist.log.length, persisted);
    await fx.client.setPeerRoutes(fx.hostId, []);
    assert.equal(fx.persist.log.length, persisted + 1);
    await session.close(1000, "done");
  } finally {
    WasmSessionClient.prototype.feed_bytes = realFeed;
    WasmSessionClient.prototype.tick = realTick;
    fx.close();
  }
});

test("live: an explicit handshake persists evidence from a feed that neither fails nor establishes", async () => {
  await ensureWasm();
  const { WasmSessionClient } = await import(PKG);
  const anchor = await identityInfo("unestablished-anchor");
  const fx = await livePair("unestablished-host");
  const { relay, fields } = fx.host;
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  try {
    // Stands in for a frame whose evidence (for example a CRL) lands with a close: the roster
    // changes, and the session neither establishes nor fails on this feed.
    WasmSessionClient.prototype.feed_bytes = function (bytes, now, elapsed, roster) {
      const res = JSON.parse(realFeed.call(this, bytes, now, elapsed, roster));
      roster.add_trust_anchor("unestablished", anchor.signing_pub);
      return JSON.stringify({ ...res, established: false, write_b64: null });
    };
    const persisted = fx.persist.log.length;
    await assert.rejects(() =>
      fx.connect({ relayUrl: relay.wsUrl, targetPub: fields.rp, timeoutMs: 1500 })
    );
    const saved = fx.persist.log.slice(persisted);
    assert.equal(saved.length, 1);
    assert.ok(Object.keys(saved[0].trust_anchors ?? {}).includes("unestablished"));
  } finally {
    WasmSessionClient.prototype.feed_bytes = realFeed;
    fx.close();
  }
});

test("live: Happy Eyeballs connect wins in <1500 ms when candidate 0 stalls and closes the loser", async () => {
  await ensureWasm();
  const fx = await livePair("he-connect-host");
  const { relay } = fx.host;
  const stalledUrl = "wss://192.0.2.1/v1/relay";
  const stalledSockets = [];
  const OriginalWebSocket = globalThis.WebSocket;

  class StalledOrRealWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url, protocols) {
      super();
      if (String(url).includes("192.0.2.1")) {
        this.url = url;
        this.readyState = StalledOrRealWebSocket.CONNECTING;
        this.closedByCaller = false;
        stalledSockets.push(this);
        return;
      }
      const real = protocols ? new OriginalWebSocket(url, protocols) : new OriginalWebSocket(url);
      return real;
    }
    send() {}
    close() {
      this.closedByCaller = true;
      if (this.readyState === StalledOrRealWebSocket.CLOSED) return;
      this.readyState = StalledOrRealWebSocket.CLOSED;
      setTimeout(() => this.dispatchEvent(new Event("close")), 0);
    }
  }
  globalThis.WebSocket = StalledOrRealWebSocket;
  try {
    await fx.client.clearPeerRoutes(fx.hostId, "signed");
    await fx.client.setPeerRoutes(fx.hostId, [stalledUrl, relay.wsUrl]);
    const t0 = performance.now();
    const session = await fx.connect({ timeoutMs: 8000 });
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 1500, `expected <1500 ms Happy Eyeballs win, got ${elapsedMs} ms`);
    assert.equal(session.isEstablished(), true);
    assert.equal(session.route.endpoint, relay.wsUrl);
    assert.equal(stalledSockets.length, 1);
    assert.equal(stalledSockets[0].closedByCaller, true);
    assert.equal(stalledSockets[0].readyState, StalledOrRealWebSocket.CLOSED);
    await session.close(1000, "done");
  } finally {
    globalThis.WebSocket = OriginalWebSocket;
    fx.close();
  }
});

test("live: Wire v1 pair uses Happy Eyeballs (<1500 ms) and commits only once when two routes race", async () => {
  await ensureWasm();
  const { WasmPairInitiator } = await import(PKG);
  const host = await liveHost("he-pair-host");
  const { relay, peer, fields, seedB64 } = host;
  const stalledUrl = "wss://192.0.2.2/v1/relay";
  const stalledSockets = [];
  const OriginalWebSocket = globalThis.WebSocket;
  class StalledOrRealWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url, protocols) {
      super();
      if (String(url).includes("192.0.2.2")) {
        this.url = url;
        this.readyState = StalledOrRealWebSocket.CONNECTING;
        this.closedByCaller = false;
        stalledSockets.push(this);
        return;
      }
      return protocols ? new OriginalWebSocket(url, protocols) : new OriginalWebSocket(url);
    }
    send() {}
    close() {
      this.closedByCaller = true;
      if (this.readyState === StalledOrRealWebSocket.CLOSED) return;
      this.readyState = StalledOrRealWebSocket.CLOSED;
      setTimeout(() => this.dispatchEvent(new Event("close")), 0);
    }
  }
  globalThis.WebSocket = StalledOrRealWebSocket;
  const realCommit = WasmPairInitiator.prototype.commit_claim;
  let commitCount = 0;
  WasmPairInitiator.prototype.commit_claim = function (...args) {
    commitCount += 1;
    return realCommit.apply(this, args);
  };
  let persists = 0;
  const client = await TendrilWebClient.create({
    hostId: "he-pair-client",
    onPersistRoster: async () => {
      persists += 1;
    },
  });
  try {
    // 1. Stalled primary route + live relay route wins in <1500 ms and aborts loser.
    const peerPair = peer.call({ op: "pair" });
    const t0 = performance.now();
    const paired = await client.pair({
      pairingUri: buildUri({ ...fields, ep: [stalledUrl, relay.wsUrl], rq: 3, seedB64 }),
      timeoutMs: 8000,
    });
    const elapsedMs = performance.now() - t0;
    await peerPair;
    assert.ok(elapsedMs < 1500, `expected <1500 ms Happy Eyeballs pair, got ${elapsedMs} ms`);
    assert.equal(paired.route.endpoint, relay.wsUrl);
    assert.equal(commitCount, 1);
    assert.equal(persists, 1);
    assert.equal(stalledSockets.length, 1);
    assert.equal(stalledSockets[0].closedByCaller, true);

    // 2. Two live-capable routes racing: second route reaching msg2 does not call commit_claim.
    const host2 = await liveHost("he-pair-race-host");
    const client2 = await TendrilWebClient.create({ hostId: "he-pair-race-client" });
    commitCount = 0;
    try {
      const code2 = (await host2.peer.call({ op: "issue_code", kind: "remote" })).code;
      const relay2 = await (await import("./live_peer.mjs")).spawnRelay();
      await host2.peer.call({
        op: "serve_relay",
        relay_url: relay2.wsUrl,
        expected_host: "127.0.0.1",
      });
      try {
        const peerPair2 = host2.peer.call({ op: "pair" });
        const paired2 = await client2.pair({
          pairingUri: buildUri({
            ...host2.fields,
            code: code2,
            ep: [host2.relay.wsUrl, relay2.wsUrl],
            rq: 4,
            seedB64: host2.seedB64,
          }),
          timeoutMs: 8000,
        });
        await peerPair2;
        assert.equal(commitCount, 1);
        assert.equal(paired2.host_confirmed, true);
      } finally {
        relay2.child.kill();
      }
    } finally {
      client2.free();
      host2.close();
    }
  } finally {
    WasmPairInitiator.prototype.commit_claim = realCommit;
    globalThis.WebSocket = OriginalWebSocket;
    client.free();
    host.close();
  }
});

test("pairV2 stays strictly sequential and does not launch candidate 1 while candidate 0 stalls", async () => {
  await ensureWasm();
  const host = await identityInfo("seq-pairv2-host");
  const ws = installStalledWebSocket();
  const client = await TendrilWebClient.create({ hostId: "seq-pairv2-client" });
  try {
    const uri = buildUri({
      code: "TND-ABCD-EFGH-JKLM",
      k: host.static_pub,
      sh: host.signing_pub_hash,
      rp: host.relay_pub,
      ep: ["wss://stall-a.example/v1/relay", "wss://stall-b.example/v1/relay"],
    });
    const pairing = client.pairV2({ pairingUri: uri, timeoutMs: 2000 });
    await waitFor(() => ws.sockets.length === 1, "first pairV2 socket");
    await delay(400);
    assert.equal(ws.sockets.length, 1, "pairV2 must not dial second candidate concurrently");
    ws.sockets[0].fail();
    await waitFor(() => ws.sockets.length === 2, "second pairV2 socket after first fails");
    ws.sockets[1].fail();
    await assert.rejects(pairing, (err) => err.failures.length === 2);
  } finally {
    ws.restore();
    client.free();
  }
});

test("planner exhaustion populates err.failures on single-route and multi-route timeouts (including fractional timeoutMs)", async () => {
  await ensureWasm();
  const host = await identityInfo("exhaust-failures-host");
  const ws = installStalledWebSocket();
  const client = await clientWith(host);
  try {
    await client.setPeerRoutes(host.host_id, ["wss://192.0.2.10/v1/relay"]);
    await assert.rejects(
      () => client.connect({ targetHostId: host.host_id, timeoutMs: 300.5 }),
      (err) =>
        err.committed === false &&
        Array.isArray(err.failures) &&
        err.failures.length === 1 &&
        err.failures[0].hint === "wss://192.0.2.10/v1/relay" &&
        /timed out/i.test(err.failures[0].error)
    );

    await client.setPeerRoutes(host.host_id, [
      "wss://192.0.2.11/v1/relay",
      "wss://192.0.2.12/v1/relay",
    ]);
    await assert.rejects(
      () => client.connect({ targetHostId: host.host_id, timeoutMs: 450 }),
      (err) =>
        err.committed === false &&
        Array.isArray(err.failures) &&
        err.failures.length === 2 &&
        err.failures.every((f) => /timed out/i.test(f.error))
    );
  } finally {
    ws.restore();
    client.free();
  }
});

test("aborted handshake loser never leaks spurious stream-closed failure onto winning session.failures", async () => {
  await ensureWasm();
  const fx = await livePair("loser-abort-host");
  const { relay } = fx.host;
  const OriginalWebSocket = globalThis.WebSocket;
  class SlowHandshakeOrRealWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url, protocols) {
      super();
      if (String(url).includes("192.0.2.20")) {
        this.url = url;
        this.readyState = SlowHandshakeOrRealWebSocket.CONNECTING;
        this.binaryType = "blob";
        this.closedByCaller = false;
        setTimeout(() => {
          if (this.readyState !== SlowHandshakeOrRealWebSocket.CONNECTING) return;
          this.readyState = SlowHandshakeOrRealWebSocket.OPEN;
          this.dispatchEvent(new Event("open"));
          const msg = new Event("message");
          msg.data = JSON.stringify({
            op: "challenge",
            host: "192.0.2.20",
            nonce: Buffer.alloc(32, 1).toString("base64url"),
            auth_required: [],
          });
          this.dispatchEvent(msg);
        }, 10);
        return;
      }
      return protocols ? new OriginalWebSocket(url, protocols) : new OriginalWebSocket(url);
    }
    send(data) {
      if (typeof data === "string") {
        const parsed = JSON.parse(data);
        setTimeout(() => {
          if (this.readyState !== SlowHandshakeOrRealWebSocket.OPEN) return;
          const msg = new Event("message");
          msg.data = JSON.stringify({ op: "ready", conn_id: parsed.conn_id });
          this.dispatchEvent(msg);
        }, 10);
      }
    }
    close() {
      this.closedByCaller = true;
      if (this.readyState === SlowHandshakeOrRealWebSocket.CLOSED) return;
      this.readyState = SlowHandshakeOrRealWebSocket.CLOSED;
      setTimeout(() => this.dispatchEvent(new Event("close")), 0);
    }
  }
  globalThis.WebSocket = SlowHandshakeOrRealWebSocket;
  try {
    await fx.client.clearPeerRoutes(fx.hostId, "signed");
    await fx.client.setPeerRoutes(fx.hostId, ["wss://192.0.2.20/v1/relay", relay.wsUrl]);
    const session = await fx.connect({ timeoutMs: 8000 });
    assert.equal(session.isEstablished(), true);
    assert.equal(session.route.endpoint, relay.wsUrl);
    assert.deepEqual(session.failures, []);
    await session.close(1000, "done");
  } finally {
    globalThis.WebSocket = OriginalWebSocket;
    fx.close();
  }
});

test("lowPower option, LKG route affinity, and app-data idleTimeoutMs", async () => {
  await ensureWasm();
  const fx = await livePair("web-low-power-host");
  const { relay } = fx.host;
  const deadUrl = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
  const OriginalWebSocket = globalThis.WebSocket;
  const dialedUrls = [];
  let failDeadImmediately = true;

  class TrackingWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url, protocols) {
      super();
      dialedUrls.push(String(url));
      if (String(url) === deadUrl && !failDeadImmediately) {
        this.url = url;
        this.readyState = TrackingWebSocket.CONNECTING;
        setTimeout(() => {
          if (this.readyState !== TrackingWebSocket.CONNECTING) return;
          this.readyState = TrackingWebSocket.CLOSED;
          this.dispatchEvent(new Event("error"));
          this.dispatchEvent(new Event("close"));
        }, 120);
        return;
      }
      return protocols ? new OriginalWebSocket(url, protocols) : new OriginalWebSocket(url);
    }
    send() {}
    close() {
      if (this.readyState === TrackingWebSocket.CLOSED) return;
      this.readyState = TrackingWebSocket.CLOSED;
      setTimeout(() => this.dispatchEvent(new Event("close")), 0);
    }
  }

  globalThis.WebSocket = TrackingWebSocket;
  try {
    for (const bad of [0, -10, Number.NaN, "500", 2_147_483_648]) {
      await assert.rejects(
        () => fx.client.connect({ targetHostId: fx.hostId, grantJson: fx.grantJson, idleTimeoutMs: bad }),
        RangeError
      );
    }
    for (const badMax of [-1, 1.5]) {
      await assert.rejects(
        () => fx.client.connect({ targetHostId: fx.hostId, grantJson: fx.grantJson, maxInFlight: badMax }),
        RangeError
      );
    }

    await fx.client.clearPeerRoutes(fx.hostId, "signed");
    await fx.client.setPeerRoutes(fx.hostId, [deadUrl, relay.wsUrl]);

    const first = await fx.connect({
      allowInsecureWs: true,
      lowPower: true,
      maxInFlight: 1,
      timeoutMs: 8000,
    });
    assert.equal(first.route.endpoint, relay.wsUrl);
    await first.close(1000, "first_done");

    dialedUrls.length = 0;
    failDeadImmediately = false;
    const idleTimeoutMs = 1000;
    // Start host accept in parallel so host-side roster fsync does not consume
    // the client idleTimeoutMs budget after client.connect() resolves.
    const acceptedSecond = fx.host.peer.call({ op: "connect" });
    acceptedSecond.catch(() => {});
    try {
      const second = await fx.client.connect({
        targetHostId: fx.hostId,
        grantJson: fx.grantJson,
        allowInsecureWs: true,
        lowPower: true,
        maxInFlight: 1,
        idleTimeoutMs,
        timeoutMs: 8000,
      });
      assert.equal(dialedUrls[0], relay.wsUrl, "LKG route must be dialed first");
      await delay(550);
      assert.equal(second.isClosed(), false);
      await second.sendData("reset-idle-timer");
      await delay(550);
      assert.equal(second.isClosed(), false, "app-data sendData resets idle timer");
      await waitFor(() => second.isClosed(), "idle session to close after idleTimeoutMs", 3000);
      await acceptedSecond;
    } finally {
      await acceptedSecond.catch(() => {});
    }

    await fx.client.setPeerRoutes(fx.hostId, [deadUrl, relay.wsUrl]);
    dialedUrls.length = 0;
    const third = await fx.connect({
      allowInsecureWs: true,
      lowPower: true,
      maxInFlight: 1,
      timeoutMs: 8000,
    });
    assert.equal(dialedUrls[0], deadUrl, "setPeerRoutes clears LKG affinity");
    await third.close(1000, "third_done");
  } finally {
    globalThis.WebSocket = OriginalWebSocket;
    fx.close();
  }
});

for (const wire of [1, 2]) {
  test(`live w${wire}: revoking the peer ends its open session at once and leaves another session alone`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`end-host-${wire}`, `keep-host-${wire}`]);
    const [hostEnd, hostKeep] = fx.hosts;
    try {
      await fx.client.addTrustAnchor("end-anchor", hostEnd.hostInfo.signing_pub);
      const ending = await hostEnd.connect(fx.client);
      const keeping = await hostKeep.connect(fx.client);
      await drainInitial(ending);
      await drainInitial(keeping);

      const waitingEnd = ending.pollEvent(5000);
      const waitingKeep = keeping.pollEvent(5000);
      await fx.client.revokeTrustAnchor("end-anchor");
      assert.equal(ending.isClosed(), true);
      await assert.rejects(() => waitingEnd, (err) => err.code === "peer_revoked");
      await assert.rejects(async () => ending.pollEvent(50), (err) => err.code === "peer_revoked");
      await assert.rejects(
        async () => ending.sendData("after-revoke"),
        (err) => err.code === "peer_revoked"
      );
      await assert.rejects(async () => ending.tick(), (err) => err.code === "peer_revoked");

      // The honest session carries on, including its already waiting poll and its order.
      assert.equal(keeping.isClosed(), false);
      await hostKeep.peer.call({ op: "send", data_utf8: "keep-1" });
      const first = await waitingKeep;
      assert.equal(first.status, "event");
      assert.equal(first.event, "data");
      assert.equal(Buffer.from(first.data_b64, "base64url").toString(), "keep-1");
      await hostKeep.peer.call({ op: "send", data_utf8: "keep-2" });
      const second = await keeping.pollEvent(2000);
      assert.equal(second.event, "data");
      assert.equal(Buffer.from(second.data_b64, "base64url").toString(), "keep-2");
      await keeping.sendData("from-keep");
      const got = await hostKeep.peer.call({ op: "recv", timeout_ms: 2000 });
      assert.equal(got.data_utf8, "from-keep");
    } finally {
      fx.close();
    }
  });

  test(`live w${wire}: forgetting a host ends its open session at once with peer_not_found`, async () => {
    await ensureWasm();
    const forgetId = `forget-host-${wire}`;
    const keepId = `keep-after-forget-${wire}`;
    const fx = await manualClient(wire, [forgetId, keepId]);
    const [hostForget, hostKeep] = fx.hosts;
    try {
      const ending = await hostForget.connect(fx.client);
      const keeping = await hostKeep.connect(fx.client);
      await drainInitial(ending);
      await drainInitial(keeping);

      const waitingEnd = ending.pollEvent(5000);
      const waitingKeep = keeping.pollEvent(5000);
      await fx.client.forgetHost(forgetId);
      assert.equal(fx.client.getPeer(forgetId), null);
      assert.equal(ending.isClosed(), true);
      await assert.rejects(() => waitingEnd, (err) => err.code === "peer_not_found");
      await assert.rejects(async () => ending.pollEvent(50), (err) => err.code === "peer_not_found");
      await assert.rejects(
        async () => ending.sendData("after-forget"),
        (err) => err.code === "peer_not_found"
      );
      await assert.rejects(async () => ending.tick(), (err) => err.code === "peer_not_found");

      assert.equal(keeping.isClosed(), false);
      await hostKeep.peer.call({ op: "send", data_utf8: "still-open" });
      const first = await waitingKeep;
      assert.equal(first.status, "event");
      assert.equal(first.event, "data");
      assert.equal(Buffer.from(first.data_b64, "base64url").toString(), "still-open");
      await keeping.sendData("from-kept");
      const got = await hostKeep.peer.call({ op: "recv", timeout_ms: 2000 });
      assert.equal(got.data_utf8, "from-kept");
    } finally {
      fx.close();
    }
  });

  test(`live w${wire}: queued session messages do not surface after a revoke`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const fx = await manualClient(wire, [`queue-host-${wire}`]);
    const [host] = fx.hosts;
    const realFeed = WasmSessionClient.prototype.feed_bytes;
    const realV2Feed = WasmV2SessionInitiator.prototype.feed_bytes;
    const realDrain = WasmV2SessionInitiator.prototype.drain_events_json;
    const queued = { event: "data", data_b64: Buffer.from("queued").toString("base64url") };
    let injected = false;
    const injectFeed = (real) =>
      function (...args) {
        const res = JSON.parse(real.apply(this, args));
        if (!injected) {
          injected = true;
          res.events = [...(res.events ?? []), queued];
        }
        return JSON.stringify(res);
      };
    try {
      await fx.client.addTrustAnchor("queue-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      WasmSessionClient.prototype.feed_bytes = injectFeed(realFeed);
      WasmV2SessionInitiator.prototype.feed_bytes = injectFeed(realV2Feed);
      WasmV2SessionInitiator.prototype.drain_events_json = function () {
        const events = JSON.parse(realDrain.call(this));
        if (injected) {
          injected = false;
          events.push(queued);
        }
        return JSON.stringify(events);
      };
      await host.peer.call({ op: "send", data_utf8: "was-waiting" });
      const first = await session.pollEvent(2000);
      assert.equal(first.event, "data");
      assert.equal(Buffer.from(first.data_b64, "base64url").toString(), "was-waiting");
      await fx.client.revokeTrustAnchor("queue-anchor");
      await assert.rejects(
        async () => session.pollEvent(100),
        (err) => err.code === "peer_revoked"
      );
      await assert.rejects(
        async () => session.pollEvent(100),
        (err) => err.code === "peer_revoked"
      );
    } finally {
      WasmSessionClient.prototype.feed_bytes = realFeed;
      WasmV2SessionInitiator.prototype.feed_bytes = realV2Feed;
      WasmV2SessionInitiator.prototype.drain_events_json = realDrain;
      fx.close();
    }
  });

  test(`live w${wire}: a failed roster save leaves active sessions open`, async () => {
    await ensureWasm();
    let failPersist = false;
    const fx = await manualClient(wire, [`save-host-${wire}`, `other-host-${wire}`], {
      onPersistRoster: async () => {
        if (failPersist) throw new Error("disk full");
      },
    });
    const [host, other] = fx.hosts;
    try {
      await fx.client.addTrustAnchor("save-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      const sibling = await other.connect(fx.client);
      await drainInitial(session);
      await drainInitial(sibling);
      failPersist = true;
      await assert.rejects(() => fx.client.revokeTrustAnchor("save-anchor"), /disk full/);
      assert.equal(session.isClosed(), false);
      assert.equal(
        JSON.parse(fx.client.exportRosterJson()).trust_anchors["save-anchor"].state,
        "active"
      );
      await host.peer.call({ op: "send", data_utf8: "still-open" });
      const ev = await session.pollEvent(2000);
      assert.equal(ev.event, "data");
      assert.equal(Buffer.from(ev.data_b64, "base64url").toString(), "still-open");
      failPersist = false;
      await fx.client.revokeTrustAnchor("save-anchor");
      assert.equal(session.isClosed(), true);
      assert.equal(sibling.isClosed(), false);
    } finally {
      fx.close();
    }
  });

  test(`live w${wire}: a hanging send does not hold up the revoke or other sessions`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`hang-host-${wire}`, `live-host-${wire}`]);
    const [hangingHost, liveHostPeer] = fx.hosts;
    try {
      await fx.client.addTrustAnchor("hang-anchor", hangingHost.hostInfo.signing_pub);
      const hangingSession = await hangingHost.connect(fx.client);
      const liveSession = await liveHostPeer.connect(fx.client);
      await drainInitial(hangingSession);
      await drainInitial(liveSession);

      const realSend = RelayStream.prototype.send;
      let enteredResolve;
      const entered = new Promise((r) => {
        enteredResolve = r;
      });
      let releaseGate;
      const gate = new Promise((r) => {
        releaseGate = r;
      });
      let calls = 0;
      RelayStream.prototype.send = function (bytes) {
        calls += 1;
        if (calls === 1) {
          enteredResolve();
          return gate;
        }
        return realSend.call(this, bytes);
      };
      const hangingSend = hangingSession.sendData("blocked");
      hangingSend.catch(() => {});
      try {
        await entered;
        const revoke = fx.client.revokeTrustAnchor("hang-anchor");
        const outcome = await Promise.race([
          revoke.then(() => "resolved"),
          delay(1000).then(() => "timeout"),
        ]);
        assert.equal(outcome, "resolved");
        assert.equal(hangingSession.isClosed(), true);
        await liveHostPeer.peer.call({ op: "send", data_utf8: "other-lives" });
        const ev = await liveSession.pollEvent(2000);
        assert.equal(ev.event, "data");
        assert.equal(Buffer.from(ev.data_b64, "base64url").toString(), "other-lives");
      } finally {
        releaseGate();
        RelayStream.prototype.send = realSend;
      }
    } finally {
      fx.close();
    }
  });

  test(`live w${wire}: app close racing a revoke settles cleanly`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`race-close-host-${wire}`]);
    const [host] = fx.hosts;
    try {
      await fx.client.addTrustAnchor("race-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      const [revoked, closed] = await Promise.allSettled([
        fx.client.revokeTrustAnchor("race-anchor"),
        session.close(1000, "app-close"),
      ]);
      assert.equal(revoked.status, "fulfilled");
      assert.equal(closed.status, "fulfilled");
      assert.equal(session.isClosed(), true);
      await session.close(1000, "again");
      fx.client.free();
    } finally {
      fx.close();
    }
  });
}


for (const wire of [1, 2]) {
  test(`live w${wire}: revoking a pending host claim sharing the peer keys ends its open session`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`pending-peer-${wire}`], {
      rosterMutate: (roster, hosts) => {
        const host = hosts[0];
        roster.pending_hosts = [
          {
            ...manualRosterEntry(wire, host.hostInfo.host_id, host.hostInfo, null),
            state: "pending",
          },
        ];
      },
    });
    const [host] = fx.hosts;
    try {
      const session = await host.connect(fx.client);
      await drainInitial(session);
      const waiting = session.pollEvent(5000);
      await fx.client.revokePendingHost(host.hostInfo.device_id);
      assert.equal(session.isClosed(), true);
      await assert.rejects(() => waiting, (err) => err.code === "peer_revoked");
      await assert.rejects(
        async () => session.sendData("after-pending-revoke"),
        (err) => err.code === "peer_revoked"
      );
      assert.equal(fx.client.pendingHosts().length, 0);
    } finally {
      fx.close();
    }
  });

  test(`live w${wire}: a revocation list learned on another session ends the affected session`, async () => {
    await ensureWasm();
    const vectors = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, "..", "..", "..", "spec", "vectors", "grants.json"), "utf8")
    );
    const issuerId = vectors.root_issuer_id;
    const issuerPub = Buffer.from(vectors.root_signing_pub_hex, "hex").toString("base64url");
    const crl = vectors.revocation_list;
    const fx = await manualClient(wire, ["dev_deadbeefcafebabe", `crl-other-${wire}`]);
    const [targetHost, otherHost] = fx.hosts;
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const realFeed = WasmSessionClient.prototype.feed_bytes;
    const realV2Feed = WasmV2SessionInitiator.prototype.feed_bytes;
    const realDrain = WasmV2SessionInitiator.prototype.drain_events_json;
    const revocationEvent = { event: "revocation_updated", issuer: issuerId, seq: crl.seq };
    let injected = false;
    let drained = false;
    const injectFeed = (real) =>
      function (...args) {
        const res = JSON.parse(real.apply(this, args));
        if (!injected) {
          injected = true;
          const applied = args[3].merge_crl_evidence(JSON.stringify([{ issuer: issuerId, crl }]));
          assert.equal(applied, 1);
          res.events = [...(res.events ?? []), revocationEvent];
        }
        return JSON.stringify(res);
      };
    try {
      await fx.client.addTrustAnchor(issuerId, issuerPub);
      const target = await targetHost.connect(fx.client);
      const other = await otherHost.connect(fx.client);
      await drainInitial(target);
      await drainInitial(other);
      const waitingTarget = target.pollEvent(5000);
      WasmSessionClient.prototype.feed_bytes = injectFeed(realFeed);
      WasmV2SessionInitiator.prototype.feed_bytes = injectFeed(realV2Feed);
      WasmV2SessionInitiator.prototype.drain_events_json = function () {
        const events = JSON.parse(realDrain.call(this));
        if (injected && !drained) {
          drained = true;
          events.push(revocationEvent);
        }
        return JSON.stringify(events);
      };
      await otherHost.peer.call({ op: "send", data_utf8: "trigger" });
      let trigger = await other.pollEvent(5000);
      for (let i = 0; i < 3 && trigger.event !== "data"; i += 1) {
        trigger = await other.pollEvent(5000);
      }
      assert.equal(trigger.status, "event");
      assert.equal(trigger.event, "data");
      assert.equal(target.isClosed(), true);
      await assert.rejects(() => waitingTarget, (err) => err.code === "peer_revoked");
      assert.equal(other.isClosed(), false);
      assert.equal(JSON.parse(fx.client.exportRosterJson()).entries[targetHost.hostInfo.host_id].state, "revoked");
      await assert.rejects(
        async () => target.sendData("after-crl"),
        (err) => err.code === "peer_revoked"
      );
      await otherHost.peer.call({ op: "send", data_utf8: "after-crl" });
      let after = await other.pollEvent(2000);
      for (let i = 0; i < 3 && after.event !== "data"; i += 1) {
        after = await other.pollEvent(2000);
      }
      assert.equal(after.event, "data");
      assert.equal(Buffer.from(after.data_b64, "base64url").toString(), "after-crl");
    } finally {
      WasmSessionClient.prototype.feed_bytes = realFeed;
      WasmV2SessionInitiator.prototype.feed_bytes = realV2Feed;
      WasmV2SessionInitiator.prototype.drain_events_json = realDrain;
      fx.close();
    }
  });
}


for (const wire of [1, 2]) {
  test(`live w${wire}: rotation fork evidence persisted on another session ends the affected session`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`fork-target-${wire}`, `fork-other-${wire}`]);
    const [targetHost, otherHost] = fx.hosts;
    const records = ["fork-a", "fork-b"].map(() => {
      const { dir } = cliOnCopy(targetHost.stateDir, ["rotate"]);
      try {
        return JSON.parse(fs.readFileSync(path.join(dir, "identity.json"), "utf8")).rotation_chain;
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const realFeed = WasmSessionClient.prototype.feed_bytes;
    const realV2Feed = WasmV2SessionInitiator.prototype.feed_bytes;
    let injected = false;
    const injectFeed = (real) =>
      function (...args) {
        const res = real.apply(this, args);
        if (!injected) {
          injected = true;
          const snapshot = args[3].pin_snapshot(targetHost.hostInfo.host_id);
          try {
            args[3].reconcile_rotation_evidence(
              targetHost.hostInfo.host_id,
              snapshot,
              JSON.stringify(records.flat())
            );
          } finally {
            snapshot.free();
          }
        }
        return res;
      };
    try {
      const target = await targetHost.connect(fx.client);
      const other = await otherHost.connect(fx.client);
      await drainInitial(target);
      await drainInitial(other);
      WasmSessionClient.prototype.feed_bytes = injectFeed(realFeed);
      WasmV2SessionInitiator.prototype.feed_bytes = injectFeed(realV2Feed);
      await otherHost.peer.call({ op: "send", data_utf8: "fork-evidence" });
      await assert.rejects(() => other.pollEvent(5000), (err) => err.code === "rotation_fork_detected");
      assert.equal(target.isClosed(), true);
      await assert.rejects(async () => target.pollEvent(100), (err) => err.code === "peer_revoked");
      assert.equal(other.isClosed(), false);
      await assert.rejects(
        async () => target.sendData("after-fork"),
        (err) => err.code === "peer_revoked"
      );
      await otherHost.peer.call({ op: "send", data_utf8: "other-still-open" });
      const textOf = (ev) => (ev?.event === "data" ? Buffer.from(ev.data_b64, "base64url").toString() : null);
      let after = await other.pollEvent(2000);
      for (let i = 0; i < 3 && textOf(after) !== "other-still-open"; i += 1) {
        after = await other.pollEvent(2000);
      }
      assert.equal(textOf(after), "other-still-open");
    } finally {
      WasmSessionClient.prototype.feed_bytes = realFeed;
      WasmV2SessionInitiator.prototype.feed_bytes = realV2Feed;
      fx.close();
    }
  });
}


for (const wire of [1, 2]) {
  test(`live w${wire}: a second client on the same saved roster keeps its open session after a revoke`, async () => {
    await ensureWasm();
    const shared = await identityBundle("shared-tab");
    const host = await manualLiveHost(wire, `shared-host-${wire}`, shared.info);
    let saved = JSON.stringify({
      entries: { [host.hostInfo.host_id]: host.rosterEntry },
      crls: {},
    });
    const makeClient = () =>
      TendrilWebClient.create({
        identityJson: shared.identityJson,
        rosterJson: saved,
        onPersistRoster: async (json) => {
          saved = json;
        },
      });
    let first = null;
    let second = null;
    let reloaded = null;
    try {
      first = await makeClient();
      await first.addTrustAnchor("shared-anchor", host.hostInfo.signing_pub);
      second = await makeClient();
      const open = await host.connect(second);
      await drainInitial(open);
      await first.revokeTrustAnchor("shared-anchor");
      assert.equal(open.isClosed(), false);
      const rosterSecond = JSON.parse(second.exportRosterJson());
      assert.equal(rosterSecond.trust_anchors["shared-anchor"].state, "active");
      await host.peer.call({ op: "send", data_utf8: "second-tab" });
      const ev = await open.pollEvent(2000);
      assert.equal(ev.event, "data");
      assert.equal(Buffer.from(ev.data_b64, "base64url").toString(), "second-tab");
      await open.sendData("second-tab-alive");
      const got = await host.peer.call({ op: "recv", timeout_ms: 2000 });
      assert.equal(got.data_utf8, "second-tab-alive");
      reloaded = await makeClient();
      const rosterReloaded = JSON.parse(reloaded.exportRosterJson());
      assert.equal(rosterReloaded.trust_anchors["shared-anchor"].state, "revoked");
      assert.equal(rosterReloaded.entries[host.hostInfo.host_id].state, "revoked");
    } finally {
      reloaded?.free();
      second?.free();
      first?.free();
      host.close();
    }
  });
}


for (const wire of [1, 2]) {
  for (const mode of ["explicit", "stored"]) {
    const modeLabel = mode === "explicit" ? "an explicit" : "a stored";
    test(`live w${wire}: a revoke saved during ${modeLabel} connect rejects it with peer_revoked`, async () => {
      await ensureWasm();
      const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
      const sessionProto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
      const realFree = sessionProto.free;
      let freeCalls = 0;
      sessionProto.free = function () {
        freeCalls += 1;
        return realFree.call(this);
      };
      let release = null;
      let reached = null;
      let entered = false;
      const holding = new Promise((resolve) => {
        release = resolve;
      });
      const gate = new Promise((resolve) => {
        reached = resolve;
      });
      let hold = false;
      const fx = await manualClient(wire, [`race-connect-${wire}-${mode}`], {
        onPersistRoster: async () => {
          if (hold) {
            hold = false;
            entered = true;
            reached();
            await holding;
          }
        },
      });
      const [host] = fx.hosts;
      try {
        await fx.client.addTrustAnchor("race-anchor", host.hostInfo.signing_pub);
        if (mode === "stored") {
          await fx.client.setPeerRoutes(host.hostInfo.host_id, [host.relayUrl]);
        }
        const moved = buildUri({
          ...host.fields,
          ep: [host.relayUrl, "wss://moved.example.test/v1/relay"],
          rq: 4,
          seedB64: host.seedB64,
        });
        hold = true;
        const extra =
          mode === "explicit"
            ? { recoveryUri: moved }
            : {
                relayUrl: null,
                targetPub: null,
                recoveryUri: moved,
              };
        const connecting = host.connect(fx.client, extra);
        await gate;
        assert.equal(entered, true);
        const revoking = fx.client.revokeTrustAnchor("race-anchor");
        release();
        const result = await connecting.then(
          (session) => ({ session }),
          (error) => ({ error })
        );
        await revoking;
        assert.ok(result.error, "connect resolved instead of rejecting");
        assert.equal(result.error.code, "peer_revoked");
        assert.equal(freeCalls, 1, "session was not released exactly once");
        assert.equal(fx.client.exportRosterJson().includes("race-connect"), true);
      } finally {
        release?.();
        sessionProto.free = realFree;
        fx.close();
      }
    });
  }
}


for (const wire of [1, 2]) {
  test(`live w${wire}: a session that learns its own peer revoke rejects polls and sends with peer_revoked`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFeed = proto.feed_bytes;
    const realFree = proto.free;
    const fx = await manualClient(wire, [`self-revoke-${wire}`], {
      onPersistRoster: async () => {},
    });
    const [host] = fx.hosts;
    let freeCalls = 0;
    try {
      const session = await host.connect(fx.client);
      await drainInitial(session);
      proto.free = function () {
        freeCalls += 1;
        return realFree.call(this);
      };
      let injected = false;
      proto.feed_bytes = function (bytes, now, elapsed, roster) {
        if (!injected) {
          injected = true;
          if (wire === 2) {
            this.close(1008, "revoked", elapsed);
          } else {
            this.send_close(1008, "revoked");
          }
          const json = JSON.parse(roster.to_json());
          json.entries[host.hostInfo.host_id].state = "revoked";
          roster.replace_from_json(JSON.stringify(json));
          throw Object.assign(new Error("peer is revoked"), { code: "peer_revoked" });
        }
        return realFeed.apply(this, arguments);
      };
      await host.peer.call({ op: "send", data_utf8: "revoke-now" });
      await assert.rejects(() => session.pollEvent(5000), (err) => err.code === "peer_revoked");
      await assert.rejects(async () => session.pollEvent(100), (err) => err.code === "peer_revoked");
      await assert.rejects(async () => session.sendData("after"), (err) => err.code === "peer_revoked");
      await flushMicrotasks();
      assert.equal(freeCalls, 1);
    } finally {
      proto.feed_bytes = realFeed;
      proto.free = realFree;
      fx.close();
    }
  });

  test(`live w${wire}: tick queued behind a revoke rejects peer_revoked`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFree = proto.free;
    let freeCalls = 0;
    let releasePersist = null;
    let persistReached = null;
    const hold = new Promise((r) => {
      releasePersist = r;
    });
    const reached = new Promise((r) => {
      persistReached = r;
    });
    let holding = false;
    const fx = await manualClient(wire, [`tick-race-${wire}`], {
      onPersistRoster: async () => {
        if (holding) {
          holding = false;
          persistReached();
          await hold;
        }
      },
    });
    const [host] = fx.hosts;
    try {
      await fx.client.addTrustAnchor("tick-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      proto.free = function () {
        freeCalls += 1;
        return realFree.call(this);
      };
      holding = true;
      const revoking = fx.client.revokeTrustAnchor("tick-anchor");
      await reached;
      const tickP = session.tick().then(
        () => ({}),
        (e) => ({ e })
      );
      await flushMicrotasks();
      releasePersist();
      await revoking;
      const { e } = await tickP;
      assert.ok(e);
      assert.equal(e.code, "peer_revoked");
      await flushMicrotasks();
      assert.equal(freeCalls, 1);
    } finally {
      releasePersist?.();
      proto.free = realFree;
      fx.close();
    }
  });

  test(`live w${wire}: pollEvent queued behind a revoke rejects peer_revoked`, async () => {
    await ensureWasm();
    let releasePersist = null;
    let persistReached = null;
    const hold = new Promise((r) => {
      releasePersist = r;
    });
    const reached = new Promise((r) => {
      persistReached = r;
    });
    let holding = false;
    const fx = await manualClient(wire, [`poll-race-${wire}`], {
      onPersistRoster: async () => {
        if (holding) {
          holding = false;
          persistReached();
          await hold;
        }
      },
    });
    const [host] = fx.hosts;
    const realRecv = RelayStream.prototype.recv;
    let frameSeen = false;
    let markFrame = null;
    const frameReached = new Promise((r) => {
      markFrame = r;
    });
    try {
      await fx.client.addTrustAnchor("poll-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      RelayStream.prototype.recv = async function (...args) {
        const res = await realRecv.apply(this, args);
        if (!frameSeen && res && res.status !== "would_block") {
          frameSeen = true;
          markFrame();
        }
        return res;
      };
      holding = true;
      const revoking = fx.client.revokeTrustAnchor("poll-anchor");
      await reached;
      const pollP = session.pollEvent(5000).then(
        () => ({}),
        (e) => ({ e })
      );
      await host.peer.call({ op: "send", data_utf8: "race-poll" });
      await frameReached;
      await flushMicrotasks();
      releasePersist();
      await revoking;
      const { e } = await pollP;
      assert.ok(e);
      assert.equal(e.code, "peer_revoked");
    } finally {
      releasePersist?.();
      RelayStream.prototype.recv = realRecv;
      fx.close();
    }
  });

  test(`live w${wire}: an in-flight send rejects peer_revoked when the revoke closes its stream`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`send-race-${wire}`]);
    const [host] = fx.hosts;
    const realSend = RelayStream.prototype.send;
    const realClose = RelayStream.prototype.close;
    let sendStarted = null;
    let rejectPending = null;
    let blocked = false;
    const started = new Promise((r) => {
      sendStarted = r;
    });
    try {
      await fx.client.addTrustAnchor("send-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      RelayStream.prototype.send = function (bytes) {
        if (!blocked) {
          blocked = true;
          return new Promise((_, reject) => {
            rejectPending = reject;
            sendStarted();
          });
        }
        return realSend.call(this, bytes);
      };
      RelayStream.prototype.close = function (...args) {
        if (rejectPending) {
          const reject = rejectPending;
          rejectPending = null;
          reject(new Error("stream closed during write"));
        }
        return realClose.apply(this, args);
      };
      const sendP = session.sendData("blocked").then(
        () => ({}),
        (e) => ({ e })
      );
      await started;
      await fx.client.revokeTrustAnchor("send-anchor");
      const { e } = await sendP;
      assert.ok(e);
      assert.equal(e.code, "peer_revoked");
    } finally {
      rejectPending?.(new Error("test cleanup"));
      RelayStream.prototype.send = realSend;
      RelayStream.prototype.close = realClose;
      fx.close();
    }
  });

  test(`live w${wire}: close on a hanging socket ends when the device is revoked`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`hang-close-${wire}`]);
    const [host] = fx.hosts;
    const realSend = RelayStream.prototype.send;
    const realClose = RelayStream.prototype.close;
    let sendStarted = null;
    let rejectPending = null;
    let blocked = false;
    const started = new Promise((r) => {
      sendStarted = r;
    });
    try {
      await fx.client.addTrustAnchor("close-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      RelayStream.prototype.send = function (bytes) {
        if (!blocked) {
          blocked = true;
          return new Promise((_, reject) => {
            rejectPending = reject;
            sendStarted();
          });
        }
        return realSend.call(this, bytes);
      };
      RelayStream.prototype.close = function (...args) {
        if (rejectPending) {
          const reject = rejectPending;
          rejectPending = null;
          reject(new Error("stream closed during write"));
        }
        return realClose.apply(this, args);
      };
      const sendP = session.sendData("blocked").catch(() => {});
      await started;
      const closeP = session.close(1000, "app-close");
      await fx.client.revokeTrustAnchor("close-anchor");
      await within(closeP, 1000, "session.close() after a revoke");
      await assert.rejects(async () => session.pollEvent(100), (err) => err.code === "peer_revoked");
      await assert.rejects(
        async () => session.sendData("after-close"),
        (err) => err.code === "peer_revoked"
      );
      await sendP;
    } finally {
      rejectPending?.(new Error("test cleanup"));
      RelayStream.prototype.send = realSend;
      RelayStream.prototype.close = realClose;
      fx.close();
    }
  });
}


for (const wire of [1, 2]) {
  test(`live w${wire}: a revoke during initial events rejects ${wire === 2 ? "connectV2" : "connect"} with peer_revoked`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    let releasePersist = null;
    let persistReached = null;
    const hold = new Promise((r) => {
      releasePersist = r;
    });
    const reached = new Promise((r) => {
      persistReached = r;
    });
    let holding = false;
    const clientOptions = {
      onPersistGroupBook: async () => {
        if (holding) {
          holding = false;
          persistReached();
          await hold;
        }
      },
    };
    const fx =
      wire === 2
        ? await pairedV2Host(`initial-revoke-${wire}`, clientOptions)
        : await livePair(`initial-revoke-${wire}`, clientOptions);
    const client = fx.client;
    const targetHostId = fx.hostId;
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFeed = proto.feed_bytes;
    const realDrain = wire === 2 ? proto.drain_events_json : null;
    const realApplyV2 = proto.apply_group_v2_frames;
    const initialEvent = {
      event: "group_v2_edge_bootstrap_unverified",
      group_id: "grp_initial_race",
      rv_seq: 1,
    };
    let injected = false;
    let pendingEvent = false;
    try {
      const entry = JSON.parse(client.exportRosterJson()).entries[targetHostId];
      await client.addTrustAnchor("race-anchor", entry.signing_pub);
      proto.apply_group_v2_frames = function () {
        return JSON.stringify({
          applied: [{ kind: "edge_bootstrap", outcome: null }],
          rejected: [],
        });
      };
      if (wire === 1) {
        proto.feed_bytes = function (bytes, now, elapsed, roster) {
          const res = JSON.parse(realFeed.call(this, bytes, now, elapsed, roster));
          if (res.established && !injected) {
            injected = true;
            res.events = [...(res.events ?? []), initialEvent];
          }
          return JSON.stringify(res);
        };
      } else {
        proto.feed_bytes = function (bytes, now, elapsed, roster) {
          const out = realFeed.call(this, bytes, now, elapsed, roster);
          if (!injected && JSON.parse(out).established) {
            pendingEvent = true;
          }
          return out;
        };
        proto.drain_events_json = function () {
          const events = JSON.parse(realDrain.call(this));
          if (pendingEvent) {
            pendingEvent = false;
            injected = true;
            events.push(initialEvent);
          }
          return JSON.stringify(events);
        };
      }
      holding = true;
      let accepted;
      let connecting;
      if (wire === 1) {
        accepted = fx.host.peer.call({ op: "connect" }).catch((err) => err);
        connecting = client
          .connect({ targetHostId: targetHostId, grantJson: fx.grantJson })
          .then((session) => ({ session }), (error) => ({ error }));
      } else {
        accepted = fx.peer.call({ op: "accept_v2", timeout_ms: 8000 }).catch((err) => err);
        connecting = client
          .connectV2({
            targetHostId: targetHostId,
            relayUrl: fx.v2Relay,
            targetPub: fx.peerInit.relay_pub,
            expectedHost: "127.0.0.1",
            useRelayV2: true,
            allowInsecureWs: true,
          })
          .then((session) => ({ session }), (error) => ({ error }));
      }
      await reached;
      const revoking = client.revokeTrustAnchor("race-anchor");
      await revoking;
      releasePersist();
      const result = await connecting;
      await accepted;
      assert.ok(result.error, "connect resolved instead of rejecting");
      assert.equal(result.error.code, "peer_revoked");
    } finally {
      releasePersist?.();
      proto.feed_bytes = realFeed;
      if (wire === 2) proto.drain_events_json = realDrain;
      proto.apply_group_v2_frames = realApplyV2;
      fx.close();
    }
  });
}

async function queuedPollEof(wire, action, hostId) {
  await ensureWasm();
  let releasePersist = null;
  let persistReached = null;
  const hold = new Promise((r) => {
    releasePersist = r;
  });
  const reached = new Promise((r) => {
    persistReached = r;
  });
  let holding = false;
  const fx = await manualClient(wire, [hostId], {
    onPersistRoster: async () => {
      if (holding) {
        holding = false;
        persistReached();
        await hold;
      }
    },
  });
  const [host] = fx.hosts;
  const anchor = await identityInfo(`${hostId}-anchor`);
  const realRecv = RelayStream.prototype.recv;
  let frameSeen = false;
  let markFrame = null;
  const frameReached = new Promise((r) => {
    markFrame = r;
  });
  try {
    await fx.client.addTrustAnchor("poll-anchor", host.hostInfo.signing_pub);
    const session = await host.connect(fx.client, action === "idle" ? { idleTimeoutMs: 1000 } : {});
    await drainInitial(session);
    RelayStream.prototype.recv = async function (...args) {
      const res = await realRecv.apply(this, args);
      if (!frameSeen && res && res.status !== "would_block") {
        frameSeen = true;
        markFrame();
      }
      return res;
    };
    holding = true;
    const mutation = fx.client.addTrustAnchor("slow-anchor", anchor.signing_pub);
    await reached;
    const pollP = session.pollEvent(5000).then(
      (res) => ({ res }),
      (e) => ({ e })
    );
    await host.peer.call({ op: "send", data_utf8: "race-eof" });
    await frameReached;
    await flushMicrotasks();
    let closeP = null;
    if (action === "close") {
      closeP = session.close(1000, "app-close");
      await flushMicrotasks();
    } else if (action === "idle") {
      await waitFor(() => session.isClosed(), "idle session close", 4000);
    } else {
      fx.client.free();
      await flushMicrotasks();
    }
    releasePersist();
    const outcome = await within(pollP, 2000, "queued poll");
    assert.equal(outcome.e?.message, undefined, `poll rejected: ${outcome.e?.message}`);
    assert.equal(outcome.res?.status, "event");
    assert.equal(outcome.res?.event, "data");
    assert.equal(Buffer.from(outcome.res.data_b64, "base64url").toString(), "race-eof");
    if (closeP) {
      await within(closeP, 2000, "session close");
    }
    await mutation.catch(() => {});
  } finally {
    releasePersist?.();
    RelayStream.prototype.recv = realRecv;
    fx.close();
  }
}

for (const wire of [1, 2]) {
  for (const action of ["close", "idle", "free"]) {
    test(`live w${wire}: a poll queued behind the roster lock keeps its message on ${action}`, async () => {
      await queuedPollEof(wire, action, `poll-eof-${action}-${wire}`);
    });
  }

  test(`live w${wire}: a revoke saved during an initial held grant rejects ${wire === 2 ? "connectV2" : "connect"}`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFeed = proto.feed_bytes;
    const realDrain = wire === 2 ? proto.drain_events_json : null;
    let releasePersist = null;
    let persistReached = null;
    const hold = new Promise((r) => {
      releasePersist = r;
    });
    const reached = new Promise((r) => {
      persistReached = r;
    });
    let holding = false;
    const persistGate = async () => {
      if (holding) {
        holding = false;
        persistReached();
        await hold;
      }
    };
    const fx =
      wire === 2
        ? await pairedV2Host(`initial-grant-${wire}`, { onPersistRoster: persistGate })
        : await livePair(`initial-grant-${wire}`, { onPersistRoster: persistGate });
    const client = fx.client;
    const targetHostId = fx.hostId;
    try {
      const entry = JSON.parse(client.exportRosterJson()).entries[targetHostId];
      await client.addTrustAnchor("grant-anchor", entry.signing_pub);
      const grantEvent = { event: "grant_updated", grant: JSON.parse(fx.grantJson) };
      let injected = false;
      if (wire === 1) {
        proto.feed_bytes = function (bytes, now, elapsed, roster) {
          const res = JSON.parse(realFeed.call(this, bytes, now, elapsed, roster));
          if (res.established && !injected) {
            injected = true;
            res.events = [...(res.events ?? []), grantEvent];
          }
          return JSON.stringify(res);
        };
      } else {
        let pendingEvent = false;
        proto.feed_bytes = function (bytes, now, elapsed, roster) {
          const out = realFeed.call(this, bytes, now, elapsed, roster);
          if (!injected && JSON.parse(out).established) {
            pendingEvent = true;
          }
          return out;
        };
        proto.drain_events_json = function () {
          const events = JSON.parse(realDrain.call(this));
          if (pendingEvent) {
            pendingEvent = false;
            injected = true;
            events.push(grantEvent);
          }
          return JSON.stringify(events);
        };
      }
      holding = true;
      let accepted;
      let connecting;
      if (wire === 1) {
        accepted = fx.host.peer.call({ op: "connect" }).catch((err) => err);
        connecting = client
          .connect({ targetHostId, grantJson: fx.grantJson })
          .then((session) => ({ session }), (error) => ({ error }));
      } else {
        accepted = fx.peer.call({ op: "accept_v2", timeout_ms: 8000 }).catch((err) => err);
        connecting = client
          .connectV2({
            targetHostId,
            relayUrl: fx.v2Relay,
            targetPub: fx.peerInit.relay_pub,
            expectedHost: "127.0.0.1",
            useRelayV2: true,
            allowInsecureWs: true,
          })
          .then((session) => ({ session }), (error) => ({ error }));
      }
      await reached;
      const revoking = client.revokeTrustAnchor("grant-anchor");
      releasePersist();
      await revoking;
      const result = await connecting;
      await accepted;
      assert.ok(result.error, `connect resolved with closed=${result.session?.isClosed?.()}`);
      assert.equal(result.error.code, "peer_revoked");
    } finally {
      releasePersist?.();
      proto.feed_bytes = realFeed;
      if (wire === 2) proto.drain_events_json = realDrain;
      fx.close();
    }
  });

  test(`live w${wire}: a revoke settles send, tick and close when a write never settles`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFree = proto.free;
    let freeCalls = 0;
    const fx = await manualClient(wire, [`wedge-host-${wire}`], {
      onPersistRoster: async () => {},
    });
    const [host] = fx.hosts;
    const realSend = RelayStream.prototype.send;
    let enteredSend = null;
    const sendEntered = new Promise((r) => {
      enteredSend = r;
    });
    try {
      await fx.client.addTrustAnchor("wedge-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      proto.free = function () {
        freeCalls += 1;
        return realFree.call(this);
      };
      let hung = false;
      RelayStream.prototype.send = function () {
        if (!hung) {
          hung = true;
          enteredSend();
        }
        return new Promise(() => {});
      };
      const inFlight = session.sendData("wedged").then(
        () => ({}),
        (e) => ({ e })
      );
      const queued = session.sendData("queued").then(
        () => ({}),
        (e) => ({ e })
      );
      const ticked = session.tick().then(
        () => ({}),
        (e) => ({ e })
      );
      await sendEntered;
      const closeP = session.close(1000, "app-close");
      await fx.client.revokeTrustAnchor("wedge-anchor");
      const [rIn, rQ, rT] = await within(
        Promise.all([inFlight, queued, ticked]),
        4000,
        "send, queued send and tick"
      );
      assert.equal(rIn.e?.code, "peer_revoked");
      assert.equal(rQ.e?.code, "peer_revoked");
      assert.equal(rT.e?.code, "peer_revoked");
      await within(closeP, 2000, "session close");
      await flushMicrotasks();
      assert.equal(freeCalls, 1);
    } finally {
      RelayStream.prototype.send = realSend;
      proto.free = realFree;
      fx.close();
    }
  });

  test(`live w${wire}: a poll reply write that never settles rejects peer_revoked on revoke`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFeed = proto.feed_bytes;
    const realPollWrite = proto.poll_write;
    const realFree = proto.free;
    let freeCalls = 0;
    const fx = await manualClient(wire, [`reply-host-${wire}`], {
      onPersistRoster: async () => {},
    });
    const [host] = fx.hosts;
    const realSend = RelayStream.prototype.send;
    let sendEntered = null;
    const entered = new Promise((r) => {
      sendEntered = r;
    });
    let reply = false;
    let hung = false;
    try {
      await fx.client.addTrustAnchor("reply-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      proto.free = function () {
        freeCalls += 1;
        return realFree.call(this);
      };
      if (wire === 1) {
        proto.feed_bytes = function (...args) {
          const res = JSON.parse(realFeed.apply(this, args));
          if (reply) res.write_b64 = Buffer.from([7, 7]).toString("base64url");
          return JSON.stringify(res);
        };
      } else {
        proto.poll_write = function (...args) {
          const out = realPollWrite.apply(this, args);
          return reply ? Uint8Array.from([7, 7]) : out;
        };
      }
      RelayStream.prototype.send = function () {
        if (!hung) {
          hung = true;
          sendEntered();
        }
        return new Promise(() => {});
      };
      reply = true;
      const pollP = session.pollEvent(5000).then(
        () => ({}),
        (e) => ({ e })
      );
      await host.peer.call({ op: "send", data_utf8: "reply-trigger" });
      await entered;
      await fx.client.revokeTrustAnchor("reply-anchor");
      const { e } = await within(pollP, 4000, "poll reply write");
      assert.equal(e?.code, "peer_revoked");
      await flushMicrotasks();
      assert.equal(freeCalls, 1);
    } finally {
      reply = false;
      proto.feed_bytes = realFeed;
      proto.poll_write = realPollWrite;
      proto.free = realFree;
      RelayStream.prototype.send = realSend;
      fx.close();
    }
  });
}

test("live w1: revoking an idle session leaves no unhandled rejection", async () => {
  await ensureWasm();
  const fx = await manualClient(1, ["idle-unhandled"], {
    onPersistRoster: async () => {},
  });
  const [host] = fx.hosts;
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    await fx.client.addTrustAnchor("idle-anchor", host.hostInfo.signing_pub);
    const session = await host.connect(fx.client);
    await drainInitial(session);
    await fx.client.revokeTrustAnchor("idle-anchor");
    await new Promise((r) => setImmediate(r));
    await flushMicrotasks();
    assert.deepEqual(unhandled, []);
  } finally {
    process.off("unhandledRejection", onUnhandled);
    fx.close();
  }
});

for (const wire of [1, 2]) {
  test(`live w${wire}: an open session locked by a failed save keeps the persist error and cause`, async () => {
    await ensureWasm();
    let failPersist = false;
    const fx = await manualClient(wire, [`persist-target-${wire}`, `persist-other-${wire}`], {
      onPersistRoster: async () => {
        if (failPersist) throw new Error("disk full");
      },
    });
    const [targetHost, otherHost] = fx.hosts;
    const records = ["fork-a", "fork-b"].map(() => {
      const { dir } = cliOnCopy(targetHost.stateDir, ["rotate"]);
      try {
        return JSON.parse(fs.readFileSync(path.join(dir, "identity.json"), "utf8")).rotation_chain;
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const realFeed = WasmSessionClient.prototype.feed_bytes;
    const realV2Feed = WasmV2SessionInitiator.prototype.feed_bytes;
    let injected = false;
    const injectFeed = (real) =>
      function (...args) {
        const res = real.apply(this, args);
        if (!injected) {
          injected = true;
          const snapshot = args[3].pin_snapshot(targetHost.hostInfo.host_id);
          try {
            args[3].reconcile_rotation_evidence(
              targetHost.hostInfo.host_id,
              snapshot,
              JSON.stringify(records.flat())
            );
          } finally {
            snapshot.free();
          }
        }
        return res;
      };
    try {
      const target = await targetHost.connect(fx.client);
      const other = await otherHost.connect(fx.client);
      await drainInitial(target);
      await drainInitial(other);
      WasmSessionClient.prototype.feed_bytes = injectFeed(realFeed);
      WasmV2SessionInitiator.prototype.feed_bytes = injectFeed(realV2Feed);
      failPersist = true;
      await otherHost.peer.call({ op: "send", data_utf8: "fork-evidence" });
      await assert.rejects(
        () => other.pollEvent(5000),
        /failed to persist roster update: disk full/
      );
      const lockedError = (err) =>
        /session locked after roster persistence failure: disk full/.test(err.message) &&
        err.cause?.message === "disk full";
      await assert.rejects(async () => target.pollEvent(100), lockedError);
      assert.throws(() => target.sendData("after-fork"), lockedError);
    } finally {
      WasmSessionClient.prototype.feed_bytes = realFeed;
      WasmV2SessionInitiator.prototype.feed_bytes = realV2Feed;
      fx.close();
    }
  });

  test(`live w${wire}: a revoke whose save rolls back while a connect finishes leaves it open`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFeed = proto.feed_bytes;
    const realDrain = wire === 2 ? proto.drain_events_json : null;
    const realApplyV2 = proto.apply_group_v2_frames;
    let releaseGroup = null;
    let groupReached = null;
    const groupHold = new Promise((r) => {
      releaseGroup = r;
    });
    const groupAt = new Promise((r) => {
      groupReached = r;
    });
    let groupHolding = false;
    let rejectRoster = null;
    const rosterHold = new Promise((_, reject) => {
      rejectRoster = reject;
    });
    let rosterReached = null;
    const rosterAt = new Promise((r) => {
      rosterReached = r;
    });
    let rosterHolding = false;
    const clientOptions = {
      onPersistGroupBook: async () => {
        if (groupHolding) {
          groupHolding = false;
          groupReached();
          await groupHold;
        }
      },
      onPersistRoster: async () => {
        if (rosterHolding) {
          rosterHolding = false;
          rosterReached();
          await rosterHold;
        }
      },
    };
    const fx =
      wire === 2
        ? await pairedV2Host(`rollback-connect-${wire}`, clientOptions)
        : await livePair(`rollback-connect-${wire}`, clientOptions);
    const client = fx.client;
    const targetHostId = fx.hostId;
    const initialEvent = {
      event: "group_v2_edge_bootstrap_unverified",
      group_id: "grp_rollback_race",
      rv_seq: 1,
    };
    let injected = false;
    let pendingEvent = false;
    try {
      const entry = JSON.parse(client.exportRosterJson()).entries[targetHostId];
      await client.addTrustAnchor("race-anchor", entry.signing_pub);
      proto.apply_group_v2_frames = function () {
        return JSON.stringify({
          applied: [{ kind: "edge_bootstrap", outcome: null }],
          rejected: [],
        });
      };
      if (wire === 1) {
        proto.feed_bytes = function (bytes, now, elapsed, roster) {
          const res = JSON.parse(realFeed.call(this, bytes, now, elapsed, roster));
          if (res.established && !injected) {
            injected = true;
            res.events = [...(res.events ?? []), initialEvent];
          }
          return JSON.stringify(res);
        };
      } else {
        proto.feed_bytes = function (bytes, now, elapsed, roster) {
          const out = realFeed.call(this, bytes, now, elapsed, roster);
          if (!injected && JSON.parse(out).established) {
            pendingEvent = true;
          }
          return out;
        };
        proto.drain_events_json = function () {
          const events = JSON.parse(realDrain.call(this));
          if (pendingEvent) {
            pendingEvent = false;
            injected = true;
            events.push(initialEvent);
          }
          return JSON.stringify(events);
        };
      }
      groupHolding = true;
      let accepted;
      let connecting;
      if (wire === 1) {
        accepted = fx.host.peer.call({ op: "connect" }).catch((err) => err);
        connecting = client
          .connect({ targetHostId, grantJson: fx.grantJson })
          .then((session) => ({ session }), (error) => ({ error }));
      } else {
        accepted = fx.peer.call({ op: "accept_v2", timeout_ms: 8000 }).catch((err) => err);
        connecting = client
          .connectV2({
            targetHostId,
            relayUrl: fx.v2Relay,
            targetPub: fx.peerInit.relay_pub,
            expectedHost: "127.0.0.1",
            useRelayV2: true,
            allowInsecureWs: true,
          })
          .then((session) => ({ session }), (error) => ({ error }));
      }
      await groupAt;
      rosterHolding = true;
      const revoking = client
        .revokeTrustAnchor("race-anchor")
        .then(() => ({}), (e) => ({ e }));
      await rosterAt;
      releaseGroup();
      await flushMicrotasks();
      rejectRoster(new Error("disk full"));
      const [connected, revoked] = await Promise.all([connecting, revoking]);
      await accepted;
      assert.ok(revoked.e, "revoke save should fail");
      assert.ok(connected.session, `connect rejected: ${connected.error?.message}`);
      assert.equal(connected.session.isClosed(), false);
      assert.equal(connected.session.isEstablished(), true);
    } finally {
      releaseGroup?.();
      rejectRoster?.(new Error("cleanup"));
      proto.feed_bytes = realFeed;
      if (wire === 2) proto.drain_events_json = realDrain;
      proto.apply_group_v2_frames = realApplyV2;
      fx.close();
    }
  });

  test(`live w${wire}: sends hold no abort promise per message and a late write failure is handled`, async () => {
    await ensureWasm();
    const fx = await manualClient(wire, [`mem-host-${wire}`], {
      onPersistRoster: async () => {},
    });
    const [host] = fx.hosts;
    const realSend = RelayStream.prototype.send;
    const realRace = Promise.race;
    const seen = new WeakSet();
    let reused = 0;
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      await fx.client.addTrustAnchor("mem-anchor", host.hostInfo.signing_pub);
      const session = await host.connect(fx.client);
      await drainInitial(session);
      Promise.race = function (promises) {
        if (Array.isArray(promises) && promises.length === 2) {
          const slot = promises[1];
          if (slot instanceof Promise) {
            if (seen.has(slot)) reused += 1;
            else seen.add(slot);
          }
        }
        return realRace.call(this, promises);
      };
      for (let i = 0; i < 1000; i += 1) {
        await session.sendData(`m-${i}`);
      }
      Promise.race = realRace;
      assert.equal(reused, 0, "reused one abort promise across sends");
      let enteredSend = null;
      const sendEntered = new Promise((r) => {
        enteredSend = r;
      });
      let rejectWrite = null;
      let hung = false;
      RelayStream.prototype.send = function (bytes) {
        if (!hung) {
          hung = true;
          return new Promise((_, reject) => {
            rejectWrite = reject;
            enteredSend();
          });
        }
        return realSend.call(this, bytes);
      };
      const sending = session.sendData("wedged").then(
        () => ({}),
        (e) => ({ e })
      );
      await sendEntered;
      await fx.client.revokeTrustAnchor("mem-anchor");
      const { e } = await within(sending, 2000, "hanging send after revoke");
      assert.equal(e?.code, "peer_revoked");
      rejectWrite(new Error("late write failure"));
      await new Promise((r) => setImmediate(r));
      await flushMicrotasks();
      assert.deepEqual(unhandled, []);
    } finally {
      Promise.race = realRace;
      RelayStream.prototype.send = realSend;
      process.off("unhandledRejection", onUnhandled);
      fx.close();
    }
  });

  test(`live w${wire}: close right after a revoke settles, hides data and releases once`, async () => {
    await ensureWasm();
    const { WasmSessionClient, WasmV2SessionInitiator } = await import(PKG);
    const proto = wire === 2 ? WasmV2SessionInitiator.prototype : WasmSessionClient.prototype;
    const realFree = proto.free;
    const realFeed = proto.feed_bytes;
    let freeCalls = 0;
    const fx = await manualClient(
      wire,
      [`close-anchor-${wire}`, `close-peer-${wire}`],
      { onPersistRoster: async () => {} }
    );
    const [anchorHost, peerHost] = fx.hosts;
    try {
      await fx.client.addTrustAnchor("close-anchor", anchorHost.hostInfo.signing_pub);
      const localRevoked = await anchorHost.connect(fx.client);
      const peerRevoked = await peerHost.connect(fx.client);
      await drainInitial(localRevoked);
      await drainInitial(peerRevoked);
      proto.free = function () {
        freeCalls += 1;
        return realFree.call(this);
      };
      await fx.client.revokeTrustAnchor("close-anchor");
      await within(localRevoked.close(1000, "after-revoke"), 2000, "close after revokeTrustAnchor");
      let laterLocal;
      try {
        laterLocal = await localRevoked.pollEvent(50);
      } catch (err) {
        laterLocal = { error: err };
      }
      assert.notEqual(laterLocal?.event, "data");
      assert.equal(laterLocal?.sender_device_id, undefined);
      let injected = false;
      proto.feed_bytes = function (bytes, now, elapsed, roster) {
        if (!injected) {
          injected = true;
          if (wire === 2) {
            this.close(1008, "revoked", elapsed);
          } else {
            this.send_close(1008, "revoked");
          }
          const json = JSON.parse(roster.to_json());
          json.entries[peerHost.hostInfo.host_id].state = "revoked";
          roster.replace_from_json(JSON.stringify(json));
          throw Object.assign(new Error("peer is revoked"), { code: "peer_revoked" });
        }
        return realFeed.apply(this, arguments);
      };
      await peerHost.peer.call({ op: "send", data_utf8: "revoke-now" });
      await assert.rejects(() => peerRevoked.pollEvent(5000), (err) => err.code === "peer_revoked");
      proto.feed_bytes = realFeed;
      await within(peerRevoked.close(1000, "after-peer-revoke"), 2000, "close after peer revoke");
      let laterPeer;
      try {
        laterPeer = await peerRevoked.pollEvent(50);
      } catch (err) {
        laterPeer = { error: err };
      }
      assert.notEqual(laterPeer?.event, "data");
      assert.equal(laterPeer?.sender_device_id, undefined);
      await flushMicrotasks();
      assert.equal(freeCalls, 2);
    } finally {
      proto.feed_bytes = realFeed;
      proto.free = realFree;
      fx.close();
    }
  });
}
