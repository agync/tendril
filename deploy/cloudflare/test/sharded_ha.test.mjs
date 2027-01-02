import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";

import {
  HRW_DOMAINS,
  TendrilRelayCore,
  createRelayHandler,
  ownerShard,
  parseRelayConfig,
} from "../src/relay_core.js";
import {
  MockSocket,
  b64url,
  computeHmacAuth,
  genEd25519Identity,
  mintTicket,
  signV1Accept,
  signV1Register,
  signV2Accept,
  signV2Register,
} from "./support.mjs";

const HOST = "relay.example";
const NOW_UNIX = 1_760_000_000;
const NOW_MS = NOW_UNIX * 1000;
const REG_DEADLINE_MS = (NOW_UNIX + 500 + 31) * 1000;

function meetingTicket(issuer, key, notBefore = NOW_UNIX - 100, notAfter = NOW_UNIX + 500) {
  return mintTicket(issuer, HOST, "register", key.pubB64, notBefore, notAfter);
}

function frame(len, fill = 0xab) {
  return new Uint8Array(len).fill(fill);
}

function connIdWithOwnerNot(shardCount, forbiddenShard, domain = HRW_DOMAINS.CONN_V1) {
  for (;;) {
    const raw = randomBytes(16);
    if (ownerShard(new Uint8Array(raw), shardCount, domain) !== forbiddenShard) {
      return { raw, b64: b64url(raw) };
    }
  }
}

function identityWithOwnerNot(shardCount, forbiddenShard, domain = HRW_DOMAINS.MAILBOX_V1) {
  for (;;) {
    const id = genEd25519Identity();
    if (ownerShard(id.rawPub, shardCount, domain) !== forbiddenShard) {
      return id;
    }
  }
}

function identityWithOwner(shardCount, targetShard, domain = HRW_DOMAINS.MAILBOX_V1) {
  for (;;) {
    const id = genEd25519Identity();
    if (ownerShard(id.rawPub, shardCount, domain) === targetShard) {
      return id;
    }
  }
}

function createShardedHarness(env = {}, initialNowMs = NOW_MS) {
  const shardCount = Number(env.TENDRIL_RELAY_SHARDS ?? "4");
  const fullEnv = { ...env, TENDRIL_RELAY_SHARDS: String(shardCount) };
  let nowMs = initialNowMs;
  const shards = new Map();
  const rpcLog = [];
  const bgTasks = [];

  function makeShard(name) {
    const db = new DatabaseSync(":memory:");
    const acceptedSockets = new Set();
    let alarmMs = null;

    const ctx = {
      storage: {
        sql: {
          exec(query, ...params) {
            const bound = params.map((p) => {
              if (p === undefined) {
                throw new TypeError(`undefined SQL bind param in: ${query}`);
              }
              return p instanceof ArrayBuffer ? new Uint8Array(p) : p;
            });
            const stmt = db.prepare(query);
            if (/^\s*select\b/i.test(query)) {
              return stmt.all(...bound);
            }
            stmt.run(...bound);
            return [];
          },
        },
        async setAlarm(ms) {
          alarmMs = ms;
        },
        async deleteAlarm() {
          alarmMs = null;
        },
      },
      async blockConcurrencyWhile(fn) {
        return await fn();
      },
      waitUntil(promise) {
        bgTasks.push(Promise.resolve(promise));
      },
      acceptWebSocket(ws) {
        ws.accepted = true;
        acceptedSockets.add(ws);
      },
      getWebSockets() {
        return Array.from(acceptedSockets).filter((ws) => ws.closed === null);
      },
    };

    const shardObj = {
      name,
      db,
      ctx,
      core: null,
      get alarmMs() {
        return alarmMs;
      },
      makeCore() {
        shardObj.core = new TendrilRelayCore(ctx, fullEnv, {
          now: () => nowMs,
          newWebSocketPair: () => {
            const client = new MockSocket();
            const server = new MockSocket(client);
            client.peer = server;
            return [client, server];
          },
          makeUpgradeResponse: (client) => ({ status: 101, webSocket: client }),
        });
        return shardObj.core;
      },
    };
    shardObj.makeCore();
    return shardObj;
  }

  function ensureShard(name) {
    let s = shards.get(name);
    if (!s) {
      s = makeShard(name);
      shards.set(name, s);
    }
    return s;
  }

  const namespace = {
    idFromName(name) {
      return name;
    },
    get(id) {
      const shard = ensureShard(id);
      return {
        async fetch(request) {
          const url = new URL(request.url);
          if (url.hostname === "do.internal" && url.pathname.startsWith("/internal/")) {
            rpcLog.push({
              target: id,
              method: request.method,
              path: url.pathname,
              headers: Object.fromEntries(request.headers.entries()),
            });
          }
          await shard.core.ready;
          return await shard.core.fetch(request);
        },
      };
    },
  };

  fullEnv.RELAY = namespace;

  for (let i = 0; i < shardCount; i += 1) {
    ensureShard(`shard-${i}`);
  }

  return {
    env: fullEnv,
    shardCount,
    rpcLog,
    shard(idx) {
      return ensureShard(`shard-${idx}`);
    },
    setNow(ms) {
      nowMs = ms;
    },
    advanceMs(delta) {
      nowMs += delta;
    },
    clearRpcLog() {
      rpcLog.length = 0;
    },
    async flushBackground() {
      while (bgTasks.length > 0) {
        await Promise.all(bgTasks.splice(0, bgTasks.length));
      }
    },
    async evictShard(idx) {
      const s = ensureShard(`shard-${idx}`);
      s.makeCore();
      await s.core.ready;
    },
    async evictAll() {
      for (let i = 0; i < shardCount; i += 1) {
        const s = ensureShard(`shard-${i}`);
        s.makeCore();
        await s.core.ready;
      }
    },
    async triggerAllAlarms() {
      for (let i = 0; i < shardCount; i += 1) {
        const s = ensureShard(`shard-${i}`);
        await s.core.ready;
        await s.core.alarm();
      }
    },
    async connectToShard(shardIdx, path = "/v1/relay", { host = HOST, ip = "v4:198.51.100.1" } = {}) {
      const s = ensureShard(`shard-${shardIdx}`);
      await s.core.ready;
      const req = new Request(`https://${host}${path}`, {
        headers: {
          upgrade: "websocket",
          "x-tendril-canonical-host": host,
          "x-tendril-client-ip": ip,
          "x-tendril-shard-index": String(shardIdx),
          "x-tendril-shard-count": String(shardCount),
        },
      });
      const res = await s.core.fetch(req);
      assert.equal(res.status, 101);
      const client = res.webSocket;
      const server = client.peer;
      const messages = client.drainJson();
      return {
        shardIdx,
        client,
        server,
        challenge: messages[0],
        async sendJson(obj) {
          await s.core.webSocketMessage(server, JSON.stringify(obj));
        },
        async sendRaw(msg) {
          await s.core.webSocketMessage(server, msg);
        },
        async disconnect() {
          server.close(1000, "client disconnect");
          await s.core.webSocketClose(server, 1000, "client disconnect", true);
        },
      };
    },
  };
}

test("config validates TENDRIL_RELAY_SHARDS, default 1 routes to global, external /internal is 404, and client x-tendril headers are overwritten", async () => {
  assert.equal(parseRelayConfig({}).shardCount, 1);
  assert.equal(parseRelayConfig({ TENDRIL_RELAY_SHARDS: "1" }).shardCount, 1);
  assert.equal(parseRelayConfig({ TENDRIL_RELAY_SHARDS: "256" }).shardCount, 256);

  for (const bad of ["", "  ", "0", "-1", "257", "abc", "1.5", "1,2"]) {
    assert.throws(
      () => parseRelayConfig({ TENDRIL_RELAY_SHARDS: bad }),
      /./,
      `expected reject for TENDRIL_RELAY_SHARDS=${JSON.stringify(bad)}`,
    );
    const handler = createRelayHandler();
    const res = await handler.fetch(
      new Request(`https://${HOST}/v1/relay`, { headers: { upgrade: "websocket" } }),
      {
        TENDRIL_RELAY_SHARDS: bad,
        RELAY: {
          idFromName: () => assert.fail("invalid config must not route to DO"),
        },
      },
    );
    assert.equal(res.status, 500);
  }

  const handler = createRelayHandler();
  let seenName = null;
  let seenReq = null;
  const singletonEnv = {
    RELAY: {
      idFromName(name) {
        seenName = name;
        return name;
      },
      get() {
        return {
          async fetch(req) {
            seenReq = req;
            return new Response("ok", { status: 200 });
          },
        };
      },
    },
  };
  await handler.fetch(
    new Request(`https://${HOST}/v1/relay`, {
      headers: {
        upgrade: "websocket",
        "x-tendril-shard-index": "2",
        "x-tendril-shard-count": "4",
        "x-tendril-target-shard": "3",
        "x-tendril-canonical-host": "evil.example",
      },
    }),
    singletonEnv,
  );
  assert.equal(seenName, "global");
  assert.equal(seenReq.headers.get("x-tendril-shard-index"), null);
  assert.equal(seenReq.headers.get("x-tendril-shard-count"), null);
  assert.equal(seenReq.headers.get("x-tendril-target-shard"), null);
  assert.equal(seenReq.headers.get("x-tendril-canonical-host"), HOST);

  const internalRes = await handler.fetch(
    new Request(`http://do.internal/internal/dir/dial`, { method: "POST" }),
    singletonEnv,
  );
  assert.equal(internalRes.status, 404);

  let routedName = null;
  let routedReq = null;
  const multiEnv = {
    TENDRIL_RELAY_SHARDS: "4",
    RELAY: {
      idFromName(name) {
        routedName = name;
        return name;
      },
      get() {
        return {
          async fetch(req) {
            routedReq = req;
            return new Response("ok", { status: 200 });
          },
        };
      },
    },
  };
  await handler.fetch(
    new Request(`https://${HOST}/v2/relay`, {
      headers: {
        upgrade: "websocket",
        "x-tendril-shard-index": "99",
        "x-tendril-shard-count": "1",
        "x-tendril-extra": "spoof",
      },
    }),
    multiEnv,
  );
  assert.match(routedName, /^shard-[0-3]$/);
  const assignedIdx = routedReq.headers.get("x-tendril-shard-index");
  assert.equal(routedName, `shard-${assignedIdx}`);
  assert.equal(routedReq.headers.get("x-tendril-shard-count"), "4");
  assert.equal(routedReq.headers.get("x-tendril-extra"), null);
  const keyVec = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const cidVec = Uint8Array.from({ length: 16 }, (_, i) => 0xf0 - i);
  assert.equal(ownerShard(keyVec, 8, HRW_DOMAINS.MAILBOX_V1), 0);
  assert.equal(ownerShard(keyVec, 8, HRW_DOMAINS.MAILBOX_V2), 2);
  assert.equal(ownerShard(cidVec, 8, HRW_DOMAINS.CONN_V1), 0);
  assert.equal(ownerShard(cidVec, 8, HRW_DOMAINS.CONN_V2), 0);
  assert.equal(ownerShard(keyVec, 8, HRW_DOMAINS.ISSUER_V1), 1);
});

test("cross-shard v1 and v2 register, standby, fast_open, classic accept with SQLite init_frame, and binary forwarding survive eviction", async () => {
  const h = createShardedHarness({ TENDRIL_RELAY_SHARDS: "4" });

  // v1 across 4 distinct shards: ownerK, listener, standby, dialer, acceptor.
  const v1Id = genEd25519Identity();
  const ownerK = ownerShard(v1Id.rawPub, 4);
  const lShard = (ownerK + 1) % 4;
  const sbShard = (ownerK + 2) % 4;
  const dShard = (ownerK + 3) % 4;
  const aShard = ownerK;

  const l = await h.connectToShard(lShard, "/v1/relay");
  await l.sendJson({
    op: "register",
    pub: v1Id.pubB64,
    sig: signV1Register(v1Id, HOST, l.challenge.nonce),
    fast_open: false,
  });
  assert.deepEqual(l.client.drainJson(), [{ op: "registered", pub: v1Id.pubB64 }]);

  const sb = await h.connectToShard(sbShard, "/v1/relay");
  await sb.sendJson({
    op: "standby",
    pub: v1Id.pubB64,
    sig: signV1Register(v1Id, HOST, sb.challenge.nonce),
  });
  assert.deepEqual(sb.client.drainJson(), [{ op: "standby_ready" }]);

  await h.evictAll();

  const fastInit = randomBytes(512);
  const cid1 = b64url(randomBytes(16));
  const d1 = await h.connectToShard(dShard, "/v1/relay");
  await d1.sendJson({
    op: "dial",
    target_pub: v1Id.pubB64,
    conn_id: cid1,
    init_frame: b64url(fastInit),
  });
  assert.deepEqual(sb.client.drainJson(), [{ op: "incoming", conn_id: cid1 }]);
  assert.deepEqual(Buffer.from(sb.client.drainAll()[0]), fastInit);
  assert.deepEqual(d1.client.drainJson(), [{ op: "ready", conn_id: cid1 }]);

  await h.evictAll();
  const ping = Uint8Array.from([1, 2, 3, 4]);
  const pong = Uint8Array.from([5, 6, 7, 8]);
  await d1.sendRaw(ping);
  assert.deepEqual(sb.client.drainAll(), [ping]);
  await sb.sendRaw(pong);
  assert.deepEqual(d1.client.drainAll(), [pong]);

  // Classic fallback with 65,521 B init_frame persisted on Owner(K), not in socket attachment.
  const maxInit = randomBytes(65_521);
  const cid2 = b64url(randomBytes(16));
  const d2 = await h.connectToShard(dShard, "/v1/relay");
  await d2.sendJson({
    op: "dial",
    target_pub: v1Id.pubB64,
    conn_id: cid2,
    init_frame: b64url(maxInit),
  });
  assert.ok(JSON.stringify(d2.server.deserializeAttachment()).length < 512);
  assert.equal(h.shard(ownerK).db.prepare("SELECT COUNT(*) AS c FROM dir_pending").get().c, 1);
  assert.deepEqual(l.client.drainJson(), [{ op: "incoming", conn_id: cid2 }]);

  await h.evictAll();

  const acc2 = await h.connectToShard(aShard, "/v1/relay");
  await acc2.sendJson({
    op: "accept",
    pub: v1Id.pubB64,
    conn_id: cid2,
    sig: signV1Accept(v1Id, HOST, acc2.challenge.nonce, cid2),
  });
  assert.deepEqual(acc2.client.drainJson(), [{ op: "ready", conn_id: cid2 }]);
  assert.deepEqual(Buffer.from(acc2.client.drainAll()[0]), maxInit);
  assert.deepEqual(d2.client.drainJson(), [{ op: "ready", conn_id: cid2 }]);
  assert.equal(h.shard(ownerK).db.prepare("SELECT COUNT(*) AS c FROM dir_pending").get().c, 0);

  // v2 fast_open true keeps init_frame inside Incoming across shards.
  const v2Id = genEd25519Identity();
  const v2Owner = ownerShard(v2Id.rawPub, 4, HRW_DOMAINS.MAILBOX_V2);
  const v2L = await h.connectToShard((v2Owner + 1) % 4, "/v2/relay");
  const epoch = v2L.challenge.epoch;
  await v2L.sendJson({
    op: "register",
    mailbox_id: v2Id.pubB64,
    epoch,
    sig: signV2Register(v2Id, HOST, v2L.challenge.nonce, epoch),
    fast_open: true,
  });
  assert.deepEqual(v2L.client.drainJson(), [
    { op: "registered", mailbox_id: v2Id.pubB64, epoch },
  ]);

  const v2Init = b64url(Uint8Array.from([0x11, 0x22, 0x33]));
  const v2Cid = b64url(randomBytes(16));
  const v2D = await h.connectToShard((v2Owner + 2) % 4, "/v2/relay");
  await v2D.sendJson({
    op: "dial",
    target_mailbox_id: v2Id.pubB64,
    epoch,
    conn_id: v2Cid,
    dial_token: b64url(randomBytes(32)),
    init_frame: v2Init,
  });
  const inc = v2L.client.drainJson();
  assert.equal(inc.length, 1);
  assert.equal(inc[0].op, "incoming");
  assert.equal(inc[0].init_frame, v2Init);

  const v2A = await h.connectToShard((v2Owner + 3) % 4, "/v2/relay");
  await v2A.sendJson({
    op: "accept",
    mailbox_id: v2Id.pubB64,
    epoch,
    conn_id: v2Cid,
    sig: signV2Accept(v2Id, HOST, v2A.challenge.nonce, v2Cid, epoch),
  });
  assert.deepEqual(v2A.client.drainJson(), [{ op: "ready", conn_id: v2Cid }]);
  assert.equal(v2A.client.drainAll().length, 0);
  assert.deepEqual(v2D.client.drainJson(), [{ op: "ready", conn_id: v2Cid }]);
});

test("cross-shard replaced displacement notifies N0 from N2, closes standbys, and fails pending dials offline", async () => {
  const h = createShardedHarness({ TENDRIL_RELAY_SHARDS: "4" });
  const listener = genEd25519Identity();

  const oldL = await h.connectToShard(0, "/v1/relay");
  await oldL.sendJson({
    op: "register",
    pub: listener.pubB64,
    sig: signV1Register(listener, HOST, oldL.challenge.nonce),
  });
  assert.deepEqual(oldL.client.drainJson(), [{ op: "registered", pub: listener.pubB64 }]);

  const pendingCid = b64url(randomBytes(16));
  const d = await h.connectToShard(1, "/v1/relay");
  await d.sendJson({ op: "dial", target_pub: listener.pubB64, conn_id: pendingCid });
  assert.deepEqual(oldL.client.drainJson(), [{ op: "incoming", conn_id: pendingCid }]);

  const nextL = await h.connectToShard(2, "/v1/relay");
  await nextL.sendJson({
    op: "register",
    pub: listener.pubB64,
    sig: signV1Register(listener, HOST, nextL.challenge.nonce),
  });
  assert.deepEqual(nextL.client.drainJson(), [{ op: "registered", pub: listener.pubB64 }]);
  assert.deepEqual(oldL.client.drainJson(), [{ op: "error", code: "replaced" }]);
  assert.notEqual(oldL.client.closed, null);
  assert.deepEqual(d.client.drainJson(), [{ op: "error", code: "offline" }]);
  assert.notEqual(d.client.closed, null);
  assert.equal(nextL.client.closed, null);
});

test("cross-shard unowned accept returns unauthorized without disturbing dial and withdrawn accept returns invalid_request", async () => {
  const h = createShardedHarness({ TENDRIL_RELAY_SHARDS: "4" });
  const victim = genEd25519Identity();
  const ownerK = ownerShard(victim.rawPub, 4);
  const attackerOtherOwner = identityWithOwnerNot(4, ownerK);
  const attackerSameOwner = identityWithOwner(4, ownerK);
  const cid = connIdWithOwnerNot(4, ownerK);
  const ownerCid = ownerShard(new Uint8Array(cid.raw), 4, HRW_DOMAINS.CONN_V1);

  const l = await h.connectToShard((ownerK + 1) % 4, "/v1/relay");
  await l.sendJson({
    op: "register",
    pub: victim.pubB64,
    sig: signV1Register(victim, HOST, l.challenge.nonce),
  });
  l.client.drainJson();

  const d = await h.connectToShard((ownerK + 2) % 4, "/v1/relay");
  await d.sendJson({ op: "dial", target_pub: victim.pubB64, conn_id: cid.b64 });
  assert.deepEqual(l.client.drainJson(), [{ op: "incoming", conn_id: cid.b64 }]);
  assert.equal(
    h.shard(ownerCid).db.prepare("SELECT COUNT(*) AS c FROM dir_conn_index").get().c,
    1,
  );

  // Attacker whose key hashes to a different owner shard.
  const bad1 = await h.connectToShard(3, "/v1/relay");
  await bad1.sendJson({
    op: "accept",
    pub: attackerOtherOwner.pubB64,
    conn_id: cid.b64,
    sig: signV1Accept(attackerOtherOwner, HOST, bad1.challenge.nonce, cid.b64),
  });
  assert.deepEqual(bad1.client.drainJson(), [{ op: "error", code: "unauthorized" }]);

  // Attacker whose key hashes to the same owner shard as victim.
  const bad2 = await h.connectToShard(0, "/v1/relay");
  await bad2.sendJson({
    op: "accept",
    pub: attackerSameOwner.pubB64,
    conn_id: cid.b64,
    sig: signV1Accept(attackerSameOwner, HOST, bad2.challenge.nonce, cid.b64),
  });
  assert.deepEqual(bad2.client.drainJson(), [{ op: "error", code: "unauthorized" }]);
  assert.equal(d.client.closed, null);

  // Victim accepts cleanly after failed hijack attempts.
  const okAcc = await h.connectToShard((ownerK + 3) % 4, "/v1/relay");
  await okAcc.sendJson({
    op: "accept",
    pub: victim.pubB64,
    conn_id: cid.b64,
    sig: signV1Accept(victim, HOST, okAcc.challenge.nonce, cid.b64),
  });
  assert.deepEqual(okAcc.client.drainJson(), [{ op: "ready", conn_id: cid.b64 }]);
  assert.deepEqual(d.client.drainJson(), [{ op: "ready", conn_id: cid.b64 }]);
  assert.equal(
    h.shard(ownerCid).db.prepare("SELECT COUNT(*) AS c FROM dir_conn_index").get().c,
    0,
  );

  // Withdrawn pending dial is eagerly deleted from dir_conn_index and returns invalid_request.
  const cid2 = connIdWithOwnerNot(4, ownerK);
  const d2 = await h.connectToShard((ownerK + 2) % 4, "/v1/relay");
  await d2.sendJson({ op: "dial", target_pub: victim.pubB64, conn_id: cid2.b64 });
  l.client.drainJson();
  await d2.disconnect();
  assert.equal(
    h.shard(ownerShard(new Uint8Array(cid2.raw), 4, HRW_DOMAINS.CONN_V1))
      .db.prepare("SELECT COUNT(*) AS c FROM dir_conn_index")
      .get().c,
    0,
  );
  const late = await h.connectToShard(3, "/v1/relay");
  await late.sendJson({
    op: "accept",
    pub: attackerOtherOwner.pubB64,
    conn_id: cid2.b64,
    sig: signV1Accept(attackerOtherOwner, HOST, late.challenge.nonce, cid2.b64),
  });
  assert.deepEqual(late.client.drainJson(), [{ op: "error", code: "invalid_request" }]);
});

test("Option 1A auth_scope=all rejects unauthenticated dial at ingress with zero cross-shard RPCs", async () => {
  const secret = "sharded-hmac-secret";
  const h = createShardedHarness({
    TENDRIL_RELAY_SHARDS: "4",
    TENDRIL_RELAY_AUTH_SECRET: secret,
    TENDRIL_RELAY_AUTH_SCOPE: "all",
  });
  const target = genEd25519Identity();
  h.clearRpcLog();

  const d = await h.connectToShard(1, "/v1/relay");
  await d.sendJson({
    op: "dial",
    target_pub: target.pubB64,
    conn_id: b64url(randomBytes(16)),
    init_frame: "",
  });
  assert.deepEqual(d.client.drainJson(), [{ op: "error", code: "unauthorized" }]);
  assert.equal(h.rpcLog.length, 0);

  const dAuth = await h.connectToShard(2, "/v1/relay");
  await dAuth.sendJson({
    op: "dial",
    target_pub: target.pubB64,
    conn_id: b64url(randomBytes(16)),
    auth: computeHmacAuth(secret, "dial", HOST, dAuth.challenge.nonce, target.rawPub),
  });
  assert.deepEqual(dAuth.client.drainJson(), [{ op: "error", code: "offline" }]);
});

test("cross-shard delegated meeting quotas and 262144 B bidirectional cap survive eviction", async () => {
  const issuerA = genEd25519Identity();
  const issuerB = genEd25519Identity();
  const h = createShardedHarness({
    TENDRIL_RELAY_SHARDS: "4",
    TENDRIL_RELAY_ALLOW_MAILBOXES: `${issuerA.pubB64},${issuerB.pubB64}`,
    TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "true",
    TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA: "1",
    TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS: "2",
  });

  const k1 = genEd25519Identity();
  const k2 = genEd25519Identity();
  const ownerK1 = ownerShard(k1.rawPub, 4);
  const lShard = (ownerK1 + 1) % 4;
  const dShard = (ownerK1 + 2) % 4;
  const aShard = (ownerK1 + 3) % 4;

  const ctrl = await h.connectToShard(lShard, "/v1/relay");
  await ctrl.sendJson({
    op: "register",
    pub: k1.pubB64,
    sig: signV1Register(k1, HOST, ctrl.challenge.nonce),
    auth: meetingTicket(issuerA, k1),
    fast_open: true,
  });
  assert.deepEqual(ctrl.client.drainJson(), [{ op: "registered", pub: k1.pubB64 }]);

  // Standby denied on delegated registration across shards.
  const sb = await h.connectToShard(aShard, "/v1/relay");
  await sb.sendJson({
    op: "standby",
    pub: k1.pubB64,
    sig: signV1Register(k1, HOST, sb.challenge.nonce),
  });
  assert.deepEqual(sb.client.drainJson(), [{ op: "error", code: "unauthorized" }]);

  // Live quota = 1 blocks a second key for issuerA.
  const blocked = await h.connectToShard(aShard, "/v1/relay");
  await blocked.sendJson({
    op: "register",
    pub: k2.pubB64,
    sig: signV1Register(k2, HOST, blocked.challenge.nonce),
    auth: meetingTicket(issuerA, k2),
  });
  assert.deepEqual(blocked.client.drainJson(), [{ op: "error", code: "rate_limited" }]);

  // Dial carrying init_frame is refused with bad_request.
  const badInit = await h.connectToShard(dShard, "/v1/relay");
  await badInit.sendJson({
    op: "dial",
    target_pub: k1.pubB64,
    conn_id: b64url(randomBytes(16)),
    init_frame: b64url(Uint8Array.from([1, 2])),
  });
  assert.deepEqual(badInit.client.drainJson(), [{ op: "error", code: "bad_request" }]);

  const cid = b64url(randomBytes(16));
  const d = await h.connectToShard(dShard, "/v1/relay");
  await d.sendJson({ op: "dial", target_pub: k1.pubB64, conn_id: cid });
  assert.deepEqual(ctrl.client.drainJson(), [{ op: "incoming", conn_id: cid }]);

  await h.evictAll();

  const acc = await h.connectToShard(aShard, "/v1/relay");
  await acc.sendJson({
    op: "accept",
    pub: k1.pubB64,
    conn_id: cid,
    sig: signV1Accept(k1, HOST, acc.challenge.nonce, cid),
    auth: meetingTicket(issuerA, k1),
  });
  assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: cid }]);
  assert.deepEqual(d.client.drainJson(), [{ op: "ready", conn_id: cid }]);

  // Closing control socket keeps live(I) held while the stream is running.
  await ctrl.disconnect();
  await h.evictAll();

  const stillHeld = await h.connectToShard(lShard, "/v1/relay");
  await stillHeld.sendJson({
    op: "register",
    pub: k2.pubB64,
    sig: signV1Register(k2, HOST, stillHeld.challenge.nonce),
    auth: meetingTicket(issuerA, k2),
  });
  assert.deepEqual(stillHeld.client.drainJson(), [{ op: "error", code: "rate_limited" }]);

  // Tombstone binding rejects issuerB until registration deadline.
  const wrongIssuer = await h.connectToShard(lShard, "/v1/relay");
  await wrongIssuer.sendJson({
    op: "register",
    pub: k1.pubB64,
    sig: signV1Register(k1, HOST, wrongIssuer.challenge.nonce),
    auth: meetingTicket(issuerB, k1),
  });
  assert.deepEqual(wrongIssuer.client.drainJson(), [{ op: "error", code: "unauthorized" }]);

  // Verify eviction overcharges unpersisted bytes conservatively without restoring budget.
  await d.sendRaw(frame(20_000));
  await d.sendRaw(frame(1_000));
  assert.equal(acc.client.drainAll().length, 2);
  await h.evictAll();
  const dBridge = Array.from(h.shard(dShard).core.bridges.values())[0];
  const aBridge = Array.from(h.shard(aShard).core.bridges.values())[0];
  assert.ok(dBridge.sentBytes >= 20_000 + 16_384);
  assert.ok(aBridge.deliveredBytes >= 20_000 + 16_384);

  // Disconnecting the running stream releases live(I) so issuerA can admit k2.
  await d.disconnect();
  const ctrl2 = await h.connectToShard(lShard, "/v1/relay");
  await ctrl2.sendJson({
    op: "register",
    pub: k2.pubB64,
    sig: signV1Register(k2, HOST, ctrl2.challenge.nonce),
    auth: meetingTicket(issuerA, k2),
  });
  assert.deepEqual(ctrl2.client.drainJson(), [{ op: "registered", pub: k2.pubB64 }]);

  const cid2 = b64url(randomBytes(16));
  const d2 = await h.connectToShard(dShard, "/v1/relay");
  await d2.sendJson({ op: "dial", target_pub: k2.pubB64, conn_id: cid2 });
  assert.deepEqual(ctrl2.client.drainJson(), [{ op: "incoming", conn_id: cid2 }]);
  const acc2 = await h.connectToShard(aShard, "/v1/relay");
  await acc2.sendJson({
    op: "accept",
    pub: k2.pubB64,
    conn_id: cid2,
    sig: signV1Accept(k2, HOST, acc2.challenge.nonce, cid2),
    auth: meetingTicket(issuerA, k2),
  });
  assert.deepEqual(acc2.client.drainJson(), [{ op: "ready", conn_id: cid2 }]);
  assert.deepEqual(d2.client.drainJson(), [{ op: "ready", conn_id: cid2 }]);

  // Bidirectional 262,144 B cap: 4 * 65521 + 60 allowed, next byte closed without forwarding.
  for (let i = 0; i < 4; i += 1) {
    await d2.sendRaw(frame(65_521));
  }
  assert.equal(acc2.client.drainAll().length, 4);
  await acc2.sendRaw(frame(60, 0xcd));
  assert.equal(d2.client.drainAll().length, 1);
  await d2.sendRaw(frame(1));
  assert.deepEqual(acc2.client.drainAll(), []);
  assert.equal(d2.client.closed?.code, 1000);
  assert.equal(acc2.client.closed?.code, 1000);

  // Past registration deadline, tombstone clears and issuerB can register k1.
  h.setNow(REG_DEADLINE_MS);
  await h.triggerAllAlarms();
  const rebound = await h.connectToShard(lShard, "/v1/relay");
  await rebound.sendJson({
    op: "register",
    pub: k1.pubB64,
    sig: signV1Register(k1, HOST, rebound.challenge.nonce),
    auth: meetingTicket(issuerB, k1, NOW_UNIX + 400, NOW_UNIX + 1000),
  });
  assert.deepEqual(rebound.client.drainJson(), [{ op: "registered", pub: k1.pubB64 }]);
});

test("cross-shard slow reader propagates close 1001 to remote sender without affecting healthy stream", async () => {
  const h = createShardedHarness({ TENDRIL_RELAY_SHARDS: "4" });
  const listener = genEd25519Identity();
  const ownerK = ownerShard(listener.rawPub, 4);
  const dShard = (ownerK + 1) % 4;
  const aShard = (ownerK + 2) % 4;

  const l = await h.connectToShard(ownerK, "/v1/relay");
  await l.sendJson({
    op: "register",
    pub: listener.pubB64,
    sig: signV1Register(listener, HOST, l.challenge.nonce),
  });
  l.client.drainJson();

  const openPair = async () => {
    const cid = b64url(randomBytes(16));
    const d = await h.connectToShard(dShard, "/v1/relay");
    await d.sendJson({ op: "dial", target_pub: listener.pubB64, conn_id: cid });
    l.client.drainJson();
    const a = await h.connectToShard(aShard, "/v1/relay");
    await a.sendJson({
      op: "accept",
      pub: listener.pubB64,
      conn_id: cid,
      sig: signV1Accept(listener, HOST, a.challenge.nonce, cid),
    });
    d.client.drainJson();
    a.client.drainJson();
    return { d, a };
  };

  const slow = await openPair();
  const healthy = await openPair();

  slow.a.server.bufferedAmount = 48 * 1024 * 1024 + 1;
  await slow.d.sendRaw(Uint8Array.from([0xaa]));
  assert.deepEqual(slow.d.client.closed, { code: 1001, reason: "slow reader" });
  assert.deepEqual(slow.a.client.closed, { code: 1001, reason: "slow reader" });

  const okPayload = Uint8Array.from([0xbb, 0xcc]);
  await healthy.d.sendRaw(okPayload);
  assert.deepEqual(healthy.a.client.drainAll(), [okPayload]);
  assert.equal(healthy.d.client.closed, null);
  assert.equal(healthy.a.client.closed, null);
  const frameRpcs = h.rpcLog.filter((r) => r.path === "/internal/peer/frame");
  assert.ok(frameRpcs.length > 0);
  for (const r of frameRpcs) {
    assert.equal(r.headers["x-tendril-delivered-bytes"], undefined);
  }
});

test("PF1 expired cross-shard meeting bridge releases live(I) on wake and via stream_deadline_ms", async () => {
  const issuer = genEd25519Identity();
  const h = createShardedHarness({
    TENDRIL_RELAY_SHARDS: "4",
    TENDRIL_RELAY_ALLOW_MAILBOXES: issuer.pubB64,
    TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "true",
    TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA: "1",
    TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS: "4",
  });
  const k1 = genEd25519Identity();
  const k2 = genEd25519Identity();
  const ownerK1 = ownerShard(k1.rawPub, 4);
  const ownerI = ownerShard(issuer.rawPub, 4, HRW_DOMAINS.ISSUER_V1);
  const lShard = (ownerK1 + 1) % 4;
  const dShard = (ownerK1 + 2) % 4;
  const aShard = (ownerK1 + 3) % 4;

  const ctrl = await h.connectToShard(lShard, "/v1/relay");
  await ctrl.sendJson({
    op: "register",
    pub: k1.pubB64,
    sig: signV1Register(k1, HOST, ctrl.challenge.nonce),
    auth: meetingTicket(issuer, k1),
  });
  assert.deepEqual(ctrl.client.drainJson(), [{ op: "registered", pub: k1.pubB64 }]);

  const cid = b64url(randomBytes(16));
  const d = await h.connectToShard(dShard, "/v1/relay");
  await d.sendJson({ op: "dial", target_pub: k1.pubB64, conn_id: cid });
  ctrl.client.drainJson();
  const acc = await h.connectToShard(aShard, "/v1/relay");
  await acc.sendJson({
    op: "accept",
    pub: k1.pubB64,
    conn_id: cid,
    sig: signV1Accept(k1, HOST, acc.challenge.nonce, cid),
    auth: meetingTicket(issuer, k1),
  });
  d.client.drainJson();
  acc.client.drainJson();
  await ctrl.disconnect();

  const liveRow = h
    .shard(ownerI)
    .db.prepare("SELECT stream_running, stream_deadline_ms FROM dir_meeting_live")
    .get();
  assert.equal(liveRow.stream_running, 1);
  assert.equal(liveRow.stream_deadline_ms, NOW_MS + 60_000);

  // Advance past the 60 s stream deadline, evict only dialer shard, and flush waitUntil cleanup.
  h.setNow(NOW_MS + 60_000);
  await h.evictShard(dShard);
  await h.flushBackground();
  assert.equal(d.client.closed?.code, 1000);
  assert.equal(acc.client.closed?.code, 1000);

  const next = await h.connectToShard(lShard, "/v1/relay");
  await next.sendJson({
    op: "register",
    pub: k2.pubB64,
    sig: signV1Register(k2, HOST, next.challenge.nonce),
    auth: meetingTicket(issuer, k2, NOW_UNIX + 40, NOW_UNIX + 640),
  });
  assert.deepEqual(next.client.drainJson(), [{ op: "registered", pub: k2.pubB64 }]);
});

test("PF2 early frame on standby fast_open waits for dialer promotion and delivers after ready", async () => {
  const h = createShardedHarness({ TENDRIL_RELAY_SHARDS: "4" });
  const listener = genEd25519Identity();
  const ownerK = ownerShard(listener.rawPub, 4);
  const dShard = (ownerK + 1) % 4;

  const d = await h.connectToShard(dShard, "/v1/relay");
  const dCore = h.shard(dShard).core;
  const socketId = `${dShard}:earlytest01`;
  dCore.socketsById.set(socketId, d.server);
  d.server.serializeAttachment({
    state: "dialing_rpc",
    isV2: false,
    host: HOST,
    ip: "v4:198.51.100.1",
    keyHex: Buffer.from(listener.rawPub).toString("hex"),
    connIdHex: "00".repeat(16),
    connIdB64: b64url(new Uint8Array(16)),
    socketId,
    ownerShard: ownerK,
    connOwnerShard: ownerK,
  });

  const earlyFrame = Uint8Array.from([0xde, 0xad, 0xbe, 0xef]);
  const framePromise = dCore._handleInternalPeerFrame(socketId, earlyFrame);

  // Promote dialer and deliver ready before resolving promotion waiter.
  dCore._promoteCrossShardBridge(
    d.server,
    false,
    Buffer.from(listener.rawPub).toString("hex"),
    "v4:198.51.100.1",
    socketId,
    "0:bridge01",
    "dialer",
    (ownerK + 2) % 4,
    "2:sb01",
    ownerK,
    null,
  );
  dCore._sendJson(d.server, { op: "ready", conn_id: b64url(new Uint8Array(16)) });
  dCore._resolvePromotionWaiter(socketId, true);

  const frameRes = await framePromise;
  assert.equal(frameRes.ok, true);
  assert.deepEqual(d.client.drainJson(), [{ op: "ready", conn_id: b64url(new Uint8Array(16)) }]);
  assert.deepEqual(d.client.drainAll(), [earlyFrame]);
});

test("PF3 unexpected message unregisters listener and PF4 throwing RPC cleans up dir_pending and ingress socket", async () => {
  const h = createShardedHarness({ TENDRIL_RELAY_SHARDS: "4" });
  const listener = genEd25519Identity();
  const ownerK = ownerShard(listener.rawPub, 4);
  const lShard = (ownerK + 1) % 4;
  const dShard = (ownerK + 2) % 4;

  const l = await h.connectToShard(lShard, "/v1/relay");
  await l.sendJson({
    op: "register",
    pub: listener.pubB64,
    sig: signV1Register(listener, HOST, l.challenge.nonce),
  });
  assert.deepEqual(l.client.drainJson(), [{ op: "registered", pub: listener.pubB64 }]);
  assert.equal(h.shard(ownerK).db.prepare("SELECT COUNT(*) AS c FROM dir_mailboxes").get().c, 1);

  await l.sendRaw("unexpected");
  assert.equal(l.client.closed?.code, 1008);
  assert.equal(h.shard(ownerK).db.prepare("SELECT COUNT(*) AS c FROM dir_mailboxes").get().c, 0);

  // Re-register and force conn_put RPC failure during classic dial.
  const l2 = await h.connectToShard(lShard, "/v1/relay");
  await l2.sendJson({
    op: "register",
    pub: listener.pubB64,
    sig: signV1Register(listener, HOST, l2.challenge.nonce),
  });
  l2.client.drainJson();

  const cid = connIdWithOwnerNot(4, ownerK);
  const ownerCid = ownerShard(new Uint8Array(cid.raw), 4, HRW_DOMAINS.CONN_V1);
  const ownerCidCore = h.shard(ownerCid).core;
  const origConnPut = ownerCidCore._dirConnPut.bind(ownerCidCore);
  ownerCidCore._dirConnPut = () => {
    throw new Error("simulated conn_put outage");
  };

  const d = await h.connectToShard(dShard, "/v1/relay");
  await d.sendJson({ op: "dial", target_pub: listener.pubB64, conn_id: cid.b64 });
  assert.deepEqual(d.client.drainJson(), [{ op: "error", code: "offline" }]);
  assert.equal(h.shard(ownerK).db.prepare("SELECT COUNT(*) AS c FROM dir_pending").get().c, 0);
  ownerCidCore._dirConnPut = origConnPut;

  // Force unhandled throw from Owner(K) RPC and confirm webSocketMessage closes with offline.
  const ownerKCore = h.shard(ownerK).core;
  const origDirDial = ownerKCore._dirDial.bind(ownerKCore);
  ownerKCore._dirDial = async () => {
    throw new Error("simulated owner outage");
  };
  const d2 = await h.connectToShard(dShard, "/v1/relay");
  await d2.sendJson({ op: "dial", target_pub: listener.pubB64, conn_id: cid.b64 });
  assert.deepEqual(d2.client.drainJson(), [{ op: "error", code: "offline" }]);
  assert.notEqual(d2.client.closed, null);
  ownerKCore._dirDial = origDirDial;
});

test("W5 register binding unauthorized beats local capacity_exceeded and W8 idle wakes charge 0 B", async () => {
  const issuer = genEd25519Identity();
  const meetingKey = genEd25519Identity();
  const fillerKey = genEd25519Identity();
  const h = createShardedHarness({
    TENDRIL_RELAY_SHARDS: "4",
    TENDRIL_RELAY_ALLOW_MAILBOXES: `${issuer.pubB64},${fillerKey.pubB64}`,
    TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "true",
    TENDRIL_RELAY_MAX_MAILBOXES: "1",
  });
  const ownerK = ownerShard(meetingKey.rawPub, 4, HRW_DOMAINS.MAILBOX_V1);
  const lShard = (ownerK + 1) % 4;
  const fullShard = (ownerK + 2) % 4;
  const dShard = (ownerK + 3) % 4;

  // Bind meetingKey via delegated ticket, then drop control socket so tombstone persists.
  const l = await h.connectToShard(lShard, "/v1/relay");
  await l.sendJson({
    op: "register",
    pub: meetingKey.pubB64,
    sig: signV1Register(meetingKey, HOST, l.challenge.nonce),
    auth: meetingTicket(issuer, meetingKey),
  });
  assert.equal(l.client.drainJson()[0].op, "registered");
  await l.disconnect();

  // Fill fullShard's local max_mailboxes=1 slot with fillerKey.
  const f = await h.connectToShard(fullShard, "/v1/relay");
  await f.sendJson({
    op: "register",
    pub: fillerKey.pubB64,
    sig: signV1Register(fillerKey, HOST, f.challenge.nonce),
  });
  assert.equal(f.client.drainJson()[0].op, "registered");

  // Non-delegated register of bound meetingKey on fullShard must return unauthorized, not capacity_exceeded.
  const hijack = await h.connectToShard(fullShard, "/v1/relay");
  await hijack.sendJson({
    op: "register",
    pub: meetingKey.pubB64,
    sig: signV1Register(meetingKey, HOST, hijack.challenge.nonce),
  });
  assert.deepEqual(hijack.client.drainJson(), [{ op: "error", code: "unauthorized" }]);
  await f.disconnect();

  // Open a cross-shard delegated meeting bridge and wake both shards 10 times with 0 bytes sent.
  const l2 = await h.connectToShard(lShard, "/v1/relay");
  await l2.sendJson({
    op: "register",
    pub: meetingKey.pubB64,
    sig: signV1Register(meetingKey, HOST, l2.challenge.nonce),
    auth: meetingTicket(issuer, meetingKey),
  });
  assert.equal(l2.client.drainJson()[0].op, "registered");
  const cid = connIdWithOwnerNot(4, ownerK, HRW_DOMAINS.CONN_V1);
  const d = await h.connectToShard(dShard, "/v1/relay");
  await d.sendJson({ op: "dial", target_pub: meetingKey.pubB64, conn_id: cid.b64 });
  assert.equal(l2.client.drainJson()[0].op, "incoming");
  const a = await h.connectToShard(ownerK, "/v1/relay");
  await a.sendJson({
    op: "accept",
    pub: meetingKey.pubB64,
    sig: signV1Accept(meetingKey, HOST, a.challenge.nonce, cid.b64),
    conn_id: cid.b64,
    auth: meetingTicket(issuer, meetingKey),
  });
  assert.equal(a.client.drainJson()[0].op, "ready");
  assert.equal(d.client.drainJson()[0].op, "ready");

  for (let i = 0; i < 10; i += 1) {
    await h.evictShard(dShard);
    await h.evictShard(ownerK);
  }
  // Full 262144 B transfer must still succeed after 10 idle wakes (0 B idle penalty).
  for (let i = 0; i < 4; i += 1) {
    await d.sendRaw(frame(65_521, 0x20 + i));
  }
  assert.equal(a.client.drainAll().reduce((sum, b) => sum + b.byteLength, 0), 4 * 65_521);
  await d.disconnect();
  await a.disconnect();
  await l2.disconnect();
});
