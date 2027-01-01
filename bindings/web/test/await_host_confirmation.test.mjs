import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { TendrilWebClient, initTendril } from "../src/index.js";
import { spawnPeer, spawnRelay } from "./live_peer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WASM_PATH = path.resolve(__dirname, "..", "pkg", "tendril_wasm_bg.wasm");

test.before(async () => {
  await initTendril({ module_or_path: fs.readFileSync(WASM_PATH) });
});

function codedErr(code, message = code, extra = {}) {
  const err = new Error(message);
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function makeClientWithSequence(outcomes, nowRef) {
  const client = Object.create(TendrilWebClient.prototype);
  let idx = 0;
  let calls = 0;
  client.connectV2 = async () => {
    calls += 1;
    const item = outcomes[Math.min(idx, outcomes.length - 1)];
    idx += 1;
    if (typeof item === "function") {
      return item({ call: calls, nowRef });
    }
    if (item instanceof Error) {
      throw item;
    }
    return item;
  };
  return { client, getCalls: () => calls };
}

test("awaitHostConfirmation retries refused_pending and wakeable misses then succeeds", async () => {
  const nowRef = { value: 1000 };
  const fakeSession = { ok: true };
  const { client, getCalls } = makeClientWithSequence(
    [
      codedErr("refused_pending", "pending", { committed: false }),
      codedErr("relay_offline", "offline", { committed: false }),
      fakeSession,
    ],
    nowRef
  );

  const got = await client.awaitHostConfirmation({
    targetHostId: "host-a",
    timeoutMs: 30000,
    nowMs: () => nowRef.value,
  });
  assert.equal(got, fakeSession);
  assert.equal(getCalls(), 3);
});

test("awaitHostConfirmation retries host_key_unverified within 11s decoy window without extending it", async () => {
  const nowRef = { value: 0 };
  const fakeSession = { ok: true };
  const { client, getCalls } = makeClientWithSequence(
    [
      ({ nowRef: t }) => {
        t.value = 500;
        throw codedErr("refused_pending", "pending", { committed: false });
      },
      ({ nowRef: t }) => {
        t.value = 5000;
        throw codedErr("host_key_unverified", "decoy", { committed: false });
      },
      ({ nowRef: t }) => {
        t.value = 11499;
        throw codedErr("host_key_unverified", "decoy-edge", { committed: false });
      },
      fakeSession,
    ],
    nowRef
  );

  const got = await client.awaitHostConfirmation({
    targetHostId: "host-b",
    timeoutMs: 60000,
    nowMs: () => nowRef.value,
  });
  assert.equal(got, fakeSession);
  assert.equal(getCalls(), 4);

  // Outside 11 s from last refused_pending (not extended by intervening decoy errors): fails closed.
  const expiredClock = { value: 0 };
  const expired = makeClientWithSequence(
    [
      ({ nowRef: t }) => {
        t.value = 1000;
        throw codedErr("refused_pending", "pending", { committed: false });
      },
      ({ nowRef: t }) => {
        t.value = 6000;
        throw codedErr("host_key_unverified", "decoy-1", { committed: false });
      },
      ({ nowRef: t }) => {
        t.value = 12001;
        throw codedErr("host_key_unverified", "past-window", { committed: false });
      },
      fakeSession,
    ],
    expiredClock
  );
  await assert.rejects(
    () =>
      expired.client.awaitHostConfirmation({
        targetHostId: "host-b",
        timeoutMs: 60000,
        nowMs: () => expiredClock.value,
      }),
    (err) => err?.code === "host_key_unverified"
  );
  assert.equal(expired.getCalls(), 3);
});

test("awaitHostConfirmation stops immediately on fatal refusals, security errors, committed errors, abort, and deadline", async () => {
  const nonRetryable = [
    codedErr("refused_revoked", "revoked", { committed: false }),
    codedErr("refused", "other", { committed: false }),
    codedErr("refused_pending", "committed-pending", { committed: true }),
    codedErr("peer_revoked", "peer revoked", { committed: false }),
    codedErr("peer_not_found", "missing", { committed: false }),
    codedErr("relay_offline", "mixed", {
      committed: false,
      _failureCodes: ["relay_offline", "refused_revoked"],
    }),
  ];

  for (const err of nonRetryable) {
    const { client, getCalls } = makeClientWithSequence([err], { value: 0 });
    await assert.rejects(
      () => client.awaitHostConfirmation({ targetHostId: "host-c", timeoutMs: 30000 }),
      (got) => got === err
    );
    assert.equal(getCalls(), 1, `expected 1 call for ${err.code}: ${err.message}`);
  }

  // Already aborted signal exits before calling connectV2.
  const ac = new AbortController();
  ac.abort();
  const aborted = makeClientWithSequence([{ ok: true }], { value: 0 });
  await assert.rejects(
    () =>
      aborted.client.awaitHostConfirmation({
        targetHostId: "host-c",
        timeoutMs: 30000,
        signal: ac.signal,
      }),
    (err) => err?.code === "closed"
  );
  assert.equal(aborted.getCalls(), 0);

  // Deadline smaller than retry delay returns the last error without sleeping past deadline.
  const nowRef = { value: 0 };
  const tight = makeClientWithSequence(
    [codedErr("refused_pending", "pending", { committed: false })],
    nowRef
  );
  await assert.rejects(
    () =>
      tight.client.awaitHostConfirmation({
        targetHostId: "host-c",
        timeoutMs: 500,
        nowMs: () => nowRef.value,
      }),
    (err) => err?.code === "refused_pending"
  );
  assert.equal(tight.getCalls(), 1);
});

test("awaitHostConfirmation aborts mid-connect and closes a late resolved session", async () => {
  let closed = false;
  let resolveDial;
  const client = Object.create(TendrilWebClient.prototype);
  client.connectV2 = () =>
    new Promise((resolve) => {
      resolveDial = resolve;
    });

  const ac = new AbortController();
  const waitP = client.awaitHostConfirmation({
    targetHostId: "host-abort",
    timeoutMs: 30000,
    signal: ac.signal,
  });
  setTimeout(() => ac.abort(), 10);

  await assert.rejects(() => waitP, (err) => err?.code === "closed");
  resolveDial({
    close: async () => {
      closed = true;
    },
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(closed, true);
});

test("live: awaitHostConfirmation retries real relay_offline until host starts /v2/relay and confirms", async () => {
  const relay = await spawnRelay();
  const peer = spawnPeer();
  const client = await TendrilWebClient.create({ hostId: "web-await-cli" });
  const v2Url = relay.wsUrl.replace("/v1/relay", "/v2/relay");
  let sess = null;
  try {
    const init = await peer.call({ op: "init", host_id: "web-await-host" });
    await peer.call({ op: "serve_relay", relay_url: relay.wsUrl, expected_host: "127.0.0.1" });
    const code = (await peer.call({ op: "issue_code", kind: "remote" })).code;
    const pairPromise = peer.call({ op: "pair_v2_accept", timeout_ms: 10000 });
    const bound = await client.pairV2({
      relayUrl: relay.wsUrl,
      targetPub: init.relay_pub,
      expectedHost: "127.0.0.1",
      code,
      allowInsecureWs: true,
    });
    const hostBound = await pairPromise;
    await client.confirmPeer("web-await-host", bound.sas);

    // Attempt 1 hits real relay_offline because host has not started serve_relay_v2 yet.
    const hostFlow = (async () => {
      await new Promise((r) => setTimeout(r, 400));
      await peer.call({ op: "serve_relay_v2", relay_url: v2Url, expected_host: "127.0.0.1" });
      await new Promise((r) => setTimeout(r, 150));
      await peer.call({ op: "confirm", peer_id: hostBound.device_id, sas: hostBound.sas });
      return peer.call({ op: "accept_v2", timeout_ms: 15000 });
    })();

    sess = await client.awaitHostConfirmation({
      targetHostId: "web-await-host",
      relayUrl: v2Url,
      expectedHost: "127.0.0.1",
      allowInsecureWs: true,
      useRelayV2: true,
      timeoutMs: 25000,
    });
    await hostFlow;
    assert.match(sess.peerDeviceId, /^dev_/);
  } finally {
    if (sess) await sess.close().catch(() => {});
    peer.close();
    relay.child.kill();
  }
});
