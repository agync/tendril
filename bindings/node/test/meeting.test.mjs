import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Worker } from "node:worker_threads";
import test from "node:test";
import { fileURLToPath } from "node:url";

import tendril from "../index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..", "..");
const RELAY_BIN = path.join(ROOT, "target", "debug", "tendril-relay");
const MEETING = JSON.parse(
  fs.readFileSync(path.join(ROOT, "spec", "vectors", "meeting.json"), "utf8")
);
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function ensureRelayBin() {
  if (!fs.existsSync(RELAY_BIN)) {
    const res = spawnSync("cargo", ["build", "-p", "tendril-relay", "--bin", "tendril-relay"], {
      cwd: ROOT,
      stdio: "inherit",
    });
    assert.equal(res.status, 0, "failed to build tendril-relay");
  }
}

function stripAnsi(s) {
  return s.replace(/\x1b\[[0-9;]*m/g, "");
}

/** A loopback relay that admits `issuerPubB64` and, with `meeting`, delegated meeting tickets. */
function spawnRelay(issuerPubB64, { meeting = true } = {}) {
  ensureRelayBin();
  const args = ["--listen", "127.0.0.1:0", "--host", "127.0.0.1", "--allow-mailbox", issuerPubB64];
  if (meeting) {
    args.push("--delegated-meeting-tickets");
  }
  return new Promise((resolve, reject) => {
    const child = spawn(RELAY_BIN, args, {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, RUST_LOG: "info" },
    });
    let acc = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`tendril-relay startup timed out: ${acc}`));
    }, 15000);
    const onData = (chunk) => {
      acc += stripAnsi(chunk.toString("utf8"));
      const m = acc.match(/ws:\/\/127\.0\.0\.1:(\d+)\/v1\/relay/);
      if (m) {
        clearTimeout(timer);
        resolve({ child, url: m[0] });
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`tendril-relay exited early (${code}): ${acc}`));
    });
  });
}

function issuerPubOfSeed(seed) {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const spki = crypto.createPublicKey(key).export({ format: "der", type: "spki" });
  return spki.subarray(spki.length - 32).toString("base64url");
}

function relayKeyOf(endpoint) {
  return JSON.parse(endpoint.infoJson()).relay_pub;
}

async function rejectsWithCode(promise, code) {
  await assert.rejects(promise, (err) => {
    assert.equal(err.code, code, `unexpected error: ${err.message}`);
    return true;
  });
}

function closeSilently(...endpoints) {
  for (const ep of endpoints) {
    try {
      ep.close();
    } catch {}
  }
}

test("meetingMailboxPub replays every derivation vector, host and URL kinds", async () => {
  assert.ok(MEETING.derivations.length >= 10);
  for (const v of MEETING.derivations) {
    const pub =
      v.relay_host_input_kind === "url"
        ? await tendril.meetingMailboxPubForUrl(v.code, v.relay_host_input, v.epoch)
        : await tendril.meetingMailboxPub(v.code, v.relay_host_input, v.epoch);
    assert.ok(Buffer.isBuffer(pub), v.name);
    assert.equal(pub.toString("hex"), v.mailbox_pub_hex, v.name);
  }
});

test("meetingMailboxPub replays the rejection vectors with their stable codes", async () => {
  for (const v of MEETING.rejections) {
    await rejectsWithCode(
      tendril.meetingMailboxPub(v.code, "relay.example.com", 2000000),
      v.expected_error
    );
  }
  for (const v of MEETING.host_rejections) {
    const call =
      v.input_kind === "url"
        ? tendril.meetingMailboxPubForUrl("TND-4F9K-22XQ-8N3P", v.relay_host_input, 2000000)
        : tendril.meetingMailboxPub("TND-4F9K-22XQ-8N3P", v.relay_host_input, 2000000);
    await rejectsWithCode(call, v.expected_error);
  }
});

test("meetingMailboxPub rejects an epoch that is not a safe integer", async () => {
  for (const epoch of [-1, 1.5, 2 ** 53]) {
    await assert.rejects(tendril.meetingMailboxPub("TND-4F9K-22XQ-8N3P", "relay.example.com", epoch));
  }
});

test("no export carries the meeting key, the mailbox secret or the seed", () => {
  const names = [
    ...Object.keys(tendril),
    ...Object.getOwnPropertyNames(tendril.Endpoint.prototype),
  ];
  for (const name of names) {
    assert.doesNotMatch(name, /meetingKey|mailboxSk|mailboxSeed|forVectors/i, name);
  }
});

test("a host opens a meeting and a client pairs, both see the SAS and confirm needs it", async () => {
  const host = new tendril.Endpoint(undefined, "meeting-host");
  const client = new tendril.Endpoint(undefined, "meeting-client");
  const relay = await spawnRelay(relayKeyOf(host));
  try {
    const opened = await host.openMeeting(relay.url, { expectedHost: "127.0.0.1" });
    assert.match(opened.meetingId, /^[0-9a-f]{32}$/);
    assert.match(opened.code, /^TND-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/);
    assert.equal(opened.admission, "ticket");
    assert.equal(opened.expiresAt - opened.issuedAt, 900);
    assert.ok(opened.epochs.length >= 2 && opened.epochs.length <= 3);
    assert.ok(opened.epochs.every(Number.isSafeInteger));

    const paired = await client.pairMeeting(relay.url, opened.code, {
      expectedHost: "127.0.0.1",
      name: "phone",
      kind: "mobile",
    });
    assert.equal(paired.hostId, "meeting-host");
    assert.equal(paired.hostDeviceId, JSON.parse(host.infoJson()).device_id);
    assert.equal(paired.state, "pending");
    assert.match(paired.sas, /\S/);

    const event = await host.waitMeeting(opened.meetingId, 20000);
    assert.equal(event.event, "paired");
    assert.equal(event.sas, paired.sas);
    assert.equal(event.peerId, JSON.parse(client.infoJson()).device_id);

    assert.throws(() => host.confirmPeer(event.peerId));
    assert.throws(() => host.confirmPeer(event.peerId, "000-000"));
    host.confirmPeer(event.peerId, event.sas);

    assert.throws(() => client.confirmPeer(paired.hostId));
    client.confirmPeer(paired.hostId, paired.sas);

    const clientRoutes = JSON.parse(await client.peerRoutes(paired.hostId));
    assert.deepEqual(clientRoutes.routes, [], "a meeting pairing persists no route");

    await rejectsWithCode(
      host.waitMeeting(opened.meetingId, 300),
      "timeout"
    );
    await host.closeMeeting(opened.meetingId);
  } finally {
    closeSilently(host, client);
    relay.child.kill();
  }
});

test("a meeting pairing with state directories survives a restart and still needs the SAS", async () => {
  const dirs = [fs.mkdtempSync(path.join(os.tmpdir(), "tendril-mh-")), fs.mkdtempSync(path.join(os.tmpdir(), "tendril-mc-"))];
  let host = new tendril.Endpoint(dirs[0], "stored-host");
  let client = new tendril.Endpoint(dirs[1], "stored-client");
  const relay = await spawnRelay(relayKeyOf(host));
  try {
    const opened = await host.openMeeting(relay.url, { expectedHost: "127.0.0.1" });
    const paired = await client.pairMeeting(relay.url, opened.code, { expectedHost: "127.0.0.1" });
    const event = await host.waitMeeting(opened.meetingId, 20000);
    assert.equal(event.event, "paired");
    host.close();
    client.close();
    host = new tendril.Endpoint(dirs[0], "stored-host");
    client = new tendril.Endpoint(dirs[1], "stored-client");
    assert.throws(() => host.confirmPeer(event.peerId));
    host.confirmPeer(event.peerId, event.sas);
    assert.throws(() => client.confirmPeer(paired.hostId));
    client.confirmPeer(paired.hostId, paired.sas);
  } finally {
    closeSilently(host, client);
    relay.child.kill();
    for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a dedicated issuer seed signs the tickets", async () => {
  const host = new tendril.Endpoint(undefined, "seed-host");
  const client = new tendril.Endpoint(undefined, "seed-client");
  const seed = crypto.randomBytes(32);
  const relay = await spawnRelay(issuerPubOfSeed(seed));
  try {
    const opened = await host.openMeeting(relay.url, {
      expectedHost: "127.0.0.1",
      issuerSeed: seed,
      ttlSecs: 300,
    });
    assert.equal(opened.expiresAt - opened.issuedAt, 300);
    await client.pairMeeting(relay.url, opened.code, { expectedHost: "127.0.0.1" });
    assert.equal((await host.waitMeeting(opened.meetingId, 20000)).event, "paired");

    const other = new tendril.Endpoint(undefined, "other-host");
    try {
      await rejectsWithCode(
        other.openMeeting(relay.url, { expectedHost: "127.0.0.1" }),
        "meeting_relay_unsupported"
      );
    } finally {
      closeSilently(other);
    }
  } finally {
    closeSilently(host, client);
    relay.child.kill();
  }
});

test("a relay without delegated tickets reveals no code: relay_unsupported", async () => {
  const host = new tendril.Endpoint(undefined, "old-relay-host");
  const relay = await spawnRelay(relayKeyOf(host), { meeting: false });
  try {
    await rejectsWithCode(
      host.openMeeting(relay.url, { expectedHost: "127.0.0.1" }),
      "meeting_relay_unsupported"
    );
  } finally {
    closeSilently(host);
    relay.child.kill();
  }
});

test("a wrong code ends with meeting_not_found and a bad code or url is refused first", async () => {
  const host = new tendril.Endpoint(undefined, "wrong-host");
  const client = new tendril.Endpoint(undefined, "wrong-client");
  const relay = await spawnRelay(relayKeyOf(host));
  try {
    await rejectsWithCode(
      client.pairMeeting(relay.url, "TND-4F9K-22XQ-8N3P", { expectedHost: "127.0.0.1" }),
      "meeting_not_found"
    );
    await rejectsWithCode(
      client.pairMeeting(relay.url, "TND-4F9K-22XQ", { expectedHost: "127.0.0.1" }),
      "pairing_code_invalid"
    );
    for (const url of [
      "wss://relay.example.com/v2/relay",
      "wss://relay.example.com/other",
      "wss://relay.example.com/v1/relay#key",
      "relay:wss://relay.example.com/v1/relay",
      "ws://relay.example.com/v1/relay",
    ]) {
      await rejectsWithCode(
        client.pairMeeting(url, "TND-4F9K-22XQ-8N3P"),
        "invalid_pairing_uri"
      );
    }
    await rejectsWithCode(
      host.openMeeting("wss://relay.example.com/v2/relay"),
      "invalid_pairing_uri"
    );
  } finally {
    closeSilently(host, client);
    relay.child.kill();
  }
});

test("waitMeeting times out with code timeout, and a closed meeting is not found", async () => {
  const host = new tendril.Endpoint(undefined, "wait-host");
  const relay = await spawnRelay(relayKeyOf(host));
  try {
    const opened = await host.openMeeting(relay.url, { expectedHost: "127.0.0.1" });
    await rejectsWithCode(host.waitMeeting(opened.meetingId, 150), "timeout");
    await host.closeMeeting(opened.meetingId);
    await rejectsWithCode(host.waitMeeting(opened.meetingId, 150), "meeting_not_found");
    await host.closeMeeting(opened.meetingId);
    await rejectsWithCode(host.waitMeeting("0".repeat(32), 150), "meeting_not_found");
    await assert.rejects(host.waitMeeting("not-hex", 150));
  } finally {
    closeSilently(host);
    relay.child.kill();
  }
});

test("a pre-aborted signal rejects without starting work", async () => {
  const host = new tendril.Endpoint(undefined, "pre-abort");
  try {
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(
      host.openMeeting("ws://127.0.0.1:1/v1/relay", { signal: controller.signal }),
      (err) => err.name === "AbortError"
    );
  } finally {
    closeSilently(host);
  }
});

test("aborting waitMeeting rejects with AbortError before its timeout", async () => {
  const host = new tendril.Endpoint(undefined, "abort-wait");
  const relay = await spawnRelay(relayKeyOf(host));
  try {
    const opened = await host.openMeeting(relay.url, { expectedHost: "127.0.0.1" });
    const controller = new AbortController();
    const started = Date.now();
    const pending = host.waitMeeting(opened.meetingId, 60000, { signal: controller.signal });
    setTimeout(() => controller.abort(), 100);
    await assert.rejects(pending, (err) => err.name === "AbortError");
    assert.ok(Date.now() - started < 10000);
    const still = await host.waitMeeting(opened.meetingId, 100).catch((err) => err.code);
    assert.equal(still, "timeout", "the meeting survives an aborted wait");
  } finally {
    closeSilently(host);
    relay.child.kill();
  }
});

/** A server that accepts TCP and never answers, so a dial hangs until the client gives up. */
async function stallingServer() {
  const sockets = new Set();
  const closed = [];
  const server = net.createServer((sock) => {
    sockets.add(sock);
    let resolveClosed;
    closed.push(new Promise((r) => (resolveClosed = r)));
    sock.on("data", () => {});
    sock.on("error", () => {});
    sock.on("close", () => {
      sockets.delete(sock);
      resolveClosed();
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    port: server.address().port,
    closed,
    stop() {
      for (const s of sockets) s.destroy();
      server.close();
    },
  };
}

test("aborting openMeeting drops the Rust future and releases its connections", async () => {
  const host = new tendril.Endpoint(undefined, "abort-open");
  const stall = await stallingServer();
  try {
    const controller = new AbortController();
    const url = `ws://127.0.0.1:${stall.port}/v1/relay`;
    const started = Date.now();
    const pending = host.openMeeting(url, { signal: controller.signal });
    for (let i = 0; i < 100 && stall.closed.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(stall.closed.length > 0, "the host dialed the relay");
    controller.abort();
    await assert.rejects(pending, (err) => err.name === "AbortError");
    const settled = await Promise.race([
      Promise.all(stall.closed).then(() => true),
      new Promise((r) => setTimeout(() => r(false), 5000)),
    ]);
    assert.ok(settled, "every connection of the aborted open was closed");
    assert.ok(Date.now() - started < 15000);
  } finally {
    stall.stop();
    closeSilently(host);
  }
});

test("aborting pairMeeting drops the dial", async () => {
  const client = new tendril.Endpoint(undefined, "abort-pair");
  const stall = await stallingServer();
  try {
    const controller = new AbortController();
    const url = `ws://127.0.0.1:${stall.port}/v1/relay`;
    const pending = client.pairMeeting(url, "TND-4F9K-22XQ-8N3P", { signal: controller.signal });
    for (let i = 0; i < 100 && stall.closed.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(stall.closed.length > 0, "the client dialed the relay");
    controller.abort();
    await assert.rejects(pending, (err) => err.name === "AbortError");
    const settled = await Promise.race([
      Promise.all(stall.closed).then(() => true),
      new Promise((r) => setTimeout(() => r(false), 5000)),
    ]);
    assert.ok(settled, "the aborted dial's connection was closed");
  } finally {
    stall.stop();
    closeSilently(client);
  }
});

test("closing the endpoint fails an in-flight waitMeeting with code closed", async () => {
  const host = new tendril.Endpoint(undefined, "close-wait");
  const relay = await spawnRelay(relayKeyOf(host));
  try {
    const opened = await host.openMeeting(relay.url, { expectedHost: "127.0.0.1" });
    const pending = host.waitMeeting(opened.meetingId, 60000);
    setTimeout(() => host.close(), 100);
    await rejectsWithCode(pending, "closed");
  } finally {
    closeSilently(host);
    relay.child.kill();
  }
});

const WORKER_SOURCE = `
const { parentPort, workerData } = require("node:worker_threads");
const tendril = require(workerData.index);
const endpoint = new tendril.Endpoint(undefined, "worker-" + workerData.name);
const controller = new AbortController();
let settled = "pending";
endpoint
  .openMeeting(workerData.url, { signal: controller.signal })
  .then(
    () => { settled = "resolved"; },
    (err) => { settled = err.name + ":" + (err.code ?? ""); }
  );
parentPort.on("message", (msg) => {
  if (msg === "abort") controller.abort();
  if (msg === "status") parentPort.postMessage({ status: settled });
  if (msg === "exit") { endpoint.close(); process.exit(0); }
});
parentPort.postMessage({ ready: true });
`;

function startWorker(name, url) {
  const worker = new Worker(WORKER_SOURCE, {
    eval: true,
    workerData: { name, url, index: path.join(__dirname, "..", "index.js") },
  });
  const pending = [];
  worker.on("message", (msg) => pending.shift()?.(msg));
  const next = () => new Promise((r) => pending.push(r));
  return {
    ready: next(),
    async status() {
      const reply = next();
      worker.postMessage("status");
      return (await reply).status;
    },
    abort: () => worker.postMessage("abort"),
    stop: () => worker.postMessage("exit"),
  };
}

test("an abort in one worker_threads worker does not cancel a call in another", async () => {
  const stall = await stallingServer();
  const url = `ws://127.0.0.1:${stall.port}/v1/relay`;
  const a = startWorker("a", url);
  const b = startWorker("b", url);
  try {
    await Promise.all([a.ready, b.ready]);
    for (let i = 0; i < 100 && stall.closed.length < 2; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(stall.closed.length >= 2, "both workers dialed the relay");
    a.abort();
    for (let i = 0; i < 100 && (await a.status()) === "pending"; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.match(await a.status(), /^AbortError/);
    await new Promise((r) => setTimeout(r, 500));
    assert.equal(await b.status(), "pending", "the other worker's call is untouched");
    b.abort();
    for (let i = 0; i < 100 && (await b.status()) === "pending"; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.match(await b.status(), /^AbortError/);
  } finally {
    a.stop();
    b.stop();
    stall.stop();
  }
});
