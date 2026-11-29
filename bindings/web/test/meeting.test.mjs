import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  TendrilWebClient,
  initTendril,
  meetingMailboxPub,
  meetingMailboxPubForUrl,
} from "../src/index.js";
import { spawnRelay as spawnPlainRelay } from "./live_peer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const ROOT = path.resolve(WEB_ROOT, "..", "..");
const WASM_PATH = path.join(WEB_ROOT, "pkg", "tendril_wasm_bg.wasm");
const RELAY_BIN = path.join(ROOT, "target", "debug", "tendril-relay");
const CLI_BIN = path.join(ROOT, "target", "debug", "tendril");
const MEETING = JSON.parse(
  fs.readFileSync(path.join(ROOT, "spec", "vectors", "meeting.json"), "utf8")
);

let wasmReady = false;
async function ensureWasm() {
  if (!wasmReady) {
    await initTendril({ module_or_path: fs.readFileSync(WASM_PATH) });
    wasmReady = true;
  }
}

function stripAnsi(s) {
  return s.replace(/\x1b\[[0-9;]*m/g, "");
}

function spawnMeetingRelay(issuerPubB64) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      RELAY_BIN,
      [
        "--listen",
        "127.0.0.1:0",
        "--host",
        "127.0.0.1",
        "--allow-mailbox",
        issuerPubB64,
        "--delegated-meeting-tickets",
      ],
      { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, RUST_LOG: "info" } }
    );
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

function newClient() {
  return TendrilWebClient.create({ hostId: "web-meeting-client" });
}

async function rejectsWithCode(promise, code) {
  await assert.rejects(promise, (err) => {
    assert.equal(err.code, code, `unexpected error: ${err.message}`);
    return true;
  });
}

test("meetingMailboxPub replays every derivation vector, host and URL kinds", async () => {
  await ensureWasm();
  for (const v of MEETING.derivations) {
    const pub =
      v.relay_host_input_kind === "url"
        ? await meetingMailboxPubForUrl(v.code, v.relay_host_input, v.epoch)
        : await meetingMailboxPub(v.code, v.relay_host_input, v.epoch);
    assert.ok(pub instanceof Uint8Array, v.name);
    assert.equal(Buffer.from(pub).toString("hex"), v.mailbox_pub_hex, v.name);
  }
});

test("meetingMailboxPub replays the rejection vectors with their stable codes", async () => {
  await ensureWasm();
  for (const v of MEETING.rejections) {
    await rejectsWithCode(
      meetingMailboxPub(v.code, "relay.example.com", 2000000),
      v.expected_error
    );
  }
  for (const v of MEETING.host_rejections) {
    const call =
      v.input_kind === "url"
        ? meetingMailboxPubForUrl("TND-4F9K-22XQ-8N3P", v.relay_host_input, 2000000)
        : meetingMailboxPub("TND-4F9K-22XQ-8N3P", v.relay_host_input, 2000000);
    await rejectsWithCode(call, v.expected_error);
  }
});

test("the web client exposes no meeting key or host-side meeting API", async () => {
  await ensureWasm();
  const mod = await import("../src/index.js");
  for (const name of [...Object.keys(mod), ...Object.getOwnPropertyNames(TendrilWebClient.prototype)]) {
    assert.doesNotMatch(name, /meetingKey|mailboxSk|mailboxSeed|forVectors|openMeeting|waitMeeting/i, name);
  }
  assert.equal(typeof TendrilWebClient.prototype.pairMeeting, "function");
});

test("pairMeeting refuses a bad code or relay URL before any dial", async () => {
  await ensureWasm();
  let upgrades = 0;
  const server = net.createServer((sock) => {
    upgrades += 1;
    sock.destroy();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const client = await newClient();
  try {
    await rejectsWithCode(
      client.pairMeeting({ relayUrl: `ws://127.0.0.1:${port}/v1/relay`, code: "TND-4F9K-22XQ" }),
      "pairing_code_invalid"
    );
    for (const relayUrl of [
      `ws://127.0.0.1:${port}/v2/relay`,
      `ws://127.0.0.1:${port}/other`,
      `ws://127.0.0.1:${port}/v1/relay#key`,
      `relay:ws://127.0.0.1:${port}/v1/relay`,
      "ws://relay.example.com/v1/relay",
      "https://relay.example.com/v1/relay",
      "wss://metadata.google.internal/v1/relay",
      "wss://169.254.169.254/v1/relay",
      "wss://224.0.0.1/v1/relay",
      "wss://255.255.255.255/v1/relay",
      "wss://0.1.2.3/v1/relay",
      "wss://240.1.2.3/v1/relay",
      "wss://[ff02::1]/v1/relay",
      "wss://[fec0::1]/v1/relay",
      "wss://[64:ff9b::a9fe:a9fe]/v1/relay",
      "wss://[2002:a9fe:a9fe::1]/v1/relay",
      "wss://[::a9fe:a9fe]/v1/relay",
      "wss://[::ffff:0:a9fe:a9fe]/v1/relay",
      "wss://relay.example.com/v1/relay?a=\u0085",
    ]) {
      await rejectsWithCode(
        client.pairMeeting({ relayUrl, code: "TND-4F9K-22XQ-8N3P" }),
        "invalid_pairing_uri"
      );
    }
    assert.equal(upgrades, 0, "no connection was opened");
  } finally {
    client.free();
    server.close();
  }
});

/** Creates the host identity and returns its relay key, which the relay must allowlist. */
function initHost(stateDir) {
  const out = spawnSync(CLI_BIN, ["--state-dir", stateDir, "init"], { encoding: "utf8" });
  assert.equal(out.status, 0, out.stderr);
  return JSON.parse(out.stdout).relay_pub;
}

/** `tendril serve --meeting` on `relayUrl`, with its stdout events as parsed JSON lines. */
function spawnMeetingHost(relayUrl, stateDir) {
  const child = spawn(
    CLI_BIN,
    [
      "--state-dir",
      stateDir,
      "serve",
      "--relay",
      relayUrl,
      "--relay-host",
      "127.0.0.1",
      "--meeting",
      "--meeting-ttl",
      "300",
    ],
    { stdio: ["ignore", "pipe", "inherit"] }
  );
  const rl = readline.createInterface({ input: child.stdout });
  const lines = [];
  const waiters = [];
  rl.on("line", (line) => {
    if (!line.startsWith("{")) return;
    const parsed = JSON.parse(line);
    if (waiters.length > 0) waiters.shift()(parsed);
    else lines.push(parsed);
  });
  return {
    next(event, timeoutMs = 30000) {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`no ${event} event`)), timeoutMs);
        const take = (parsed) => {
          if (parsed.event === event) {
            clearTimeout(timer);
            resolve(parsed);
          } else {
            waiters.push(take);
          }
        };
        const buffered = lines.findIndex((l) => l.event === event);
        if (buffered >= 0) {
          clearTimeout(timer);
          resolve(lines.splice(buffered, 1)[0]);
        } else {
          waiters.push(take);
        }
      });
    },
    stop() {
      rl.close();
      child.kill();
    },
  };
}

const haveBins = fs.existsSync(CLI_BIN) && fs.existsSync(RELAY_BIN);

test(
  "pairMeeting pairs with a meeting host and records a claim that needs the SAS",
  { skip: haveBins ? false : "needs target/debug/tendril and target/debug/tendril-relay" },
  async () => {
    await ensureWasm();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-web-meeting-"));
    const hostDir = path.join(dir, "host");
    const relay = await spawnMeetingRelay(initHost(hostDir));
    const host = spawnMeetingHost(relay.url, hostDir);
    const client = await newClient();
    try {
      const opened = await host.next("meeting_open");
      const paired = await client.pairMeeting({
        relayUrl: relay.url,
        code: opened.meeting_code,
        expectedHost: "127.0.0.1",
        name: "browser",
        kind: "web",
      });
      assert.equal(paired.state, "pending");
      assert.match(paired.sas, /\S/);

      const event = await host.next("paired");
      assert.equal(event.sas, paired.sas);
      assert.equal(event.device_id, client.info().device_id);

      const claims = client.pendingHosts();
      assert.equal(claims.length, 1);
      assert.equal(claims[0].host_id, paired.host_id);
      assert.equal(claims[0].device_id, paired.host_device_id);
      assert.equal(claims[0].sas_required, true);
      assert.equal(claims[0].pairing_sas, paired.sas);
      const port = new URL(relay.url).port;
      assert.ok(!client.exportRosterJson().includes(port), "a meeting pairing saves no route");
      await assert.rejects(client.confirmPeer(paired.host_id));
      await assert.rejects(client.confirmPeer(paired.host_id, "000-000"));
      assert.equal(client.pendingHosts().length, 1, "a refused confirm keeps the claim");
      await client.confirmPeer(paired.host_id, paired.sas);
      assert.equal(client.pendingHosts().length, 0);
    } finally {
      client.free();
      host.stop();
      relay.child.kill();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
);

test(
  "pairMeeting with a wrong code ends with meeting_not_found",
  { skip: fs.existsSync(RELAY_BIN) ? false : "needs target/debug/tendril-relay" },
  async () => {
    await ensureWasm();
    const relay = await spawnPlainRelay();
    const client = await newClient();
    try {
      await rejectsWithCode(
        client.pairMeeting({
          relayUrl: relay.wsUrl,
          code: "TND-4F9K-22XQ-8N3P",
          expectedHost: "127.0.0.1",
        }),
        "meeting_not_found"
      );
    } finally {
      client.free();
      relay.child.kill();
    }
  }
);

test("pairMeeting with a silent relay fails with code timeout", async () => {
  await ensureWasm();
  const server = net.createServer((sock) => {
    sock.on("data", () => {});
    sock.on("error", () => {});
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const client = await newClient();
  try {
    await rejectsWithCode(
      client.pairMeeting({
        relayUrl: `ws://127.0.0.1:${port}/v1/relay`,
        code: "TND-4F9K-22XQ-8N3P",
        timeoutMs: 1500,
      }),
      "timeout"
    );
  } finally {
    client.free();
    server.close();
  }
});

test("meetingMailboxPub falls back to the calling thread when no Worker can be built", async () => {
  await ensureWasm();
  const previous = globalThis.Worker;
  globalThis.Worker = function Worker() {
    throw new Error("blocked by content security policy");
  };
  try {
    const v = MEETING.derivations[0];
    const pub = await meetingMailboxPub(v.code, v.relay_host_input, v.epoch);
    assert.equal(Buffer.from(pub).toString("hex"), v.mailbox_pub_hex);
  } finally {
    if (previous === undefined) {
      delete globalThis.Worker;
    } else {
      globalThis.Worker = previous;
    }
  }
});

/** Installs a fake `Worker` for one test and restores the global afterwards. */
function withFakeWorker(behaviour, fn) {
  return async () => {
    const instances = [];
    class FakeWorker {
      constructor() {
        this.listeners = {};
        this.terminated = false;
        this.posted = null;
        instances.push(this);
        behaviour.construct?.(this);
      }
      addEventListener(type, cb) {
        (this.listeners[type] ??= []).push(cb);
      }
      postMessage(message, transfer) {
        this.posted = { message, transfer };
        behaviour.onPost?.(this, message, transfer);
      }
      terminate() {
        this.terminated = true;
      }
      emit(type, data) {
        for (const cb of this.listeners[type] ?? []) cb(data);
      }
    }
    const previous = globalThis.Worker;
    globalThis.Worker = FakeWorker;
    try {
      await fn(instances);
    } finally {
      if (previous === undefined) delete globalThis.Worker;
      else globalThis.Worker = previous;
    }
  };
}

const VECTOR = MEETING.derivations[0];

test(
  "a Worker that errors falls back to the calling thread",
  withFakeWorker(
    { onPost: (w) => queueMicrotask(() => w.emit("error", { message: "boom" })) },
    async (instances) => {
      await ensureWasm();
      const pub = await meetingMailboxPub(VECTOR.code, VECTOR.relay_host_input, VECTOR.epoch);
      assert.equal(Buffer.from(pub).toString("hex"), VECTOR.mailbox_pub_hex);
      assert.ok(instances[0].terminated);
    }
  )
);

test(
  "a Worker reply of failure with no core code falls back to the calling thread",
  withFakeWorker(
    {
      onPost: (w) =>
        queueMicrotask(() => w.emit("message", { data: { ok: false, error: "worker broke" } })),
    },
    async () => {
      await ensureWasm();
      const pub = await meetingMailboxPub(VECTOR.code, VECTOR.relay_host_input, VECTOR.epoch);
      assert.equal(Buffer.from(pub).toString("hex"), VECTOR.mailbox_pub_hex);
    }
  )
);

test(
  "a Worker reply carrying a core code rejects with it and does not fall back",
  withFakeWorker(
    {
      onPost: (w) =>
        queueMicrotask(() =>
          w.emit("message", {
            data: { ok: false, error: "bad code", errorCode: "pairing_code_invalid" },
          })
        ),
    },
    async () => {
      await ensureWasm();
      await rejectsWithCode(
        meetingMailboxPub(VECTOR.code, VECTOR.relay_host_input, VECTOR.epoch),
        "pairing_code_invalid"
      );
    }
  )
);

test(
  "meetingMailboxPub copies a Uint8Array code, zeroes the caller's view and never transfers its buffer",
  withFakeWorker(
    {
      onPost: (w, message) =>
        queueMicrotask(() => w.emit("message", { data: { ok: true, mac: new Uint8Array(32) } })),
    },
    async (instances) => {
      await ensureWasm();
      const code = new TextEncoder().encode(VECTOR.code);
      const buffer = code.buffer;
      await meetingMailboxPub(code, VECTOR.relay_host_input, VECTOR.epoch);
      assert.ok(code.every((b) => b === 0), "the caller's view is zeroed");
      assert.equal(buffer.byteLength, code.length, "the caller's buffer was not detached");
      const { transfer, message } = instances[0].posted;
      assert.notEqual(transfer[0], buffer);
      assert.notEqual(message.codeBytes.buffer, buffer);
    }
  )
);

test(
  "a Worker that never answers is terminated when the pairing deadline passes",
  withFakeWorker({}, async (instances) => {
    await ensureWasm();
    const client = await newClient();
    try {
      await rejectsWithCode(
        client.pairMeeting({
          relayUrl: "wss://relay.example.com/v1/relay",
          code: "TND-4F9K-22XQ-8N3P",
          timeoutMs: 400,
        }),
        "timeout"
      );
      assert.ok(instances[0].terminated);
    } finally {
      client.free();
    }
  })
);

test(
  "a Worker that never answers is terminated when the signal aborts",
  withFakeWorker({}, async (instances) => {
    await ensureWasm();
    const client = await newClient();
    try {
      const controller = new AbortController();
      const pending = client.pairMeeting({
        relayUrl: "wss://relay.example.com/v1/relay",
        code: "TND-4F9K-22XQ-8N3P",
        signal: controller.signal,
      });
      setTimeout(() => controller.abort(), 100);
      await assert.rejects(pending, (err) => err.name === "AbortError");
      assert.ok(instances[0].terminated);
    } finally {
      client.free();
    }
  })
);

test("an aborted pairMeeting rejects with the signal reason and closes its socket", async () => {
  await ensureWasm();
  const sockets = [];
  const server = net.createServer((sock) => {
    sockets.push(new Promise((r) => sock.on("close", r)));
    sock.on("data", () => {});
    sock.on("error", () => {});
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const client = await newClient();
  try {
    const controller = new AbortController();
    const pending = client.pairMeeting({
      relayUrl: `ws://127.0.0.1:${port}/v1/relay`,
      code: "TND-4F9K-22XQ-8N3P",
      signal: controller.signal,
    });
    for (let i = 0; i < 100 && sockets.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(sockets.length > 0, "the client dialed");
    controller.abort();
    await assert.rejects(pending, (err) => err.name === "AbortError");
    const settled = await Promise.race([
      Promise.all(sockets).then(() => true),
      new Promise((r) => setTimeout(() => r(false), 5000)),
    ]);
    assert.ok(settled, "the dialed socket closed");
  } finally {
    client.free();
    server.close();
  }
});
