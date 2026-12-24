// Runs the Worker on the bundled `workerd` without the `wrangler dev` proxy, which would absorb a
// reader's backlog before the Durable Object could see it.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { b64url, genEd25519Identity, signV1Accept, signV1Register } from "./support.mjs";

const CF_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WORKERD_BIN = createRequire(import.meta.url)("workerd").default;
const MIB = 1024 * 1024;
const FRAME = 65_000;

const MODULES = [
  ["src/index.js", "esModule"],
  ["src/relay_core.js", "esModule"],
  ["src/wasm.js", "esModule"],
  ["pkg/tendril_wasm.js", "esModule"],
  ["pkg/tendril_wasm_bg.wasm", "wasm"],
];

function workerdConfig() {
  const wrangler = fs.readFileSync(path.join(CF_DIR, "wrangler.jsonc"), "utf8");
  const date = wrangler.match(/"compatibility_date":\s*"([^"]+)"/)[1];
  const modules = MODULES.map(([name, kind]) => `(name = "${name}", ${kind} = embed "${name}")`);
  return `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "main", worker = .relay),
    (name = "storage", disk = (path = "storage", writable = true)),
  ],
  sockets = [ (name = "http", address = "127.0.0.1:0", http = (), service = "main") ],
);
const relay :Workerd.Worker = (
  modules = [ ${modules.join(", ")} ],
  compatibilityDate = "${date}",
  bindings = [ (name = "RELAY", durableObjectNamespace = "TendrilRelay") ],
  durableObjectNamespaces = [ (className = "TendrilRelay", uniqueKey = "relay", enableSql = true) ],
  durableObjectStorage = (localDisk = "storage"),
);
`;
}

async function startRelay(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-slow-reader-"));
  for (const [name] of MODULES) {
    fs.mkdirSync(path.join(dir, path.dirname(name)), { recursive: true });
    fs.copyFileSync(path.join(CF_DIR, name), path.join(dir, name));
  }
  fs.mkdirSync(path.join(dir, "storage"));
  fs.writeFileSync(path.join(dir, "config.capnp"), workerdConfig());
  const child = spawn(WORKERD_BIN, ["serve", "config.capnp", "--control-fd=3"], {
    cwd: dir,
    stdio: ["ignore", "ignore", "pipe", "pipe"],
  });
  const sockets = [];
  t.after(() => {
    for (const socket of sockets) {
      socket.destroy();
    }
    child.kill("SIGKILL");
    fs.rmSync(dir, { recursive: true, force: true });
  });
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const port = await new Promise((resolve, reject) => {
    let control = "";
    child.stdio[3].on("data", (chunk) => {
      control += chunk;
      const match = control.match(/"event":"listen"[^\n]*"port":(\d+)/);
      if (match) {
        resolve(Number(match[1]));
      }
    });
    child.on("error", reject);
    child.on("exit", (code) => reject(new Error(`workerd exited (${code}):\n${stderr}`)));
  });
  return { port, sockets };
}

/** A WebSocket client on a plain socket, so that a test can stop reading from it. */
function connect(relay) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(relay.port, "127.0.0.1", () => {
      socket.write(
        `GET /v1/relay HTTP/1.1\r\nHost: localhost:${relay.port}\r\nUpgrade: websocket\r\n` +
          `Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n` +
          `Sec-WebSocket-Key: ${randomBytes(16).toString("base64")}\r\n\r\n`,
      );
    });
    relay.sockets.push(socket);
    const queue = [];
    const waiters = [];
    let buffered = Buffer.alloc(0);
    let upgraded = false;

    const frame = (opcode, body) => {
      const header =
        body.length < 126
          ? Buffer.from([0x80 | opcode, 0x80 | body.length])
          : Buffer.from([0x80 | opcode, 0xfe, body.length >> 8, body.length & 0xff]);
      // A zero mask key leaves the body unchanged.
      return Buffer.concat([header, Buffer.alloc(4), body]);
    };
    const ws = {
      received: 0,
      closed: null,
      next: () =>
        queue.length > 0 ? Promise.resolve(queue.shift()) : new Promise((r) => waiters.push(r)),
      sendJson: (obj) => socket.write(frame(1, Buffer.from(JSON.stringify(obj)))),
      async sendBinary(body) {
        if (!socket.write(frame(2, body))) {
          await new Promise((r) => {
            const done = () => {
              socket.off("drain", done);
              socket.off("close", done);
              r();
            };
            socket.on("drain", done);
            socket.on("close", done);
          });
        }
        await new Promise((r) => setImmediate(r));
      },
      sendClose: () => socket.write(frame(8, Buffer.from([0x03, 0xe8]))),
      pause: () => socket.pause(),
      resume: () => socket.resume(),
    };
    const push = (item) => {
      const waiter = waiters.shift();
      if (waiter) {
        waiter(item);
      } else {
        queue.push(item);
      }
    };

    socket.on("error", reject);
    socket.on("data", (chunk) => {
      buffered = Buffer.concat([buffered, chunk]);
      if (!upgraded) {
        const end = buffered.indexOf("\r\n\r\n");
        if (end < 0) {
          return;
        }
        upgraded = true;
        const status = buffered.subarray(0, buffered.indexOf("\r\n")).toString();
        if (!status.startsWith("HTTP/1.1 101")) {
          reject(new Error(`upgrade refused: ${status}`));
          return;
        }
        buffered = buffered.subarray(end + 4);
        resolve(ws);
      }
      for (;;) {
        if (buffered.length < 2) {
          return;
        }
        let length = buffered[1] & 0x7f;
        let offset = 2;
        if (length === 126) {
          if (buffered.length < 4) {
            return;
          }
          length = buffered.readUInt16BE(2);
          offset = 4;
        } else if (length === 127) {
          if (buffered.length < 10) {
            return;
          }
          length = Number(buffered.readBigUInt64BE(2));
          offset = 10;
        }
        if (buffered.length < offset + length) {
          return;
        }
        const opcode = buffered[0] & 0x0f;
        const body = buffered.subarray(offset, offset + length);
        buffered = buffered.subarray(offset + length);
        if (opcode === 1) {
          push(JSON.parse(body.toString()));
        } else if (opcode === 2) {
          ws.received += body.length;
        } else if (opcode === 8) {
          ws.closed = { code: body.readUInt16BE(0), reason: body.subarray(2).toString() };
        }
      }
    });
  });
}

async function listen(relay) {
  const id = genEd25519Identity();
  const control = await connect(relay);
  const challenge = await control.next();
  control.sendJson({
    op: "register",
    pub: id.pubB64,
    sig: signV1Register(id, challenge.host, challenge.nonce),
  });
  assert.equal((await control.next()).op, "registered");
  return { id, control };
}

async function openStream(relay, listener) {
  const dialer = await connect(relay);
  await dialer.next();
  const connId = b64url(randomBytes(16));
  dialer.sendJson({ op: "dial", target_pub: listener.id.pubB64, conn_id: connId });
  assert.equal((await listener.control.next()).op, "incoming");
  const acceptor = await connect(relay);
  const challenge = await acceptor.next();
  acceptor.sendJson({
    op: "accept",
    pub: listener.id.pubB64,
    conn_id: connId,
    sig: signV1Accept(listener.id, challenge.host, challenge.nonce, connId),
  });
  assert.equal((await acceptor.next()).op, "ready");
  assert.equal((await dialer.next()).op, "ready");
  return { dialer, acceptor };
}

async function until(condition, what, timeoutMs = 8_000) {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    assert.ok(Date.now() < deadline, `timed out waiting until ${what}`);
    await new Promise((r) => setTimeout(r, 1));
  }
}

/** Sends `mib` of data, or less if the relay closes the sender first. Returns the bytes sent. */
async function push(dialer, mib) {
  const chunk = randomBytes(FRAME);
  let sent = 0;
  while (sent < mib * MIB && !dialer.closed) {
    await dialer.sendBinary(chunk);
    sent += FRAME;
  }
  return sent;
}

test("a single stream with 40 MiB waiting is not cut and arrives complete", { timeout: 15_000 }, async (t) => {
  const relay = await startRelay(t);
  const stream = await openStream(relay, await listen(relay));
  stream.acceptor.pause();
  // The kernel's socket buffers take a few MiB of this; the rest waits in the relay.
  const sent = await push(stream.dialer, 46);
  stream.acceptor.resume();
  await until(() => stream.acceptor.received === sent, "every byte arrives");
  assert.equal(stream.dialer.closed, null);
  assert.equal(stream.acceptor.closed, null);
});

test("a reader that stops reading loses its own stream and nothing else", { timeout: 15_000 }, async (t) => {
  const relay = await startRelay(t);
  const bystander = await listen(relay);
  const other = await openStream(relay, bystander);
  const stalled = await openStream(relay, await listen(relay));

  stalled.acceptor.pause();
  await push(stalled.dialer, 72);
  await until(() => stalled.dialer.closed, "the sender is closed", 5_000);
  assert.deepEqual(stalled.dialer.closed, { code: 1001, reason: "slow reader" });

  // What was queued before the cut still arrives, then the close.
  stalled.acceptor.resume();
  await until(() => stalled.acceptor.closed, "the reader is closed");
  assert.deepEqual(stalled.acceptor.closed, { code: 1001, reason: "slow reader" });
  assert.ok(stalled.acceptor.received > 48 * MIB, `cut early at ${stalled.acceptor.received}`);
  assert.ok(stalled.acceptor.received < 64 * MIB, `held ${stalled.acceptor.received}`);

  await other.dialer.sendBinary(randomBytes(FRAME));
  await until(() => other.acceptor.received === FRAME, "the other stream forwards");
  assert.equal(other.dialer.closed, null);
  await openStream(relay, bystander);
});

test("stalled readers together stay under one budget and spare a keeping-up stream", { timeout: 15_000 }, async (t) => {
  const relay = await startRelay(t);
  const bystander = await openStream(relay, await listen(relay));
  const stalled = [];
  for (let i = 0; i < 8; i += 1) {
    const stream = await openStream(relay, await listen(relay));
    stream.acceptor.pause();
    stream.sent = await push(stream.dialer, 20);
    stalled.push(stream);
  }
  await until(
    () => stalled.some((s) => s.dialer.closed?.reason === "slow reader"),
    "a stalled stream is closed",
  );

  const chunk = randomBytes(FRAME);
  let sent = 0;
  while (sent < 8 * MIB) {
    await until(() => sent - bystander.acceptor.received <= FRAME, "the reader catches up");
    await bystander.dialer.sendBinary(chunk);
    sent += FRAME;
  }
  await until(() => bystander.acceptor.received === sent, "every byte arrives");
  assert.equal(bystander.dialer.closed, null);

  // What the relay held is what the readers can still read. Unbounded, that is 160 MiB.
  for (const stream of stalled) {
    stream.acceptor.resume();
  }
  await until(
    () => stalled.every((s) => s.acceptor.closed || s.acceptor.received === s.sent),
    "every reader has what was held for it",
  );
  const held = stalled.reduce((sum, s) => sum + s.acceptor.received, 0);
  assert.ok(held < 125 * MIB, `held ${held}`);
});

test("a reader that sends a close without reading still counts against the budget", { timeout: 15_000 }, async (t) => {
  const relay = await startRelay(t);
  const reasons = [];
  for (let i = 0; i < 8; i += 1) {
    const stream = await openStream(relay, await listen(relay));
    stream.acceptor.pause();
    await push(stream.dialer, 20);
    stream.acceptor.sendClose();
    await until(() => stream.dialer.closed, "the sender is closed");
    reasons.push(stream.dialer.closed.reason);
  }
  assert.deepEqual(reasons.slice(0, 3), Array(3).fill("peer closed"));
  assert.ok(reasons.includes("slow reader"), `never refused: ${reasons}`);
});

test("a large transfer to a reader that keeps up is not cut", { timeout: 15_000 }, async (t) => {
  const relay = await startRelay(t);
  const stream = await openStream(relay, await listen(relay));
  const chunk = randomBytes(FRAME);
  let sent = 0;
  while (sent < 64 * MIB) {
    await until(() => sent - stream.acceptor.received < 8 * MIB, "the reader catches up");
    await stream.dialer.sendBinary(chunk);
    sent += FRAME;
  }
  await until(() => stream.acceptor.received === sent, "every byte arrives");
  assert.equal(stream.dialer.closed, null);
  assert.equal(stream.acceptor.closed, null);
});
