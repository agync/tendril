// Byte stream sessions: the Duplex of `session.openStream` over both wires.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { Readable, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import test from "node:test";
import { setImmediate as tick, setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import tendril from "../index.js";

const { Endpoint } = tendril;
const HOST = "stream-host";
const CAP = "notes.sync";
const ACCEPT = '{"accept_streams": true}';
const WIRES = [1, 2];

/** Endpoints and state directories that close with the test. */
function scope(t) {
  const endpoints = [];
  const dirs = [];
  t.after(() => {
    for (const ep of endpoints) ep.close();
    for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true });
  });
  return {
    stateDir() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-stream-"));
      dirs.push(dir);
      return dir;
    },
    endpoint(stateDir, hostId) {
      const ep = new Endpoint(stateDir, hostId);
      endpoints.push(ep);
      return ep;
    },
  };
}

/** A paired host and client; the host accepts streams unless `config` is null. */
async function link(t, { wire = 1, store = true, config = ACCEPT } = {}) {
  const s = scope(t);
  const host = s.endpoint(store ? s.stateDir() : null, HOST);
  const cli = s.endpoint(store ? s.stateDir() : null, "stream-cli");
  if (config !== null) host.configureTransportsJson(config);
  const addr = await host.serveDirect("127.0.0.1:0");
  const code = host.issueCode("lan");
  const [cliRaw, hostRaw] = await Promise.all(
    wire === 1
      ? [cli.pairInitiate(addr, code), host.pairAccept(15000)]
      : [cli.pairV2Initiate(addr, code), host.pairV2Accept(15000)],
  );
  const { sas } = JSON.parse(cliRaw);
  const { device_id: deviceId } = JSON.parse(hostRaw);
  host.confirmPeer(deviceId, sas);
  cli.confirmPeer(HOST, sas);
  const connect = (extra = {}) =>
    cli.connectWithOptions(HOST, JSON.stringify({ wire, endpoint: addr, stream: true, ...extra }));
  const accept = () => (wire === 1 ? host.acceptSession(15000) : host.acceptV2(15000));
  return { host, cli, addr, deviceId, connect, accept };
}

async function sessions(l, extra) {
  const [accepted, dialed] = await Promise.all([l.accept(), l.connect(extra)]);
  return { accepted, dialed };
}

async function open(t, { accepted, dialed }, hostOptions, cliOptions) {
  const [server, client] = await Promise.all([
    accepted.openStream(hostOptions),
    dialed.openStream(cliOptions),
  ]);
  t.after(() => {
    client.destroy();
    server.destroy();
  });
  return { server, client };
}

async function streams(t, options = {}, hostOptions, cliOptions) {
  const l = await link(t, options);
  return { ...l, ...(await open(t, await sessions(l), hostOptions, cliOptions)) };
}

function pattern(size, seed) {
  const block = createHash("shake256", { outputLength: 65537 }).update(`${seed}`).digest();
  const out = Buffer.alloc(size);
  for (let at = 0; at < size; at += block.length) block.copy(out, at);
  return out;
}

const sha = (data) => createHash("sha256").update(data).digest("hex");

function* chunks(data, size = 100_000) {
  for (let at = 0; at < data.length; at += size) yield data.subarray(at, at + size);
}

/** Collects what `stream` reads until `end`. */
function collect(stream) {
  const got = [];
  stream.on("data", (chunk) => got.push(chunk));
  return once(stream, "end").then(() => Buffer.concat(got));
}

/** Waits until `done()` holds. */
async function until(done) {
  const deadline = performance.now() + 30_000;
  while (!done()) {
    assert.ok(performance.now() < deadline, "the condition did not come true");
    await tick();
  }
}

/** The error that `stream` emits next. */
function failure(stream) {
  return new Promise((resolve) => stream.once("error", resolve));
}

test("8 MiB each way through pipeline, then both sides close", async (t) => {
  const size = 8 * 1024 * 1024;
  for (const [wire, store] of [[1, true], [2, true], [1, false], [2, false]]) {
    const { server, client, deviceId } = await streams(t, { wire, store });
    assert.deepEqual([client.peerId, server.peerId], [HOST, deviceId]);
    assert.equal(client.allowHalfOpen, true);
    const up = pattern(size, 1);
    const down = pattern(size, 2);
    const closed = [once(client, "close"), once(server, "close")];
    const [gotUp, gotDown] = await Promise.all([
      collect(server),
      collect(client),
      pipeline(Readable.from(chunks(up)), client),
      pipeline(Readable.from(chunks(down)), server),
    ]);
    assert.equal(sha(gotUp), sha(up), `wire ${wire} store ${store}`);
    assert.equal(sha(gotDown), sha(down), `wire ${wire} store ${store}`);
    await Promise.all(closed);
    assert.equal(client.errored, null);
    assert.equal(server.errored, null);
  }
});

test("end() closes one direction only", async (t) => {
  const { server, client } = await streams(t);
  const closed = [once(client, "close"), once(server, "close")];
  const request = collect(server);
  client.end("request");
  assert.equal(String(await request), "request");
  const reply = collect(client);
  server.end("reply");
  assert.equal(String(await reply), "reply");
  await Promise.all(closed);
});

test("close waits for a peer that reads late, and nothing is lost", async (t) => {
  const { server, client } = await streams(t);
  const data = pattern(512 * 1024, 7);
  server.end();
  client.resume();
  client.end(data);
  let reading = false;
  let early = false;
  const closing = once(client, "close").then(() => {
    early = !reading;
  });
  // Gives a close that does not wait the time to happen.
  await sleep(1500);
  reading = true;
  assert.equal(sha(await collect(server)), sha(data));
  await closing;
  assert.equal(early, false);
  assert.equal(client.errored, null);
});

test("a slow reader keeps the buffers bounded", async (t) => {
  const window = 64 * 1024;
  const { server, client } = await streams(t, {}, { window });
  const data = pattern(8 * 1024 * 1024, 3);
  let taken = 0;
  const writing = pipeline(
    Readable.from(chunks(data, 64 * 1024)),
    new Writable({
      write(chunk, encoding, callback) {
        client.write(chunk, (err) => {
          taken += err ? 0 : chunk.length;
          callback(err);
        });
      },
      final(callback) {
        client.end(callback);
      },
    }),
  );
  // Until the writer has been stuck for a second.
  let seen = 0;
  let since = performance.now();
  await until(() => {
    if (taken !== seen) [seen, since] = [taken, performance.now()];
    return taken > 0 && performance.now() - since > 1000;
  });
  // The window, the send buffer of the runtime and nothing else.
  assert.ok(taken <= window + 256 * 1024 + 64 * 1024, `${taken} bytes were taken`);
  assert.ok(server.readableLength <= 64 * 1024, `${server.readableLength} bytes wait in the Duplex`);
  const [got] = await Promise.all([collect(server), writing]);
  assert.equal(sha(got), sha(data));
});

test("pipeline rejects when the stream breaks", async (t) => {
  for (const wire of WIRES) {
    const { server, client } = await streams(t, { wire });
    server.on("error", () => {});
    server.resume();
    const endless = new Readable({
      read() {
        this.push(Buffer.alloc(64 * 1024));
      },
    });
    const sending = pipeline(endless, client);
    setTimeout(() => server.destroy(), 200);
    await assert.rejects(sending, { code: "stream_reset" });

    const second = await streams(t, { wire });
    second.server.on("error", () => {});
    const sink = new Writable({ write: (chunk, encoding, callback) => callback() });
    const receiving = pipeline(second.client, sink);
    setTimeout(() => second.server.destroy(), 200);
    await assert.rejects(receiving, { code: "stream_reset" });
  }
});

test("destroy during a write aborts both ends", async (t) => {
  const { server, client } = await streams(t);
  const broken = failure(server);
  const written = new Promise((resolve) => client.write(Buffer.alloc(8 * 1024 * 1024), resolve));
  // Bytes of this write have arrived, and the rest cannot fit the window.
  await once(server, "readable");
  client.destroy();
  assert.ok(await written);
  server.resume();
  assert.equal((await broken).code, "stream_reset");
});

test("a revoke ends a blocked stream at once", async (t) => {
  const storeLess = [];
  for (const wire of WIRES) {
    for (const store of [true, false]) {
      for (const byHost of [true, false]) {
        const l = await streams(t, { wire, store });
        const [endpoint, peer, stream, other] = byHost
          ? [l.host, l.deviceId, l.server, l.client]
          : [l.cli, HOST, l.client, l.server];
        const label = `wire ${wire} store ${store} byHost ${byHost}`;
        other.on("error", () => {});
        const got = [];
        stream.on("data", (chunk) => got.push(chunk));
        // Just after a check of the once a second guard: only the roster signal is fast now.
        // A late wake here weakens the fastest-revoke check, never fails it.
        await sleep(1150);
        const broken = failure(stream);
        const since = performance.now();
        endpoint.revokePeer(peer);
        const err = await broken;
        const took = performance.now() - since;
        assert.ok(took < 10_000, label);
        if (!store) storeLess.push(took);
        assert.equal(err.code, "peer_revoked", label);
        other.write("too late", () => {});
        assert.equal(stream.read(), null, label);
        assert.deepEqual(got, [], label);
      }
    }
  }
  // Without the roster signal every one waits for the once a second check. One of four is
  // enough, so a loaded machine can delay the others.
  assert.ok(Math.min(...storeLess) < 600, `${storeLess}`);
});

test("bytes that wait in the Duplex do not survive a revoke", async (t) => {
  for (const wire of WIRES) {
    for (const store of [true, false]) {
      for (const flow of [false, true]) {
        const { host, deviceId, server, client } = await streams(t, { wire, store });
        const label = `wire ${wire} store ${store} flow ${flow}`;
        server.on("error", () => {});
        client.on("error", () => {});
        client.write("secret");
        // The listener makes the Duplex fetch the bytes; nothing takes them.
        const readable = () => {};
        server.on("readable", readable);
        await once(server, "readable");
        assert.equal(server.readableLength, 6, label);
        const broken = failure(server);
        host.revokePeer(deviceId);
        assert.equal((await broken).code, "peer_revoked", label);
        const got = [];
        if (flow) {
          server.off("readable", readable);
          server.on("data", (chunk) => got.push(chunk));
          server.resume();
          await tick();
        } else {
          assert.equal(server.read(), null, label);
        }
        assert.deepEqual(got, [], label);
      }
    }
  }
});

test("a required capability", async (t) => {
  for (const wire of WIRES) {
    const l = await link(t, { wire });
    const first = await sessions(l);
    const [host, cli] = await Promise.allSettled([
      first.accepted.openStream({ requiredCap: CAP }),
      first.dialed.openStream(),
    ]);
    assert.equal(host.reason?.code, "stream_denied");
    assert.equal(cli.reason?.code, "stream_denied");

    const second = await sessions(l);
    await second.accepted.grant([CAP], 600);
    const { server, client } = await open(t, second, { requiredCap: CAP });
    const got = once(server, "data");
    client.write("ok");
    assert.equal(String((await got)[0]), "ok");
  }
});

test("a host without the option has no streams", async (t) => {
  for (const wire of WIRES) {
    const l = await link(t, { wire, config: null });
    const accepting = l.accept().catch(() => {});
    await assert.rejects(l.connect(), { code: "stream_unsupported" });
    await accepting;
  }
});

test("message and stream sessions stay apart", async (t) => {
  for (const wire of WIRES) {
    const l = await link(t, { wire });
    const plain = await sessions(l, { stream: false });
    assert.deepEqual([plain.dialed.isStream, plain.accepted.isStream], [false, false]);
    await assert.rejects(plain.dialed.openStream(), { code: "stream_not_negotiated" });

    const pair = await sessions(l);
    assert.deepEqual([pair.dialed.isStream, pair.accepted.isStream], [true, true]);
    await assert.rejects(pair.dialed.sendData(Buffer.from("x")), { code: "stream_session" });
    await assert.rejects(pair.accepted.sendData(Buffer.from("x")), { code: "stream_session" });
    await assert.rejects(pair.dialed.openStream({ requiredCapability: CAP }), {
      code: "stream_invalid_config",
    });
    await assert.rejects(pair.dialed.openStream({ window: 1 }), { code: "stream_invalid_config" });
    await assert.rejects(pair.dialed.openStream({ keepaliveMs: 500 }), {
      code: "stream_invalid_config",
    });
    await open(t, pair, { keepaliveMs: 0 }, { keepaliveMs: 1000 });
    await assert.rejects(pair.dialed.openStream(), { code: "stream_already_open" });
  }
});

test("a host limits the streams of one peer", async (t) => {
  for (const wire of WIRES) {
    const config = '{"acceptStreams": true, "maxStreamsPerPeer": 1}';
    const l = await link(t, { wire, config });
    await open(t, await sessions(l));
    const over = assert.rejects(l.accept(), { code: "capacity_exceeded" });
    await assert.rejects(async () => (await l.connect()).openStream(), { code: "stream_busy" });
    await over;
  }
  const s = scope(t);
  const host = s.endpoint(null, HOST);
  assert.throws(() => host.configureTransportsJson('{"max_streams": 0}'), /max_streams/);
});

test("closeStream resolves once the peer is done, dropping unread input", async (t) => {
  const { server, client } = await streams(t);
  const request = collect(server).then((got) => {
    server.end();
    return got;
  });
  server.write(pattern(4 * 1024 * 1024, 5), () => {});
  client.write("last words");
  await client.closeStream();
  assert.equal(String(await request), "last words");
  assert.equal(client.destroyed, true);
  assert.equal(client.errored, null);
});

test("closeStream rejects when the peer stays", async (t) => {
  const { server, client } = await streams(t);
  const broken = failure(server);
  server.resume();
  await assert.rejects(client.closeStream(500), { code: "stream_timeout" });
  assert.equal(client.destroyed, true);
  assert.equal((await broken).code, "stream_reset");
});

/** Both sides of the client ended, and its peer reads nothing: the Duplex waits in `destroy`. */
async function lingering(t, beforeEnd = () => {}) {
  const { server, client } = await streams(t);
  const peer = failure(server);
  server.end();
  client.resume();
  await once(client, "end");
  beforeEnd();
  const failed = failure(client);
  client.end("unread");
  await until(() => client.destroyed);
  let closed = false;
  client.once("close", () => (closed = true));
  return { client, failed, peer, closed: () => closed };
}

const NO_MOCK_TIMERS =
  Number(process.versions.node.split(".")[0]) < 22 && "needs the mock timers of Node 22";

test(
  "the wait after both sides ended has a limit of 120 s",
  { skip: NO_MOCK_TIMERS, timeout: 60_000 },
  async (t) => {
    const l = await lingering(t, () => t.mock.timers.enable({ apis: ["setTimeout"] }));
    t.mock.timers.tick(119_999);
    for (let i = 0; i < 100; i += 1) await tick();
    assert.equal(l.closed(), false);
    t.mock.timers.tick(1);
    assert.equal((await l.failed).code, "stream_timeout");
    assert.equal((await l.peer).code, "stream_reset");
  },
);

test("a second destroy ends that wait at once", { timeout: 60_000 }, async (t) => {
  const l = await lingering(t);
  for (let i = 0; i < 100; i += 1) await tick();
  assert.equal(l.closed(), false);
  l.client.destroy();
  assert.equal((await l.failed).code, "stream_closed");
  assert.equal((await l.peer).code, "stream_reset");
});

test("closeStream refuses a linger out of bounds and leaves the stream open", async (t) => {
  const { server, client } = await streams(t);
  for (const bad of [-1, Number.NaN, Infinity, 120_001, 2 ** 31, "5", null]) {
    await assert.rejects(client.closeStream(bad), { code: "stream_invalid_config" }, `${bad}`);
    assert.equal(client.destroyed, false, `${bad}`);
    assert.equal(client.writableEnded, false, `${bad}`);
  }
  const request = once(server, "data");
  client.write("still open");
  assert.equal(String((await request)[0]), "still open");
  server.resume();
  server.end();
  await client.closeStream(120_000);
});

test("a window or time that is no whole number in bounds is refused", async (t) => {
  const l = await link(t);
  const pair = await sessions(l);
  for (const bad of [
    { window: Number.NaN },
    { window: -1 },
    { window: 65536.5 },
    { window: 2 ** 32 },
    { maxSendWindow: Number.NaN },
    { keepaliveMs: Number.NaN },
    { keepaliveMs: -1 },
    { keepaliveMs: 1500.5 },
    { keepaliveMs: 2 ** 60 },
    { timeoutMs: Number.NaN },
  ]) {
    const [name, value] = Object.entries(bad)[0];
    await assert.rejects(
      pair.dialed.openStream(bad),
      { code: "stream_invalid_config" },
      `${name} ${value}`,
    );
  }
  await open(t, pair);
});

const PY_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "python");
const PY_HOST = `
import json, sys, tendril

host = tendril.Endpoint(None, "stream-host")
host.configure_transports_json('{"accept_streams": true}')
print(host.serve_direct("127.0.0.1:0"), flush=True)
print(host.issue_code("lan"), flush=True)
request = json.loads(host.pair_accept(20000))
host.confirm_peer(request["device_id"], request["sas"])
print("paired", flush=True)
for _ in range(2):
    session = host.accept_session(20000)
    stream = session.open_stream()
    stream.writelines([stream.read()])
    stream.close()
`;

test(
  "a Python host serves a Node client",
  {
    skip:
      !fs.existsSync(path.join(PY_DIR, "tendril", "_tendril.so")) &&
      "needs the built Python binding",
  },
  async (t) => {
    const child = spawn("python3", ["-c", PY_HOST], {
      cwd: PY_DIR,
      stdio: ["ignore", "pipe", "inherit"],
    });
    t.after(() => child.kill());
    const exited = once(child, "exit");
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const line = async () => (await lines.next()).value;
    const addr = await line();
    const code = await line();
    const cli = scope(t).endpoint(null, "stream-cli");
    const { sas } = JSON.parse(await cli.pairInitiate(addr, code));
    assert.equal(await line(), "paired");
    cli.confirmPeer(HOST, sas);
    const data = pattern(1024 * 1024, 9);
    for (let i = 0; i < 2; i += 1) {
      const session = await cli.connectWithOptions(
        HOST,
        JSON.stringify({ endpoint: addr, stream: true }),
      );
      const stream = await session.openStream();
      const closed = once(stream, "close");
      const reply = collect(stream);
      stream.end(data);
      assert.equal(sha(await reply), sha(data));
      await closed;
    }
    assert.equal((await exited)[0], 0);
  },
);
