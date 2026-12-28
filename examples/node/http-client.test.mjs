// The Node HTTP client against the Go host fixture (examples/go/http/fixture).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import http2 from "node:http2";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { after, test } from "node:test";
import tendril from "@tendril-sdk/node";
import { connectHttp, request } from "./http-client.mjs";

const fixture = resolve(process.env.TENDRIL_HTTP_FIXTURE ?? "target/examples-go/http-fixture");
const cleanups = [];
after(async () => {
  for (const cleanup of cleanups.reverse()) await cleanup();
});

/** Starts the Go host, pairs a client with it and connects. */
async function world(...flags) {
  const state = await mkdtemp(join(tmpdir(), "tendril-http-"));
  cleanups.push(() => rm(state, { recursive: true, force: true }));
  const host = spawn(fixture, flags, {
    env: { ...process.env, TENDRIL_STATE: join(state, "host") },
    stdio: ["pipe", "pipe", "ignore"],
  });
  cleanups.push(() => host.kill());
  const lines = createInterface({ input: host.stdout })[Symbol.asyncIterator]();
  const expect = async (marker) => {
    for (;;) {
      const { value, done } = await lines.next();
      assert.ok(!done, `the host ended before ${marker}`);
      if (value.startsWith(marker)) return value.slice(marker.length).trim();
    }
  };
  const address = await expect("ADDRESS:");
  const uri = await expect("URI:");
  const client = new tendril.Endpoint(join(state, "client"), "phone");
  const hostId = JSON.parse(await client.pairUri(uri)).host_id;
  await expect("PEER:");
  return {
    connect: () => connectHttp(client, hostId, address),
    revoke: async () => {
      host.stdin.write("revoke\n");
      await expect("REVOKED");
    },
  };
}

/** Reads `bytes` of a response that does not end, or fails if the response does. */
function atLeast(call, bytes) {
  return new Promise((done, fail) => {
    let seen = 0;
    const count = (chunk) => {
      seen += chunk.length;
      if (seen < bytes) return;
      call.off("data", count);
      call.pause();
      done();
    };
    call.on("data", count);
    call.once("close", () => fail(new Error(`closed after ${seen} of ${bytes} bytes`)));
    call.resume();
  });
}

test("a session whose stream does not open is closed", async () => {
  let closed = false;
  const session = {
    openStream: async () => {
      throw Object.assign(new Error("denied"), { code: "stream_denied" });
    },
    close: async () => {
      closed = true;
    },
  };
  const client = { connectWithOptions: async () => session };
  await assert.rejects(connectHttp(client, "host"), { code: "stream_denied" });
  assert.ok(closed, "the session stayed open");
});

test("requests, bodies and a cancel share one session", { timeout: 60_000 }, async () => {
  const { connect } = await world();
  const http = await connect();
  cleanups.push(() => http.destroy());

  const together = Array.from({ length: 20 }, () => request(http, { ":path": "/together?n=20" }));
  for (const response of await Promise.all(together)) {
    assert.equal(response.status, 200);
    assert.equal(response.body.toString(), "together");
  }

  const sent = randomBytes(5 << 20);
  const echo = await request(http, { ":method": "POST", ":path": "/echo" }, sent);
  const digest = (data) => createHash("sha256").update(data).digest("hex");
  assert.equal(echo.body.length, sent.length);
  assert.equal(digest(echo.body), digest(sent));

  const abort = new AbortController();
  const cancelled = request(http, { ":path": "/endless" }, undefined, { signal: abort.signal });
  const other = http.request({ ":path": "/endless" });
  other.on("error", () => {});
  setTimeout(() => abort.abort(), 200);
  await assert.rejects(cancelled, { name: "AbortError" });
  await atLeast(other, 4 << 20);
  other.close(http2.constants.NGHTTP2_CANCEL);
  assert.equal((await request(http, { ":path": "/whoami" })).status, 200);
});

test("a peer without the capability is refused", { timeout: 60_000 }, async () => {
  const { connect } = await world("-deny");
  await assert.rejects(connect(), { code: "stream_denied" });
});

test("a revoke cuts a download with an error", { timeout: 60_000 }, async () => {
  const { connect, revoke } = await world();
  const http = await connect();
  cleanups.push(() => http.destroy());
  const download = request(http, { ":path": "/endless" });
  const rejected = assert.rejects(download);
  await request(http, { ":path": "/whoami" });
  await revoke();
  await rejected;
  await assert.rejects(request(http, { ":path": "/whoami" }));
});
