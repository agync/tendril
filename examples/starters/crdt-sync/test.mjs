// Loopback test for the CRDT expiring-grant starter pair.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { initTendril } from "@tendril-sdk/web";
import { syncDoc } from "./browser.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const relayBin = process.env.TENDRIL_RELAY_BIN ?? resolve(repoRoot, "target/debug/tendril-relay");
const hostScript = resolve(here, "host.mjs");

function startRelay(binary) {
  const proc = spawn(binary, ["--listen", "127.0.0.1:0", "--host", "127.0.0.1"], {
    env: { ...process.env, RUST_LOG: "info", NO_COLOR: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  const url = new Promise((resolveUrl, rejectUrl) => {
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };
    const timer = setTimeout(() => {
      finish(rejectUrl, new Error(`relay timed out waiting for listen URL:\n${output}`));
    }, 15_000);
    const onData = (chunk) => {
      if (settled) return;
      output += chunk.toString("utf8");
      const match = output.match(/ws:\/\/127\.0\.0\.1:\d+\/v1\/relay/);
      if (match) finish(resolveUrl, match[0]);
    };
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    proc.once("error", (err) => finish(rejectUrl, err));
    proc.once("exit", (code, signal) => {
      finish(rejectUrl, new Error(`relay exited (${code ?? signal}) before ready:\n${output}`));
    });
  });
  return { proc, url };
}

function attachOutput(proc) {
  const lines = [];
  let stderr = "";
  let closed = false;
  let exitCode = null;
  const waiters = [];
  const rl = createInterface({ input: proc.stdout });
  const wake = () => {
    while (waiters.length > 0) waiters.shift()();
  };
  rl.on("line", (line) => {
    lines.push(line);
    wake();
  });
  proc.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });
  const exited = new Promise((done) => {
    proc.once("close", (code) => {
      closed = true;
      exitCode = code;
      rl.close();
      wake();
      done(code);
    });
  });
  const waitFor = async (marker, timeoutMs = 15_000) => {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      for (const line of lines) {
        const idx = line.indexOf(marker);
        if (idx >= 0) return line.slice(idx + marker.length);
      }
      if (closed) {
        throw new Error(`host exited (${exitCode}) before ${marker}\n${stderr}`);
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`timed out waiting for ${marker}\n${lines.join("\n")}\n${stderr}`);
      }
      await new Promise((done) => {
        const onEvent = () => {
          clearTimeout(timer);
          done();
        };
        const timer = setTimeout(() => {
          const i = waiters.indexOf(onEvent);
          if (i >= 0) waiters.splice(i, 1);
          done();
        }, remaining);
        waiters.push(onEvent);
      });
    }
  };
  return { lines, waitFor, exited, stderr: () => stderr };
}

async function stopProc(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((done) => proc.once("exit", done));
  proc.kill("SIGTERM");
  const timer = setTimeout(() => {
    if (proc.exitCode === null && proc.signalCode === null) proc.kill("SIGKILL");
  }, 5_000);
  timer.unref();
  await exited;
  clearTimeout(timer);
}

test("starter files stay within 60 lines", async () => {
  for (const file of ["host.mjs", "browser.js"]) {
    const content = await readFile(resolve(here, file), "utf8");
    const lines = content.trimEnd().split("\n").length;
    assert.ok(lines <= 60, `${file} has ${lines} lines (max 60)`);
  }
});

test("syncs before grant expiry and rejects updates after expiry", { timeout: 60_000 }, async () => {
  const wasm = new URL("../pkg/tendril_wasm_bg.wasm", import.meta.resolve("@tendril-sdk/web"));
  await initTendril({ module_or_path: await readFile(wasm) });
  const stateDir = await mkdtemp(join(tmpdir(), "tendril-crdt-"));
  let relay;
  let host;
  let session;
  try {
    relay = startRelay(relayBin);
    const relayUrl = await relay.url;
    host = spawn(process.execPath, [hostScript], {
      env: {
        ...process.env,
        TENDRIL_LISTEN: "127.0.0.1:0",
        TENDRIL_RELAY: relayUrl,
        TENDRIL_GRANT_TTL: "2",
        TENDRIL_STATE: join(stateDir, "host"),
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const hostOut = attachOutput(host);
    const uri = (await hostOut.waitFor("URI: ")).trim();
    const logs = [];
    const started = await syncDoc(
      uri,
      async () => {
        const hostSas = (await hostOut.waitFor("SAS: ")).trim();
        const browserSas = logs.find((line) => line.startsWith("SAS: "))?.slice(5).trim();
        assert.equal(browserSas, hostSas, "browser and host SAS must match");
        host.stdin.write("y\n");
        await hostOut.waitFor("CONFIRMED");
        return true;
      },
      (line) => logs.push(line),
    );
    assert.ok(started, "syncDoc should return helpers after confirmation");
    session = started.session;

    await started.sendUpdate(JSON.stringify({ key: "a", value: 1 }));
    const frame1 = await started.nextFrame(15_000);
    assert.ok(frame1, "expected merged state while grant is valid");
    assert.deepEqual(JSON.parse(frame1), { a: 1 });
    const merged1 = await hostOut.waitFor("MERGED: ");
    assert.deepEqual(JSON.parse(merged1), { a: 1 });
    assert.ok(logs.includes("GRANT_UPDATED"), "browser should handle grant_updated");

    await new Promise((r) => setTimeout(r, 3_200));
    await session.tick();
    await started.sendUpdate(JSON.stringify({ key: "b", value: 2 }));
    await hostOut.waitFor("GRANT_EXPIRED");
    const frame2 = await started.nextFrame(15_000);
    if (frame2 !== null) assert.deepEqual(JSON.parse(frame2), { error: "grant_expired" });

    const exitCode = await hostOut.exited;
    assert.equal(exitCode, 0, `host exited with ${exitCode}:\n${hostOut.stderr()}`);
    assert.ok(logs.includes("GRANT_REJECTED"), "browser should handle grant_rejected");
    const mergedLines = hostOut.lines.filter((line) => line.startsWith("MERGED: "));
    assert.equal(mergedLines.length, 1, "host must not merge after grant expiry");
    assert.ok(!mergedLines[0].includes('"b"'), "expired update must not appear in merged state");
  } finally {
    if (session && !session.isClosed()) {
      await session.close().catch(() => {});
    }
    await stopProc(host);
    await stopProc(relay?.proc);
    await rm(stateDir, { recursive: true, force: true });
  }
});
