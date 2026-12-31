// Loopback tests for the MCP phone approval starter template.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const agentScript = join(here, "agent.mjs");
const phoneScript = join(here, "phone.mjs");

function startHalf(name, script, args, stateDir) {
  const proc = spawn(process.execPath, [script, ...args], {
    env: {
      ...process.env,
      TENDRIL_LISTEN: "127.0.0.1:0",
      TENDRIL_STATE: stateDir,
    },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let offset = 0;
  let exited = false;
  let exitInfo = null;
  const waiters = new Set();

  const diag = () =>
    `${name} (exit ${exitInfo ? (exitInfo.code ?? exitInfo.signal) : "running"})\nstdout:\n${stdout}\nstderr:\n${stderr}`;

  const failWaiters = (err) => {
    for (const waiter of [...waiters]) {
      waiters.delete(waiter);
      waiter.reject(err);
    }
  };

  const checkWaiters = () => {
    for (const waiter of [...waiters]) {
      const idx = stdout.indexOf(waiter.marker, offset);
      if (idx === -1) continue;
      if (waiter.line) {
        const end = stdout.indexOf("\n", idx + waiter.marker.length);
        if (end === -1) continue;
        const value = stdout.slice(idx + waiter.marker.length, end).trim();
        offset = end + 1;
        waiters.delete(waiter);
        waiter.resolve(value);
      } else {
        offset = idx + waiter.marker.length;
        waiters.delete(waiter);
        waiter.resolve(waiter.marker);
      }
    }
  };

  const done = new Promise((resolve, reject) => {
    proc.once("error", (err) => {
      exited = true;
      failWaiters(new Error(`${name} failed to start: ${err.message}\n${diag()}`));
      reject(err);
    });
    proc.once("close", (code, signal) => {
      exited = true;
      exitInfo = { code, signal };
      failWaiters(new Error(`${name} ended early before expected output\n${diag()}`));
      resolve(exitInfo);
    });
  });
  done.catch(() => {});

  proc.stdin.on("error", () => {});
  proc.stdout.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => {
    stdout += chunk;
    checkWaiters();
  });
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderr += chunk;
  });

  const waitFor = (marker, line) =>
    new Promise((resolve, reject) => {
      const waiter = { marker, line, resolve, reject };
      waiters.add(waiter);
      checkWaiters();
      if (waiters.has(waiter) && exited) {
        waiters.delete(waiter);
        reject(new Error(`${name} ended before ${JSON.stringify(marker)}\n${diag()}`));
      }
    });

  return {
    expectLine: (marker) => waitFor(marker, true),
    expectText: (marker) => waitFor(marker, false),
    answer: (text) => proc.stdin.write(`${text}\n`),
    waitExit: () => done,
    output: () => ({ stdout, stderr }),
    diag,
    async stop() {
      if (!exited) {
        proc.kill("SIGTERM");
        let timer;
        await Promise.race([
          done.catch(() => {}),
          new Promise((resolve) => {
            timer = setTimeout(() => {
              if (!exited) proc.kill("SIGKILL");
              resolve();
            }, 5_000);
            timer.unref();
          }),
        ]);
        clearTimeout(timer);
      }
      await done.catch(() => {});
    },
  };
}

async function runFlow(approve) {
  const state = await mkdtemp(join(tmpdir(), "tendril-mcp-approval-"));
  let agent;
  let phone;
  try {
    agent = startHalf("agent", agentScript, [], join(state, "agent"));
    const uri = await agent.expectLine("URI: ");
    phone = startHalf("phone", phoneScript, [uri], join(state, "phone"));

    const [agentSas, phoneSas] = await Promise.all([
      agent.expectLine("SAS: "),
      phone.expectLine("SAS: "),
    ]);
    assert.equal(phoneSas, agentSas);

    await agent.expectText("[y/N] ");
    agent.answer("y");
    await agent.expectLine("CONFIRMED");

    await phone.expectText("[y/N] ");
    phone.answer("y");
    await phone.expectText("Approve ");
    await phone.expectText("[y/N] ");
    phone.answer(approve ? "y" : "n");

    const [agentExit, phoneExit] = await Promise.all([agent.waitExit(), phone.waitExit()]);
    assert.equal(phoneExit.code, 0, phone.diag());
    assert.equal(agentExit.code, approve ? 0 : 1, agent.diag());
    assert.match(agent.output().stdout, approve ? /^APPROVED$/m : /^DENIED$/m);
  } finally {
    await Promise.allSettled([agent?.stop(), phone?.stop()]);
    await rm(state, { recursive: true, force: true });
  }
}

test("starter scripts stay within 60 lines", async () => {
  for (const script of [agentScript, phoneScript]) {
    const content = await readFile(script, "utf8");
    assert.ok(content.length > 0, `${script} is empty`);
    const lines = content.replace(/\r?\n$/, "").split(/\r?\n/);
    assert.ok(lines.length <= 60, `${script} has ${lines.length} lines (max 60)`);
  }
});

test("approves a tool call over loopback", { timeout: 60_000 }, async () => {
  await runFlow(true);
});

test("denies a tool call over loopback", { timeout: 60_000 }, async () => {
  await runFlow(false);
});
