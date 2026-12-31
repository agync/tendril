// The peers list, session path, path checks, pairing error codes and the accept call.
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";

import tendril from "../index.js";

const { Endpoint } = tendril;

const PEER_FIELDS = [
  "device_id",
  "direction",
  "fingerprint",
  "has_routes",
  "kind",
  "min_wire_version",
  "name",
  "peer_id",
  "shared_signing_key_peers",
  "state",
  "unlinked_key_hint",
];

const info = (ep) => JSON.parse(ep.infoJson());
const peers = async (ep) => JSON.parse(await ep.peers());
const peerStates = async (ep) => Object.fromEntries((await peers(ep)).map((p) => [p.peer_id, p.state]));
const otherSas = (sas) => (sas === "000000" ? "111111" : "000000");
/** A code of the right shape that is not `code`. */
const wrong = (code) => code.slice(0, -1) + (code.endsWith("A") ? "B" : "A");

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
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-peers-"));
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

/** An accept call, watched for whether it is still waiting. */
function watch(call) {
  const state = { settled: false, error: null };
  const result = call.then(
    (json) => {
      state.settled = true;
      return JSON.parse(json);
    },
    (err) => {
      state.settled = true;
      state.error = err;
      throw err;
    },
  );
  result.catch(() => {});
  return {
    result,
    async running() {
      await sleep(300);
      return !state.settled;
    },
  };
}

/** Pairs with a typed code; returns the device id and the SAS, unconfirmed. */
async function pair(host, cli, addr, wire = 1) {
  const code = host.issueCode("lan");
  const [cliRaw, accRaw] = await Promise.all(
    wire === 1
      ? [cli.pairInitiate(addr, code), host.pairAccept(10000)]
      : [cli.pairV2Initiate(addr, code), host.pairV2Accept(10000)],
  );
  return { deviceId: JSON.parse(accRaw).device_id, sas: JSON.parse(cliRaw).sas };
}

test("peers lists states after pairing, revoke and reopen", async (t) => {
  const s = scope(t);
  const hostDir = s.stateDir();
  const host = s.endpoint(hostDir, "peers-host");
  const cli = s.endpoint(s.stateDir(), "peers-cli");
  const addr = await host.serveDirect("127.0.0.1:0");
  assert.deepEqual(await peers(host), []);

  const { deviceId, sas } = await pair(host, cli, addr);
  assert.deepEqual(await peerStates(host), { [deviceId]: "pending" });
  // The unpinned host is only a claim until the SAS is confirmed.
  assert.deepEqual(await peerStates(cli), {});
  const [claim] = JSON.parse(await cli.pendingHosts());
  assert.equal(claim.host_id, "peers-host");
  host.confirmPeer(deviceId, sas);
  cli.confirmPeer("peers-host", sas);
  assert.deepEqual(await peerStates(cli), { "peers-host": "active" });

  const [row] = await peers(host);
  assert.deepEqual(Object.keys(row).sort(), PEER_FIELDS);
  assert.equal(row.state, "active");
  assert.equal(row.direction, "device");
  assert.equal(row.device_id, deviceId);
  assert.equal(row.unlinked_key_hint, false);
  assert.deepEqual(row.shared_signing_key_peers, []);
  assert.ok(!(await host.peers()).includes(sas));
  const [cliRow] = await peers(cli);
  assert.equal(cliRow.direction, "host");
  assert.equal(cliRow.unlinked_key_hint, false);
  assert.deepEqual(cliRow.shared_signing_key_peers, []);

  assert.deepEqual(host.revokePeer(deviceId), []);
  assert.deepEqual(await peerStates(host), { [deviceId]: "revoked" });
  host.close();
  assert.deepEqual(await peerStates(s.endpoint(hostDir, null)), { [deviceId]: "revoked" });
});

test("peers flags entries sharing a signing key with a different static key", async (t) => {
  const s = scope(t);
  const hostDir = s.stateDir();
  const host = s.endpoint(hostDir, "hint-host");
  const addr = await host.serveDirect("127.0.0.1:0");
  const ids = [];
  for (const label of ["a", "b", "c"]) {
    const cli = s.endpoint(null, `hint-cli-${label}`);
    const { deviceId, sas } = await pair(host, cli, addr);
    host.confirmPeer(deviceId, sas);
    ids.push(deviceId);
  }
  const [idA, idB, idC] = ids;
  host.close();

  const rosterPath = path.join(hostDir, "roster.json");
  const doc = JSON.parse(fs.readFileSync(rosterPath, "utf8"));
  doc.entries[idB].signing_pub = doc.entries[idA].signing_pub;
  fs.writeFileSync(rosterPath, JSON.stringify(doc), { mode: 0o600 });
  fs.chmodSync(rosterPath, 0o600);

  const reopened = s.endpoint(hostDir, null);
  const byId = Object.fromEntries((await peers(reopened)).map((p) => [p.peer_id, p]));
  assert.equal(byId[idA].unlinked_key_hint, true);
  assert.deepEqual(byId[idA].shared_signing_key_peers, [idB]);
  assert.equal(byId[idB].unlinked_key_hint, true);
  assert.deepEqual(byId[idB].shared_signing_key_peers, [idA]);
  assert.equal(byId[idC].unlinked_key_hint, false);
  assert.deepEqual(byId[idC].shared_signing_key_peers, []);
});

test("revokePeer returns what else shares a key", async (t) => {
  const s = scope(t);
  const host = s.endpoint(s.stateDir(), "listing-host");
  const cli = s.endpoint(null, "listing-cli");
  const addr = await host.serveDirect("127.0.0.1:0");
  const { deviceId, sas } = await pair(host, cli, addr);
  host.confirmPeer(deviceId, sas);
  host.addTrustAnchor("ci", Buffer.from(info(cli).signing_pub, "base64url"));

  assert.deepEqual(host.revokePeer(deviceId), [
    { id: "ci", name: "ci", kind: "trust_anchor", reason: "same_signing_key" },
  ]);
  assert.deepEqual(await peerStates(host), { [deviceId]: "revoked" });
  assert.deepEqual(host.revokePeer(deviceId), []);
});

for (const wire of [1, 2]) {
  test(`session path, authorize and path checks on wire ${wire}`, async (t) => {
    const s = scope(t);
    const host = s.endpoint(s.stateDir(), `path-host-${wire}`);
    const cli = s.endpoint(null, `path-cli-${wire}`);
    const addr = await host.serveDirect("127.0.0.1:0");
    const { deviceId, sas } = await pair(host, cli, addr, wire);
    host.confirmPeer(deviceId, sas);
    cli.confirmPeer(`path-host-${wire}`, sas);
    const grant = host.mintGrant(deviceId, ["fs.read:/photos/*"], 3600);

    const [hostSess, cliSess] = await Promise.all(
      wire === 1
        ? [host.acceptSession(10000), cli.connect(addr, `path-host-${wire}`, grant, null)]
        : [host.acceptV2(10000), cli.connectV2(addr, `path-host-${wire}`, grant, null)],
    );
    t.after(() => cliSess.close().catch(() => {}));

    // Read without await: a Promise here would be truthy and allow everything.
    assert.equal(hostSess.authorize("x"), false);
    assert.equal(hostSess.path, "direct");
    assert.equal(cliSess.path, "direct");
    const wantRoute = { provider: "direct", path_class: "lan", upgraded: false };
    for (const sess of [hostSess, cliSess]) {
      const rawRoute = sess.routeJson();
      assert.equal(rawRoute.includes("127.0.0.1"), false);
      assert.deepEqual(JSON.parse(rawRoute), wantRoute);
    }

    assert.equal(hostSess.authorizePath("fs.read", "/photos/a.jpg"), true);
    assert.equal(hostSess.authorizePath("fs.read", "/photos/Summer%202026.jpg"), true);
    for (const [action, p] of [
      ["fs.write", "/photos/a.jpg"],
      ["fs.read", "/docs/a.jpg"],
      ["fs.read", "/photos/Summer 2026.jpg"],
      ["fs.read", "/photos/%2e%2e/secret"],
      ["fs.read", "/photos/%c3%a9.jpg"],
      ["fs.read", "/photos/..?x"],
      ["fs.read", "/photos/..#x"],
      ["fs.read", "/photos/../secret"],
    ]) {
      assert.equal(hostSess.authorizePath(action, p), false, `${action} ${p}`);
    }

    // The same strings are tested in every binding: the one form of path text.
    for (const [name, encoded] of [
      ["a&b (1)+\u00e9?#%'!~", "a%26b%20(1)%2B%C3%A9%3F%23%25'!~"],
      ["e\u0301", "e%CC%81"],
    ]) {
      assert.equal(encodeURIComponent(name), encoded);
      assert.equal(hostSess.authorizePath("fs.read", `/photos/${encoded}`), true, encoded);
      assert.equal(decodeURIComponent(encoded), name);
    }
    assert.equal(hostSess.authorizePath("fs.read", `/photos/${encodeURIComponent("*")}`), false);
    assert.equal(hostSess.authorizePath("fs.read", "/photos/%2A"), false);
  });
}

test("a malformed or wrong code rejects with a code, and the accept call goes on", async (t) => {
  const s = scope(t);
  const host = s.endpoint(null, "code-host");
  const cli = s.endpoint(null, "code-cli");
  const addr = await host.serveDirect("127.0.0.1:0");
  for (const code of ["1234-5678", "TND-ABCD", ""]) {
    await assert.rejects(cli.pairInitiate(addr, code), { code: "pairing_code_invalid" });
    await assert.rejects(cli.pairV2Initiate(addr, code), { code: "pairing_code_invalid" });
  }

  const accept = watch(host.pairAccept(15000));
  const code = host.issueCode("lan");
  await assert.rejects(cli.pairInitiate(addr, wrong(code)), (err) => {
    assert.equal(err.code, "pairing_auth_failed", err.message);
    assert.ok(!err.message.includes("[tendril-code:"), err.message);
    return true;
  });
  assert.ok(await accept.running(), "the accept call ended");
  const sas = JSON.parse(await cli.pairInitiate(addr, code)).sas;
  assert.equal((await accept.result).sas, sas);
});

test("one v2 accept call survives a wrong code", async (t) => {
  const s = scope(t);
  const host = s.endpoint(s.stateDir(), "code2-host");
  const cli = s.endpoint(null, "code2-cli");
  const addr = await host.serveDirect("127.0.0.1:0");
  const accept = watch(host.pairV2Accept(15000));
  const code = host.issueCode("lan");
  await assert.rejects(cli.pairV2Initiate(addr, wrong(code)), { code: "pairing_auth_failed" });
  assert.ok(await accept.running(), "the accept call ended");
  const sas = JSON.parse(await cli.pairV2Initiate(addr, code)).sas;
  assert.equal((await accept.result).sas, sas);
});

test("an accept timeout carries no code", async (t) => {
  const host = scope(t).endpoint(null, "quiet-host");
  await host.serveDirect("127.0.0.1:0");
  await assert.rejects(host.pairAccept(100), (err) => {
    assert.ok(!err.code?.startsWith("pairing"), String(err.code));
    return true;
  });
});

test("confirm errors are typed and a repeated confirm works", async (t) => {
  const s = scope(t);
  const host = s.endpoint(s.stateDir(), "conf-host");
  const cli = s.endpoint(null, "conf-cli");
  const addr = await host.serveDirect("127.0.0.1:0");
  const { deviceId, sas } = await pair(host, cli, addr);

  assert.throws(() => host.confirmPeer("no-such-peer", sas), { code: "peer_not_found" });
  assert.throws(() => host.confirmPeer(deviceId, null), { code: "pairing_sas_required" });
  assert.throws(() => host.confirmPeer(deviceId, otherSas(sas)), { code: "pairing_sas_mismatch" });
  host.confirmPeer(deviceId, sas);
  host.confirmPeer(deviceId, sas);
  assert.throws(() => host.confirmPeer(deviceId, otherSas(sas)), { code: "pairing_sas_mismatch" });
  host.revokePeer(deviceId);
  assert.throws(() => host.confirmPeer(deviceId, sas), { code: "peer_revoked" });
});

function assertRepeatConfirm(cli, hostId, sas) {
  cli.confirmPeer(hostId, sas);
  assert.throws(() => cli.confirmPeer(hostId, otherSas(sas)), { code: "pairing_sas_mismatch" });
}

for (const wire of [1, 2]) {
  for (const stored of [true, false]) {
    test(`repeat confirm after a pairing URI, wire ${wire}, stored ${stored}`, async (t) => {
      const s = scope(t);
      const name = `uri-host-${wire}-${Number(stored)}`;
      const host = s.endpoint(s.stateDir(), name);
      const cliDir = stored ? s.stateDir() : null;
      const cli = s.endpoint(cliDir, `uri-cli-${wire}-${Number(stored)}`);
      await host.serveDirect("127.0.0.1:0");
      const { uri } = JSON.parse(await host.issuePairingUri());
      const [raw] = await Promise.all(
        wire === 1
          ? [cli.pairUri(uri), host.pairAccept(10000)]
          : [cli.pairV2Uri(uri), host.pairV2Accept(10000)],
      );
      const res = JSON.parse(raw);
      assert.equal(res.status, "active");
      assertRepeatConfirm(cli, name, res.sas);
      if (cliDir) {
        cli.close();
        assertRepeatConfirm(s.endpoint(cliDir, null), name, res.sas);
      }
    });
  }
}

for (const stored of [true, false]) {
  test(`repeat confirm after a pinned Wire v2 code, stored ${stored}`, async (t) => {
    const s = scope(t);
    const name = `pin-host-${Number(stored)}`;
    const host = s.endpoint(null, name);
    const cliDir = stored ? s.stateDir() : null;
    const cli = s.endpoint(cliDir, `pin-cli-${Number(stored)}`);
    const addr = await host.serveDirect("127.0.0.1:0");
    const pin = JSON.stringify({
      host_id: name,
      static_pub_b64: info(host).static_pub,
      signing_pin_b64: info(host).signing_pub_hash,
    });
    const [raw] = await Promise.all([
      cli.pairV2Initiate(addr, host.issueCode("lan"), null, null, null, pin),
      host.pairV2Accept(10000),
    ]);
    const res = JSON.parse(raw);
    assert.equal(res.status, "active");
    assertRepeatConfirm(cli, name, res.sas);
    if (cliDir) {
      cli.close();
      assertRepeatConfirm(s.endpoint(cliDir, null), name, res.sas);
    }
  });
}

test("the enrolment policy is read for each attempt of a waiting call", async (t) => {
  const s = scope(t);
  const host = s.endpoint(s.stateDir(), "m2m-host");
  const anchor = s.endpoint(null, "m2m-anchor");
  const workers = [0, 1, 2].map((i) => s.endpoint(null, `m2m-cli-${i}`));
  const addr = await host.serveDirect("127.0.0.1:0");
  const hostStatic = Buffer.from(info(host).static_pub, "base64url");
  const hostSigning = Buffer.from(info(host).signing_pub, "base64url");
  const enroll = (cli) =>
    cli.enrollInitiate(
      addr,
      "m2m-host",
      hostStatic,
      hostSigning,
      anchor.mintEnrollmentToken("m2m-host", null, 900),
    );

  // On while the call waits.
  let accept = watch(host.pairAccept(15000));
  await sleep(300);
  host.addTrustAnchor("m2m-anchor", Buffer.from(info(anchor).signing_pub, "base64url"));
  assert.equal(JSON.parse(await enroll(workers[0])).status, "active");
  assert.equal((await accept.result).status, "active");

  // Off while the call waits: the claim is refused and the call goes on.
  accept = watch(host.pairAccept(15000));
  await sleep(300);
  host.revokeTrustAnchor("m2m-anchor");
  await assert.rejects(enroll(workers[1]), (err) => {
    assert.ok(["pairing_auth_failed", "enrollment_anchor_untrusted"].includes(err.code), err.message);
    return true;
  });
  assert.ok(await accept.running(), "the accept call ended");
  const code = host.issueCode("lan");
  const sas = JSON.parse(await workers[2].pairInitiate(addr, code)).sas;
  assert.equal((await accept.result).sas, sas);
});

test("the session write limit accepts 1 to 120 s and refuses the rest", async (t) => {
  const ep = scope(t).endpoint(null, "limit-range");
  for (const ms of [1000, 30000, 120000]) {
    ep.configureTransportsJson(JSON.stringify({ session_write_timeout_ms: ms }));
  }
  for (const ms of [0, 999, 120001]) {
    assert.throws(
      () => ep.configureTransportsJson(JSON.stringify({ sessionWriteTimeoutMs: ms })),
      /session write limit/,
    );
  }
});

for (const wire of [1, 2]) {
  for (const sender of ["client", "host"]) {
    test(`a ${sender} send to a peer that does not read fails at the limit, wire ${wire}`, async (t) => {
      const s = scope(t);
      const name = `limit-${wire}-${sender}`;
      const host = s.endpoint(s.stateDir(), `${name}-host`);
      const cli = s.endpoint(null, `${name}-cli`);
      (sender === "host" ? host : cli).configureTransportsJson(
        JSON.stringify({ sessionWriteTimeoutMs: 1000 }),
      );
      const addr = await host.serveDirect("127.0.0.1:0");
      const { deviceId, sas } = await pair(host, cli, addr, wire);
      host.confirmPeer(deviceId, sas);
      cli.confirmPeer(`${name}-host`, sas);
      const grant = host.mintGrant(deviceId, ["notes.sync"], 3600);
      const [hostSess, cliSess] = await Promise.all(
        wire === 1
          ? [host.acceptSession(10000), cli.connect(addr, `${name}-host`, grant, null)]
          : [host.acceptV2(10000), cli.connectV2(addr, `${name}-host`, grant, null)],
      );
      const session = sender === "client" ? cliSess : hostSess;

      const chunk = Buffer.alloc(60000, "x");
      const started = Date.now();
      await assert.rejects(async () => {
        for (let i = 0; i < 2000; i += 1) await session.sendData(chunk);
      });
      // The default limit of 30 s would still be waiting here.
      assert.ok(Date.now() - started < 10000);
    });
  }
}

test("five wrong codes end the accept call", async (t) => {
  const s = scope(t);
  const host = s.endpoint(null, "burn-host");
  const cli = s.endpoint(null, "burn-cli");
  const addr = await host.serveDirect("127.0.0.1:0");
  const accept = watch(host.pairAccept(15000));
  const code = host.issueCode("lan");
  for (let i = 0; i < 5; i += 1) {
    await assert.rejects(cli.pairInitiate(addr, wrong(code)), { code: "pairing_auth_failed" });
  }
  await assert.rejects(accept.result, { code: "pairing_code_burned" });
});

for (const wire of [1, 2]) {
  test(`a failed store commit is not reported as a timeout, wire ${wire}`, async (t) => {
    const s = scope(t);
    const hostDir = s.stateDir();
    const host = s.endpoint(hostDir, `store-host-${wire}`);
    const cli = s.endpoint(null, `store-cli-${wire}`);
    const addr = await host.serveDirect("127.0.0.1:0");
    const accept = watch(wire === 1 ? host.pairAccept(4000) : host.pairV2Accept(4000));
    const code = host.issueCode("lan");
    const initiate = (c) => (wire === 1 ? cli.pairInitiate(addr, c) : cli.pairV2Initiate(addr, c));
    await assert.rejects(initiate(wrong(code)), { code: "pairing_auth_failed" });
    // The attempt is over; the commit at the end of the call now fails.
    fs.writeFileSync(path.join(hostDir, "roster.json"), "not a roster");
    await assert.rejects(accept.result, { code: "storage" });
  });
}

/** A TCP hop to a host that holds back what the client sends after the host's first reply. */
async function claimGate(t, addr) {
  const [host, port] = addr.replace(/^direct:/, "").split(":");
  let holds;
  let release;
  const held = new Promise((resolve) => (holds = resolve));
  const released = new Promise((resolve) => (release = resolve));
  const server = net.createServer((client) => {
    const target = net.connect(Number(port), host);
    let replied = false;
    client.on("data", async (data) => {
      if (replied) {
        holds();
        await released;
      }
      target.write(data);
    });
    target.on("data", (data) => {
      replied = true;
      client.write(data);
    });
    for (const [a, b] of [[client, target], [target, client]]) {
      a.on("error", () => {});
      a.on("close", () => b.destroy());
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  return { addr: `127.0.0.1:${server.address().port}`, held, release };
}

// Over Wire v2 only: a Wire v1 call reads the store before it waits.
test("a store that fails is reported for an earlier handshake", async (t) => {
  const s = scope(t);
  const hostDir = s.stateDir();
  const host = s.endpoint(hostDir, "later-host");
  const addr = await host.serveDirect("127.0.0.1:0");
  const gate = await claimGate(t, addr);
  const initiate = (target) => s.endpoint(null, null).pairV2Initiate(target, host.issueCode("lan"));
  const first = host.pairV2Accept(10000);
  const later = initiate(gate.addr);
  await gate.held;
  // The call returns with this pairing; the held one finishes after it.
  await Promise.all([first, initiate(addr)]);
  gate.release();
  await later;
  assert.equal(JSON.parse(await host.peers()).length, 2);

  fs.writeFileSync(path.join(hostDir, "roster.json"), "not a roster");
  await assert.rejects(host.pairV2Accept(5000), { code: "storage" });
});

/** Opens connections that send only the first bytes of a handshake. */
async function stall(t, addr, wire, pairing) {
  const [host, port] = addr.replace(/^direct:/, "").split(":");
  for (let i = 0; i < 4; i += 1) {
    const peer = net.connect(Number(port), host);
    peer.on("error", () => {});
    t.after(() => peer.destroy());
    peer.write(Buffer.from([0x54, 0x4e, 0x44, wire, pairing ? 2 : 1, pairing && wire === 2 ? 1 : 0]));
  }
  // They are first in line.
  await sleep(300);
}

/** A handshake that stalls takes 10 s to time out. */
async function prompt(call) {
  const started = Date.now();
  const result = await call;
  const took = Date.now() - started;
  assert.ok(took < 4000, `it took ${took} ms`);
  return result;
}

for (const wire of [1, 2]) {
  test(`stalled peers do not delay a session, wire ${wire}`, async (t) => {
    const s = scope(t);
    const host = s.endpoint(s.stateDir(), "stall-host");
    const cli = s.endpoint(null, "stall-cli");
    const addr = await host.serveDirect("127.0.0.1:0");
    const { deviceId, sas } = await pair(host, cli, addr, wire);
    host.confirmPeer(deviceId, sas);
    cli.confirmPeer("stall-host", sas);
    await stall(t, addr, wire, false);
    const accepted = wire === 1 ? host.acceptSession(20000) : host.acceptV2(20000);
    accepted.catch(() => {});
    const connect = wire === 1 ? cli.connect.bind(cli) : cli.connectV2.bind(cli);
    const session = await prompt(connect(addr, "stall-host", null, null));
    t.after(() => session.close().catch(() => {}));
    assert.equal((await accepted).path, "direct");
  });

  test(`stalled peers do not delay a pairing, wire ${wire}`, async (t) => {
    const s = scope(t);
    const host = s.endpoint(s.stateDir(), "stall-host");
    const cli = s.endpoint(null, "stall-cli");
    const addr = await host.serveDirect("127.0.0.1:0");
    await stall(t, addr, wire, true);
    const { deviceId } = await prompt(pair(host, cli, addr, wire));
    assert.equal(deviceId, info(cli).device_id);
  });
}

async function eventOf(session) {
  try {
    return JSON.parse(await session.pollEvent(5000)).event;
  } catch {
    return undefined;
  }
}

for (const wire of [1, 2]) {
  test(`a peer revoked while its session waits gets nothing, wire ${wire}`, async (t) => {
    const s = scope(t);
    const host = s.endpoint(s.stateDir(), "wait-host");
    await host.serveDirect("127.0.0.1:0");
    const clients = new Map();
    for (let i = 0; i < 3; i += 1) {
      const cli = s.endpoint(null, null);
      const { uri } = JSON.parse(await host.issuePairingUri(null));
      const [accepted, paired] = await Promise.all(
        wire === 1
          ? [host.pairAccept(10000), cli.pairUri(uri, "wait-cli", "node", null)]
          : [host.pairV2Accept(10000), cli.pairV2Uri(uri, "wait-cli", "node", null)],
      );
      const { device_id: deviceId } = JSON.parse(accepted);
      host.confirmPeer(deviceId, JSON.parse(paired).sas);
      clients.set(deviceId, cli);
    }

    // One accept call serves all three and returns the first; the other two sessions wait.
    const connects = [...clients].map(async ([peer, cli]) => {
      const session = await (wire === 1
        ? cli.connect(null, "wait-host", null, null)
        : cli.connectV2(null, "wait-host", null, null));
      await session.sendData(Buffer.from("hello"));
      return [peer, session];
    });
    await sleep(500);
    const accept = () => (wire === 1 ? host.acceptSession(20000) : host.acceptV2(20000));
    const first = await accept();
    const sessions = new Map(await Promise.all(connects));
    t.after(() => Promise.all([...sessions.values()].map((c) => c.close().catch(() => {}))));
    await sleep(300);
    const [revoked, healthy] = [...clients.keys()].filter((peer) => peer !== first.peerId);
    host.revokePeer(revoked);

    const accepted = [await accept(), await accept()];
    assert.deepEqual(accepted.map((c) => c.peerId).sort(), [revoked, healthy].sort());
    for (const session of accepted) {
      if (session.peerId === healthy) {
        assert.equal(await eventOf(session), "data");
        await session.sendData(Buffer.from("welcome"));
      } else {
        await assert.rejects(session.sendData(Buffer.from("secret")), /revoked/);
        assert.notEqual(await eventOf(session), "data");
      }
    }

    assert.equal(await eventOf(sessions.get(healthy)), "data");
    assert.notEqual(await eventOf(sessions.get(revoked)), "data");
    const lastRouteSet = async (peer) =>
      JSON.parse(await clients.get(peer).peerRoutes("wait-host")).last_route_set;
    assert.equal((await lastRouteSet(healthy)).outcome, "applied");
    assert.equal(await lastRouteSet(revoked), null);
  });
}
