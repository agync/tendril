// Grants delivered on an open session, kept by the client and presented again.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import tendril from "../index.js";

const { Endpoint } = tendril;
const CAPS = ["notes.sync"];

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
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-grants-"));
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

async function paired(s, wire, cliDir) {
  const hostId = `grant-host-${wire}`;
  const host = s.endpoint(s.stateDir(), hostId);
  const cli = s.endpoint(cliDir, `grant-cli-${wire}`);
  const addr = await host.serveDirect("127.0.0.1:0");
  const code = host.issueCode("lan");
  const [cliRaw, accRaw] = await Promise.all(
    wire === 1
      ? [cli.pairInitiate(addr, code), host.pairAccept(15000)]
      : [cli.pairV2Initiate(addr, code), host.pairV2Accept(15000)],
  );
  const { sas } = JSON.parse(cliRaw);
  const { device_id: deviceId } = JSON.parse(accRaw);
  host.confirmPeer(deviceId, sas);
  cli.confirmPeer(hostId, sas);
  return { host, cli, addr, hostId, deviceId };
}

/** Runs `connect` against one accept call; resolves [dialed, accepted]. */
async function open(host, wire, connect) {
  const accept = wire === 1 ? host.acceptSession(10000) : host.acceptV2(10000);
  const [accepted, dialed] = await Promise.all([accept, connect()]);
  return [dialed, accepted];
}

/** The grant of the next `grant_updated` event. */
async function nextGrant(session) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    const event = JSON.parse(await session.pollEvent(1000));
    if (event.event === "grant_updated") return event.grant;
    if (event.status === "eof") break;
  }
  throw new Error("no grant_updated event");
}

for (const wire of [1, 2]) {
  for (const withStateDir of [true, false]) {
    test(`a delivered grant is kept and presented, wire ${wire}, state dir ${withStateDir}`, async (t) => {
      const s = scope(t);
      const cliDir = withStateDir ? s.stateDir() : null;
      let { host, cli, addr, hostId } = await paired(s, wire, cliDir);
      const connect = (endpoint) =>
        wire === 1 ? cli.connect(endpoint, hostId) : cli.connectV2(endpoint, hostId);

      const [dialed, accepted] = await open(host, wire, () => connect(addr));
      assert.equal(accepted.authorize("notes.sync"), false);
      const grant = JSON.parse(await accepted.grant(CAPS, 600));
      assert.equal(accepted.authorize("notes.sync"), true);
      assert.equal((await nextGrant(dialed)).nonce, grant.nonce);
      await dialed.close();

      if (cliDir !== null) {
        cli.close();
        cli = s.endpoint(cliDir, null);
      }

      const allowedOnReconnect = async (dial) => {
        const [again, other] = await open(host, wire, dial);
        const allowed = other.authorize("notes.sync");
        await again.close();
        return allowed;
      };
      const withOptions = (keys) => () =>
        cli.connectWithOptions(hostId, JSON.stringify({ wire, endpoint: addr, ...keys }));

      assert.equal(await allowedOnReconnect(() => connect(addr)), true);
      assert.equal(await allowedOnReconnect(withOptions({ skipHeldGrant: true })), false);
      assert.equal(await allowedOnReconnect(withOptions({ skip_held_grant: true })), false);
      assert.equal(await allowedOnReconnect(withOptions({})), true);
      // No endpoint: the stored route of the host is dialed.
      await cli.setPeerRoutes(hostId, JSON.stringify([addr]));
      assert.equal(await allowedOnReconnect(() => connect(null)), true);
    });
  }

  test(`grant failures carry their codes, wire ${wire}`, async (t) => {
    const s = scope(t);
    const { host, cli, addr, hostId, deviceId } = await paired(s, wire, null);
    const [dialed, accepted] = await open(host, wire, () =>
      wire === 1 ? cli.connect(addr, hostId) : cli.connectV2(addr, hostId),
    );

    // A dialed session mints nothing.
    await assert.rejects(dialed.grant(CAPS), { code: "InvalidArg" });
    await assert.rejects(accepted.grant(CAPS, -1), { code: "InvalidArg" });
    await assert.rejects(accepted.grant(CAPS, 1.5), { code: "InvalidArg" });
    await assert.rejects(accepted.grant(["no spaces"]), { code: "invalid_capability" });
    await assert.rejects(accepted.grant(CAPS, 0), { code: "invalid_timestamp" });
    await assert.rejects(accepted.grant([`notes.sync:${"x".repeat(32768)}`]), {
      code: "frame_too_large",
    });
    assert.equal(accepted.authorize("notes.sync"), false);
    host.revokePeer(deviceId);
    await assert.rejects(accepted.grant(CAPS), { code: "peer_revoked" });
    await dialed.close();
  });
}
