/**
 * Kept grants against a live Node host: the host grants on the open session, the web client stores
 * the grant in the roster it persists and presents it after a reload. `connect_lock.test.mjs`
 * imports this file. It needs the Node addon (`make examples/node-addon`).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { TendrilWebClient, initTendril } from "../src/index.js";
import { spawnRelay } from "./live_peer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WASM_PATH = path.join(__dirname, "..", "pkg", "tendril_wasm_bg.wasm");
const NODE_SDK = path.join(__dirname, "..", "..", "node");
const skip = fs.existsSync(path.join(NODE_SDK, "index.node"))
  ? false
  : "the Node addon is not built";

/** Polls until an event satisfies `wanted`. */
async function nextEvent(session, wanted) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const event = await session.pollEvent(1000);
    if (wanted(event)) return event;
    if (event.status === "eof") break;
  }
  throw new Error("the awaited event did not arrive");
}

const nextGrant = async (session) =>
  (await nextEvent(session, (event) => event.event === "grant_updated")).grant;

for (const wire of [1, 2]) {
  test(`live: a delivered grant is kept across a reload, wire ${wire}`, { skip }, async (t) => {
    await initTendril({ module_or_path: fs.readFileSync(WASM_PATH) });
    const { Endpoint } = (await import(path.join(NODE_SDK, "index.js"))).default;
    const relay = await spawnRelay();
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-web-grants-"));
    const hostId = `grants-host-${wire}`;
    const host = new Endpoint(stateDir, hostId);
    const clients = [];
    t.after(() => {
      for (const client of clients) client.free();
      host.close();
      relay.child.kill();
      fs.rmSync(stateDir, { recursive: true, force: true });
    });

    await host.serveDirect("127.0.0.1:0");
    await host.serveRelay(relay.wsUrl, "127.0.0.1");

    let persisted = null;
    let failWrites = false;
    /** A page load: a client built from what the page stored before. */
    const load = async (identityBytes) => {
      const client = await TendrilWebClient.create({
        hostId: "grants-web",
        identityBytes,
        rosterBytes: persisted?.slice(),
        onPersistRosterBytes: (bytes) => {
          if (failWrites) throw new Error("the disk is full");
          persisted = bytes.slice();
        },
      });
      clients.push(client);
      return client;
    };

    let client = await load(null);
    const identity = client.exportIdentityBytes();
    const { uri } = JSON.parse(await host.issuePairingUri());
    const options = { pairingUri: uri, allowInsecureWs: true };
    const [accepted, paired] = await Promise.all(
      wire === 1
        ? [host.pairAccept(15000), client.pair(options)]
        : [host.pairV2Accept(15000), client.pairV2(options)],
    );
    const deviceId = JSON.parse(accepted).device_id;
    host.confirmPeer(deviceId, paired.sas);
    if (wire === 2) {
      const relayV2 = relay.wsUrl.replace("/v1/relay", "/v2/relay");
      await host.serveRelayV2(relayV2, "127.0.0.1", deviceId);
      await client.setPeerRoutes(hostId, [relayV2]);
    }

    /** Connects the web client and accepts it on the host. */
    const open = async (extra = {}) => {
      const accept = wire === 1 ? host.acceptSession(10000) : host.acceptV2(10000);
      const target = { targetHostId: hostId, allowInsecureWs: true, ...extra };
      const [server, session] = await Promise.all([
        accept,
        wire === 1 ? client.connect(target) : client.connectV2(target),
      ]);
      return { server, session };
    };
    const reload = async () => {
      client = await load(identity.slice());
    };
    const close = async ({ server, session }) => {
      await session.close();
      await server.close().catch(() => {});
    };

    let live = await open();
    assert.equal(live.server.authorize("notes.sync"), false);
    const grant = JSON.parse(await live.server.grant(["notes.sync"], 600));
    assert.equal(live.server.authorize("notes.sync"), true);
    assert.equal((await nextGrant(live.session)).nonce, grant.nonce);
    // Stored before the event reached the page: a reload now, with no close, presents it.
    assert.ok(new TextDecoder().decode(persisted).includes(grant.nonce));
    const stale = live;
    await reload();
    live = await open();
    assert.equal(live.server.authorize("notes.sync"), true);
    await close(live);
    await close(stale);

    live = await open({ skipHeldGrant: true });
    assert.equal(live.server.authorize("notes.sync"), false);
    await close(live);
    live = await open();
    assert.equal(live.server.authorize("notes.sync"), true, "skipping deletes nothing");
    if (wire === 1) {
      // An explicit relay presents it too.
      const named = await open({
        relayUrl: relay.wsUrl,
        targetPub: JSON.parse(host.infoJson()).relay_pub,
      });
      assert.equal(named.server.authorize("notes.sync"), true);
      await close(named);
    }

    // Two grants in a row: the newest is the one kept, stored by the close at the latest.
    await live.server.grant(["notes.first"], 600);
    const last = JSON.parse(await live.server.grant(["notes.last"], 600));
    await nextEvent(
      live.session,
      (event) => event.event === "grant_updated" && event.grant.nonce === last.nonce,
    );
    await close(live);
    await reload();
    live = await open();
    assert.equal(live.server.authorize("notes.last"), true);
    assert.equal(live.server.authorize("notes.first"), false);

    // A write that fails ends neither the session nor the delivery.
    failWrites = true;
    const unstored = JSON.parse(await live.server.grant(["notes.unstored"], 600));
    assert.equal((await nextGrant(live.session)).nonce, unstored.nonce);
    await live.session.sendData("still here");
    const data = await nextServerData(live.server);
    assert.equal(data, "still here");
    await close(live);
    failWrites = false;
    await reload();
    live = await open();
    assert.equal(live.server.authorize("notes.last"), true, "the stored one is presented");

    // A grant that expires ends its capabilities and not the session.
    await live.server.grant(["notes.short"], 5);
    const mintedAt = Date.now();
    await nextGrant(live.session);
    assert.equal(live.session.authorize("notes.short"), true);
    // Expiry is in whole seconds, so wait one second past the lifetime.
    await new Promise((resolve) => setTimeout(resolve, mintedAt + 6000 - Date.now()));
    await live.session.tick();
    assert.deepEqual(await live.session.pollEvent(1000), {
      status: "event",
      event: "grant_rejected",
      reason: "grant_denied",
    });
    assert.equal(live.session.authorize("notes.short"), false);
    await live.session.sendData("still open");
    assert.equal(await nextServerData(live.server), "still open");
    await close(live);
  });
}

/** The next data message the Node host receives. */
async function nextServerData(session) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const event = JSON.parse(await session.pollEvent(1000));
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url").toString();
    if (event.status === "eof") break;
  }
  throw new Error("no data");
}
