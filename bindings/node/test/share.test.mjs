// Revocable share link binding tests (`tendril://share`, ADR-0008).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { Endpoint, parseShareUri } from "../index.js";

const tmpDirs = [];
const endpoints = [];

function tmpState() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-share-"));
  tmpDirs.push(dir);
  return dir;
}

function endpoint(stateDir, hostId) {
  const ep = new Endpoint(stateDir, hostId);
  endpoints.push(ep);
  return ep;
}

function newPair(prefix = "node-share") {
  const dir = tmpState();
  return [
    endpoint(`${dir}/host`, `${prefix}-host`),
    endpoint(`${dir}/guest`, `${prefix}-guest`),
  ];
}

async function both(a, b) {
  const [ra, rb] = await Promise.allSettled([a, b]);
  if (rb.status === "rejected") throw rb.reason;
  if (ra.status === "rejected") throw ra.reason;
  return [ra.value, rb.value];
}

test.afterEach(() => {
  for (const ep of endpoints.splice(0)) {
    ep.close();
  }
  for (const dir of tmpDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("parseShareUri redacts sk and validates wrappers", async () => {
  const [host] = newPair();
  const addr = await host.serveDirect("127.0.0.1:0");
  const issued = JSON.parse(
    await host.issueShareUri(
      JSON.stringify({
        caps: ["fs.read:/pub/*"],
        label: "docs",
        advertise_local: true,
      }),
    ),
  );
  const uri = issued.uri;
  const parsed = JSON.parse(parseShareUri(uri));
  assert.equal("sk" in parsed, false);
  assert.equal(parsed.v, 1);
  assert.equal(parsed.sid, issued.share_id);
  assert.equal(parsed.aud, "any");
  assert.deepEqual(parsed.ep, [`direct:${addr}`]);

  assert.deepEqual(JSON.parse(parseShareUri(`https://example.invalid/open#${uri}`)), parsed);
  assert.deepEqual(JSON.parse(parseShareUri(`#${uri}`)), parsed);

  for (const bad of [
    "not a share uri",
    `https://example.invalid/open?leak=tendril://share#${uri}`,
    `https://example.invalid/open?sk=secret#${uri}`,
    `https://example.invalid/open?%73%6b=secret#${uri}`,
    uri.slice(0, uri.lastIndexOf("&rq=")),
    "tendril://share?v=1&host=h&sid=shr_0000000000000000" +
      "&sk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
      "&k=CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
      "&sh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
      "&ep=local%3A%2Ftmp%2Fx.sock&rq=1&rs=" +
      "A".repeat(86),
  ]) {
    assert.throws(() => parseShareUri(bad), { code: "invalid_share_uri" });
  }
});

test("issueShareUri, listShares, withdrawShare, kickShareDevice, and rejections", async () => {
  const [host] = newPair();
  const addr = await host.serveDirect("127.0.0.1:0");
  const priv = JSON.parse(
    await host.issueShareUri(JSON.stringify({ caps: ["fs.read:/pub/*"] })),
  );
  assert.deepEqual(Object.keys(priv).sort(), [
    "audience",
    "caps",
    "dropped",
    "expires_at",
    "qr_version_m",
    "route_seq",
    "share_id",
    "uri",
    "uri_len",
  ]);
  assert.equal(priv.audience, "any");
  assert.deepEqual(priv.caps, ["fs.read:/pub/*"]);
  assert.deepEqual(JSON.parse(parseShareUri(priv.uri)).ep, []);

  const local = JSON.parse(
    await host.issueShareUri(
      JSON.stringify({
        caps: ["fs.read:/pub/*"],
        label: "lan-docs",
        ttl_secs: 300,
        advertise_local: true,
      }),
    ),
  );
  assert.deepEqual(JSON.parse(parseShareUri(local.uri)).ep, [`direct:${addr}`]);
  assert.equal(typeof local.expires_at, "number");

  const listedRaw = await host.listShares();
  assert.doesNotMatch(listedRaw, /transport_seed/);
  const listed = JSON.parse(listedRaw);
  assert.equal(listed.length, 2);
  for (const row of listed) {
    assert.equal("sk" in row, false);
    assert.equal("transport_seed" in row, false);
    assert.ok(Array.isArray(row.claimed_devices));
  }

  for (const badCaps of [
    [],
    ["pair.mint"],
    ["session.open"],
    ["roster.read"],
    ["group.admin"],
    ["share.redeem"],
  ]) {
    await assert.rejects(
      host.issueShareUri(JSON.stringify({ caps: badCaps })),
      { code: "share_capability_disallowed" },
    );
  }

  await assert.rejects(
    host.issueShareUri(JSON.stringify({ caps: ["fs.read:/pub/*"], ttl_secs: 0 })),
    { code: "invalid_share_uri" },
  );
  await assert.rejects(
    host.withdrawShare("shr_0000000000000000"),
    { code: "share_not_found" },
  );
  await assert.rejects(
    host.kickShareDevice("shr_0000000000000000", "dev-unknown"),
    { code: "share_not_found" },
  );
  await assert.rejects(
    host.kickShareDevice(local.share_id, "dev-unknown"),
    { code: "peer_not_found" },
  );

  await host.withdrawShare(priv.share_id);
  const remaining = JSON.parse(await host.listShares()).map((row) => row.share_id);
  assert.deepEqual(remaining, [local.share_id]);
});

test("live loopback connectShare and withdrawal cutoff", async () => {
  const [host, guest] = newPair();
  await host.serveDirect("127.0.0.1:0");
  const issued = JSON.parse(
    await host.issueShareUri(
      JSON.stringify({
        caps: ["fs.read:/pub/*"],
        label: "live-any",
        advertise_local: true,
      }),
    ),
  );
  const [hostSess, guestSess] = await both(
    host.acceptV2(10000),
    guest.connectShare(issued.uri),
  );
  assert.deepEqual(JSON.parse(await guest.peers()), []);
  assert.deepEqual(JSON.parse(await host.peers()), []);
  assert.equal(hostSess.authorizePath("fs.read", "/pub/hello.txt"), true);
  assert.equal(hostSess.authorizePath("fs.write", "/pub/hello.txt"), false);

  await guestSess.sendData(Buffer.from("hello-share"));
  const ev = JSON.parse(await hostSess.pollEvent(3000));
  assert.equal(ev.event, "data");
  assert.deepEqual(Buffer.from(ev.data_b64, "base64url"), Buffer.from("hello-share"));

  await host.withdrawShare(issued.share_id);
  await assert.rejects(hostSess.pollEvent(3000), { code: "share_not_found" });

  const guestEv = JSON.parse(await guestSess.pollEvent(3000));
  assert.equal(guestEv.status, "event");
  assert.equal(guestEv.event, "closed");
  assert.equal(guestEv.code, 1008);
});

test("claim share kick blocks reconnect", async () => {
  const [host, guest] = newPair();
  await host.serveDirect("127.0.0.1:0");
  const guestInfo = JSON.parse(guest.infoJson());
  const issued = JSON.parse(
    await host.issueShareUri(
      JSON.stringify({
        caps: ["notes.read"],
        audience: "claim",
        max_devices: 1,
        advertise_local: true,
      }),
    ),
  );
  const [hostSess, guestSess] = await both(
    host.acceptV2(10000),
    guest.connectShare(issued.uri, JSON.stringify({ name: "phone" })),
  );
  assert.equal(hostSess.peerId, guestInfo.device_id);
  assert.equal(hostSess.authorize("notes.read"), true);
  await guestSess.close();
  await hostSess.close();

  const listed = JSON.parse(await host.listShares());
  assert.equal(listed[0].claimed_devices.length, 1);
  assert.equal(listed[0].claimed_devices[0].device_id, guestInfo.device_id);
  assert.equal(listed[0].claimed_devices[0].kicked, false);

  await host.kickShareDevice(issued.share_id, guestInfo.device_id);
  const listedAfter = JSON.parse(await host.listShares());
  assert.equal(listedAfter[0].claimed_devices[0].kicked, true);

  const [acceptRes, connectRes] = await Promise.allSettled([
    host.acceptV2(5000),
    guest.connectShare(issued.uri, JSON.stringify({ name: "phone" })),
  ]);
  if (connectRes.status === "fulfilled") {
    try {
      const ev = JSON.parse(await connectRes.value.pollEvent(5000));
      assert.ok(ev.event === "closed" || ev.status === "eof", `unexpected event: ${JSON.stringify(ev)}`);
    } catch {
      // Transport closed before returning an event.
    } finally {
      await connectRes.value.close();
    }
  }
  assert.equal(acceptRes.status, "rejected");
  assert.equal(acceptRes.reason.code, "share_device_kicked");
});
