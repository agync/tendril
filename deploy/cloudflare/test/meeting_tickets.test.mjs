import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";

import { parseRelayConfig } from "../src/relay_core.js";
import {
  b64url,
  computeHmacAuth,
  createHibernatingHarness,
  genEd25519Identity,
  mintTicket,
  signV1Accept,
  signV1Register,
} from "./support.mjs";

const HOST = "relay.example";
const NOW_UNIX = 1_760_000_000;
const NOW_MS = NOW_UNIX * 1000;
// A registration admitted by a ticket ending at NOW_UNIX + 500 ends 31 s later.
const REG_DEADLINE_MS = (NOW_UNIX + 500 + 31) * 1000;

function setup(extraEnv = {}) {
  const a = genEd25519Identity();
  const b = genEd25519Identity();
  const env = {
    TENDRIL_RELAY_ALLOW_MAILBOXES: `${a.pubB64},${b.pubB64}`,
    TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "true",
    ...extraEnv,
  };
  return { h: createHibernatingHarness(env, NOW_MS), a, b, env };
}

function meetingTicket(issuer, key, notBefore = NOW_UNIX - 100, notAfter = NOW_UNIX + 500) {
  return mintTicket(issuer, HOST, "register", key.pubB64, notBefore, notAfter);
}

async function register(h, key, auth, extra = {}) {
  const c = await h.connect("/v1/relay");
  await c.sendJson({
    op: "register",
    pub: key.pubB64,
    sig: signV1Register(key, HOST, c.challenge.nonce),
    ...(auth === null ? {} : { auth }),
    ...extra,
  });
  return c;
}

async function registerOk(h, key, auth, extra = {}) {
  const c = await register(h, key, auth, extra);
  assert.deepEqual(c.client.drainJson(), [{ op: "registered", pub: key.pubB64 }]);
  return c;
}

async function registerErr(h, key, auth, code) {
  const c = await register(h, key, auth);
  assert.deepEqual(c.client.drainJson(), [{ op: "error", code }]);
  assert.notEqual(c.client.closed, null);
}

async function accept(h, key, connId, auth) {
  const c = await h.connect("/v1/relay");
  await c.sendJson({
    op: "accept",
    pub: key.pubB64,
    conn_id: connId,
    sig: signV1Accept(key, HOST, c.challenge.nonce, connId),
    ...(auth === null ? {} : { auth }),
  });
  return c;
}

async function dial(h, key, extra = {}) {
  const connId = b64url(randomBytes(16));
  const d = await h.connect("/v1/relay");
  await d.sendJson({ op: "dial", target_pub: key.pubB64, conn_id: connId, ...extra });
  return { d, connId };
}

/** Registers `key` for `issuer`, then dials and accepts; returns every socket of the stream. */
async function openStream(h, issuer, key) {
  const control = await registerOk(h, key, meetingTicket(issuer, key));
  const { d, connId } = await dial(h, key);
  assert.deepEqual(control.client.drainJson(), [{ op: "incoming", conn_id: connId }]);
  const acc = await accept(h, key, connId, meetingTicket(issuer, key));
  assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: connId }]);
  assert.deepEqual(d.client.drainJson(), [{ op: "ready", conn_id: connId }]);
  return { control, d, acc, connId };
}

function frame(len, fill = 0xab) {
  return new Uint8Array(len).fill(fill);
}

function bridgeAtt(stream) {
  return stream.d.server.deserializeAttachment();
}

function sqlCount(h, table) {
  return h.db.prepare(`SELECT COUNT(*) AS c FROM ${table}`).get().c;
}

test("R1 start-up refuses unsafe meeting configurations and accepts the documented ones", () => {
  const key = genEd25519Identity().pubB64;
  const other = genEd25519Identity().pubB64;
  const on = { TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "true" };
  const withList = { ...on, TENDRIL_RELAY_ALLOW_MAILBOXES: key };

  assert.equal(parseRelayConfig({}).meeting, null);
  assert.throws(() => parseRelayConfig(on), /mailbox allowlist/);
  assert.throws(
    () =>
      parseRelayConfig({
        ...withList,
        TENDRIL_RELAY_ISSUER_PUBS: `${other},${key}`,
      }),
    new RegExp(`key ${key} is both allowlisted and a trusted issuer`),
  );
  for (const name of [
    "TENDRIL_RELAY_MAX_MEETING_TTL",
    "TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA",
    "TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS",
  ]) {
    assert.throws(
      () => parseRelayConfig({ TENDRIL_RELAY_ALLOW_MAILBOXES: key, [name]: "5000" }),
      /requires TENDRIL_RELAY_DELEGATED_MEETING_TICKETS/,
    );
  }
  for (const ttl of ["0", "1", "1139", "86401", "abc", "-5"]) {
    assert.throws(
      () => parseRelayConfig({ ...withList, TENDRIL_RELAY_MAX_MEETING_TTL: ttl }),
      /./,
      `ttl ${ttl}`,
    );
  }
  for (const name of [
    "TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA",
    "TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS",
  ]) {
    assert.throws(() => parseRelayConfig({ ...withList, [name]: "0" }), /./);
  }
  assert.throws(() => parseRelayConfig({ ...withList, TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "yes" }), /./);
  assert.throws(
    () => parseRelayConfig({ ...withList, TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "" }),
    /set but empty/,
  );

  const defaults = parseRelayConfig(withList).meeting;
  assert.deepEqual(defaults, { maxTtlSecs: 1200, issuerLiveQuota: 12, issuerWindowAdmits: 16 });
  assert.equal(parseRelayConfig({ ...withList, TENDRIL_RELAY_MAX_MEETING_TTL: "1140" }).meeting.maxTtlSecs, 1140);
  assert.equal(parseRelayConfig({ ...withList, TENDRIL_RELAY_MAX_MEETING_TTL: "86400" }).meeting.maxTtlSecs, 86400);
  assert.equal(parseRelayConfig({ ...withList, TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "1" }).meeting.issuerLiveQuota, 12);
  assert.equal(parseRelayConfig({ TENDRIL_RELAY_ALLOW_MAILBOXES: key, TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "false" }).meeting, null);
});

test("R12 a non-canonical host refuses an allowlist-only meeting relay", () => {
  const key = genEd25519Identity().pubB64;
  const env = {
    TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: "true",
    TENDRIL_RELAY_ALLOW_MAILBOXES: key,
  };
  assert.throws(() => parseRelayConfig({ ...env, TENDRIL_RELAY_HOST: "Relay.Example.COM:443" }), /./);
  assert.throws(() => parseRelayConfig({ ...env, TENDRIL_RELAY_HOST: "https://relay.example" }), /./);
  assert.ok(parseRelayConfig({ ...env, TENDRIL_RELAY_HOST: "relay.example" }).meeting);
});

test("R2 delegated register is admitted and malformed tickets are refused", async () => {
  const { h, a } = setup();
  const k = genEd25519Identity();
  const control = await registerOk(h, k, meetingTicket(a, k));
  assert.equal(control.client.closed, null);

  const t = genEd25519Identity();
  const ticket = (issuer, role, target, nb, na) => mintTicket(issuer, HOST, role, target, nb, na);
  await registerErr(h, t, ticket(a, "any", t.pubB64, NOW_UNIX - 100, NOW_UNIX + 500), "unauthorized");
  await registerErr(h, t, ticket(a, "dial", t.pubB64, NOW_UNIX - 100, NOW_UNIX + 500), "unauthorized");
  await registerErr(h, t, ticket(a, "register", "*", NOW_UNIX - 100, NOW_UNIX + 500), "unauthorized");
  await registerErr(h, t, ticket(a, "register", t.pubB64, NOW_UNIX - 100, NOW_UNIX + 1101), "unauthorized");
  await registerErr(h, t, meetingTicket(a, genEd25519Identity()), "unauthorized");
  await registerErr(h, t, meetingTicket(genEd25519Identity(), t), "unauthorized");
  await registerErr(h, t, null, "unauthorized");
  // Exactly at the default cap of 1200 s.
  await registerOk(h, t, ticket(a, "register", t.pubB64, NOW_UNIX - 100, NOW_UNIX + 1100));
});

test("R9 a relay without the feature refuses delegated tickets", async () => {
  const a = genEd25519Identity();
  const h = createHibernatingHarness({ TENDRIL_RELAY_ALLOW_MAILBOXES: a.pubB64 }, NOW_MS);
  const k = genEd25519Identity();
  await registerErr(h, k, meetingTicket(a, k), "unauthorized");
});

test("R3 issuer binding holds while live and as a tombstone until the deadline", async () => {
  const { h, a, b } = setup();
  const k = genEd25519Identity();
  const control = await registerOk(h, k, meetingTicket(a, k));
  await registerErr(h, k, meetingTicket(b, k), "unauthorized");

  await control.disconnect();
  await registerErr(h, k, meetingTicket(b, k), "unauthorized");

  // The binding survives eviction because it lives in SQLite.
  await h.evictAndRecreate();
  await registerErr(h, k, meetingTicket(b, k), "unauthorized");

  const again = await registerOk(h, k, meetingTicket(a, k));
  await again.disconnect();

  h.setNow(REG_DEADLINE_MS - 1000);
  await registerErr(h, k, meetingTicket(b, k, NOW_UNIX, NOW_UNIX + 600), "unauthorized");

  h.setNow(REG_DEADLINE_MS);
  await registerOk(h, k, meetingTicket(b, k, NOW_UNIX + 400, NOW_UNIX + 1000));
});

test("R3 a delegated ticket cannot displace or accept for a live non-delegated registration", async () => {
  const secret = "relay-shared-secret";
  const { h, a } = setup({
    TENDRIL_RELAY_AUTH_SECRET: secret,
    TENDRIL_RELAY_AUTH_SCOPE: "register-only",
  });
  const k = genEd25519Identity();
  const c = await h.connect("/v1/relay");
  await c.sendJson({
    op: "register",
    pub: k.pubB64,
    sig: signV1Register(k, HOST, c.challenge.nonce),
    auth: computeHmacAuth(secret, "register", HOST, c.challenge.nonce, k.rawPub),
  });
  assert.deepEqual(c.client.drainJson(), [{ op: "registered", pub: k.pubB64 }]);

  await registerErr(h, k, meetingTicket(a, k), "unauthorized");

  const { d, connId } = await dial(h, k);
  assert.deepEqual(c.client.drainJson(), [{ op: "incoming", conn_id: connId }]);
  const acc = await accept(h, k, connId, meetingTicket(a, k));
  assert.deepEqual(acc.client.drainJson(), [{ op: "error", code: "unauthorized" }]);
  assert.deepEqual(d.client.drainJson(), []);
});

test("R4 standby on a delegated registration is unauthorized whatever the proof", async () => {
  const secret = "relay-shared-secret";
  const { h, a } = setup({ TENDRIL_RELAY_AUTH_SECRET: secret });
  const k = genEd25519Identity();
  await registerOk(h, k, meetingTicket(a, k));

  const standby = async (auth) => {
    const s = await h.connect("/v1/relay");
    await s.sendJson({
      op: "standby",
      pub: k.pubB64,
      sig: signV1Register(k, HOST, s.challenge.nonce),
      ...(auth === null ? {} : { auth: auth(s.challenge.nonce) }),
    });
    assert.deepEqual(s.client.drainJson(), [{ op: "error", code: "unauthorized" }]);
  };
  await standby(null);
  await standby(() => meetingTicket(a, k));
  await standby((nonce) => computeHmacAuth(secret, "register", HOST, nonce, k.rawPub));
});

test("R5 one stream per registration and accept must match the issuer", async () => {
  const { h, a, b } = setup();
  const k = genEd25519Identity();
  const control = await registerOk(h, k, meetingTicket(a, k));
  const dials = [];
  for (let i = 0; i < 3; i += 1) {
    dials.push(await dial(h, k));
  }
  assert.equal(control.client.drainJson().length, 3);

  const wrong = await accept(h, k, dials[0].connId, meetingTicket(b, k));
  assert.deepEqual(wrong.client.drainJson(), [{ op: "error", code: "unauthorized" }]);
  const bare = await accept(h, k, dials[0].connId, null);
  assert.deepEqual(bare.client.drainJson(), [{ op: "error", code: "unauthorized" }]);

  const acc = await accept(h, k, dials[0].connId, meetingTicket(a, k));
  assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: dials[0].connId }]);
  assert.deepEqual(dials[0].d.client.drainJson(), [{ op: "ready", conn_id: dials[0].connId }]);
  for (const other of dials.slice(1)) {
    assert.deepEqual(other.d.client.drainJson(), [{ op: "error", code: "offline" }]);
    assert.notEqual(other.d.client.closed, null);
  }

  const late = await accept(h, k, dials[1].connId, meetingTicket(a, k));
  assert.deepEqual(late.client.drainJson(), [{ op: "error", code: "invalid_request" }]);

  const again = await dial(h, k);
  assert.deepEqual(again.d.client.drainJson(), [{ op: "error", code: "offline" }]);

  // The spent flag survives eviction.
  await h.evictAndRecreate();
  const afterWake = await dial(h, k);
  assert.deepEqual(afterWake.d.client.drainJson(), [{ op: "error", code: "offline" }]);
});

test("R11 fast_open is ignored and init frames are refused", async () => {
  const { h, a } = setup();
  const k = genEd25519Identity();
  const control = await registerOk(h, k, meetingTicket(a, k), { fast_open: true });
  assert.equal(h.core.v1Mailboxes.get(Buffer.from(k.rawPub).toString("hex")).att.fastOpen, false);

  const withInit = await dial(h, k, { init_frame: b64url(Buffer.from([1, 2, 3])) });
  assert.deepEqual(withInit.d.client.drainJson(), [{ op: "error", code: "bad_request" }]);

  const { connId } = await dial(h, k);
  assert.deepEqual(control.client.drainJson(), [{ op: "incoming", conn_id: connId }]);
});

test("R7 live quota counts open registrations and running streams", async () => {
  const { h, a, b } = setup({ TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA: "2" });
  const [k1, k2, k3, k4, k5, k6] = Array.from({ length: 6 }, () => genEd25519Identity());
  const c1 = await registerOk(h, k1, meetingTicket(a, k1));
  const c2 = await registerOk(h, k2, meetingTicket(a, k2));
  await registerErr(h, k3, meetingTicket(a, k3), "rate_limited");
  // A different issuer has its own quota.
  await registerOk(h, k4, meetingTicket(b, k4));

  await c2.disconnect();
  const c3 = await registerOk(h, k3, meetingTicket(a, k3));
  await c3.disconnect();

  // A running stream keeps counting after its control socket closed.
  const { d, connId } = await dial(h, k1);
  c1.client.drainJson();
  const acc = await accept(h, k1, connId, meetingTicket(a, k1));
  assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: connId }]);
  await c1.disconnect();
  await registerOk(h, k5, meetingTicket(a, k5));
  await registerErr(h, k6, meetingTicket(a, k6), "rate_limited");

  await d.disconnect();
  await registerOk(h, k6, meetingTicket(a, k6));
});

test("R7 rolling window limits admissions even when live is low, and survives hydrate", async () => {
  const { h, a } = setup({ TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS: "3" });
  for (let i = 0; i < 3; i += 1) {
    const k = genEd25519Identity();
    const c = await registerOk(h, k, meetingTicket(a, k));
    await c.disconnect();
  }
  const k = genEd25519Identity();
  await registerErr(h, k, meetingTicket(a, k), "rate_limited");

  // R8: the window lives in SQLite, so an eviction does not reset it.
  await h.evictAndRecreate();
  await registerErr(h, k, meetingTicket(a, k), "rate_limited");

  h.setNow(NOW_MS + 899_000);
  await registerErr(h, k, meetingTicket(a, k, NOW_UNIX + 700, NOW_UNIX + 1300), "rate_limited");
  h.setNow(NOW_MS + 900_000);
  await registerOk(h, k, meetingTicket(a, k, NOW_UNIX + 700, NOW_UNIX + 1300));
});

test("R7 replacing a registration of the same issuer does not count it twice", async () => {
  const { h, a } = setup({ TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA: "1" });
  const k = genEd25519Identity();
  const first = await registerOk(h, k, meetingTicket(a, k));
  const second = await registerOk(h, k, meetingTicket(a, k));
  assert.deepEqual(first.client.drainJson(), [{ op: "error", code: "replaced" }]);
  assert.equal(second.client.closed, null);
});

test("R6 stream is cut after 60 s and the byte cap, and at the registration deadline", async () => {
  const { h, a } = setup();
  const k = genEd25519Identity();
  const s = await openStream(h, a, k);
  await s.d.sendRaw(frame(5));
  assert.deepEqual(s.acc.client.drainAll(), [frame(5)]);
  h.setNow(NOW_MS + 59_000);
  await s.d.sendRaw(frame(6));
  assert.deepEqual(s.acc.client.drainAll(), [frame(6)]);
  h.setNow(NOW_MS + 60_000);
  await h.triggerAlarm();
  assert.notEqual(s.d.client.closed, null);
  assert.notEqual(s.acc.client.closed, null);

  // Byte cap: 4 * 65521 + 60 reaches 262144 exactly; the next byte is not forwarded.
  h.setNow(NOW_MS);
  const k2 = genEd25519Identity();
  const s2 = await openStream(h, a, k2);
  for (let i = 0; i < 4; i += 1) {
    await s2.d.sendRaw(frame(65_521));
  }
  assert.equal(s2.acc.client.drainAll().length, 4);
  await s2.acc.sendRaw(frame(60, 0xcd));
  assert.equal(s2.d.client.drainAll().length, 1);
  await s2.d.sendRaw(frame(1));
  assert.deepEqual(s2.acc.client.drainAll(), []);
  assert.notEqual(s2.d.client.closed, null);
  assert.notEqual(s2.acc.client.closed, null);

  // Registration deadline before the 60 s cap.
  const k3 = genEd25519Identity();
  const short = meetingTicket(a, k3, NOW_UNIX - 100, NOW_UNIX + 20);
  const control = await registerOk(h, k3, short);
  h.setNow(NOW_MS + 40_000);
  const { d, connId } = await dial(h, k3);
  control.client.drainJson();
  const acc = await accept(h, k3, connId, meetingTicket(a, k3));
  assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: connId }]);
  d.client.drainJson();
  const att = d.server.deserializeAttachment();
  assert.equal(att.meeting.deadlineMs, (NOW_UNIX + 20 + 31) * 1000);
  h.setNow((NOW_UNIX + 20 + 31) * 1000);
  await h.triggerAlarm();
  assert.notEqual(d.client.closed, null);
  assert.notEqual(acc.client.closed, null);
});

test("R8 a non-meeting ticket stream still outlives its ticket", async () => {
  const issuer = genEd25519Identity();
  const { h } = setup({
    TENDRIL_RELAY_ISSUER_PUBS: issuer.pubB64,
    TENDRIL_RELAY_AUTH_SCOPE: "register-only",
  });
  const k = genEd25519Identity();
  const ticket = mintTicket(issuer, HOST, "register", k.pubB64, NOW_UNIX - 10, NOW_UNIX + 60);
  const control = await registerOk(h, k, ticket);
  const { d, connId } = await dial(h, k);
  control.client.drainJson();
  const acc = await accept(h, k, connId, ticket);
  acc.client.drainJson();
  d.client.drainJson();
  h.setNow((NOW_UNIX + 100) * 1000);
  await h.triggerAlarm();
  assert.notEqual(control.client.closed, null);
  assert.equal(d.client.closed, null);
  await d.sendRaw(frame(3));
  assert.deepEqual(acc.client.drainAll(), [frame(3)]);
});

test("R10 hibernation: live(I), bytes, deadlines and stale attachments", async () => {
  const { h, a } = setup({ TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA: "2" });
  const k1 = genEd25519Identity();
  const s = await openStream(h, a, k1);
  const meeting = bridgeAtt(s).meeting;
  assert.equal(meeting.deadlineMs, NOW_MS + 60_000);
  assert.equal(meeting.bytes, 0);
  assert.equal(s.acc.server.deserializeAttachment().meeting.regId, meeting.regId);
  assert.equal(s.acc.server.deserializeAttachment().meeting.bytes, undefined);

  // 20000 bytes persist at once; 5000 more stay in memory only.
  await s.d.sendRaw(frame(20_000));
  assert.equal(bridgeAtt(s).meeting.bytes, 20_000);
  await s.acc.sendRaw(frame(5_000));
  assert.equal(bridgeAtt(s).meeting.bytes, 20_000);
  s.acc.client.drainAll();
  s.d.client.drainAll();

  // The control socket closes; the running stream alone keeps counting toward live(I).
  await s.control.disconnect();
  await h.evictAndRecreate();
  assert.equal(h.core.bridges.size, 1);
  const bridge = Array.from(h.core.bridges.values())[0];
  assert.equal(bridge.bytes, 20_000 + 16_384);

  const k2 = genEd25519Identity();
  const k3 = genEd25519Identity();
  await registerOk(h, k2, meetingTicket(a, k2));
  await registerErr(h, k3, meetingTicket(a, k3), "rate_limited");

  // The first frame after the wake persists at once at persisted + 16384 + L; the next
  // persist is 16384 bytes later.
  await s.d.sendRaw(frame(100));
  assert.equal(bridgeAtt(s).meeting.bytes, 20_000 + 16_384 + 100);
  await s.d.sendRaw(frame(16_383));
  assert.equal(bridgeAtt(s).meeting.bytes, 20_000 + 16_384 + 100);
  await s.d.sendRaw(frame(1));
  assert.equal(bridgeAtt(s).meeting.bytes, 20_000 + 16_384 + 100 + 16_383 + 1);

  // An eviction can only overcharge: the budget never grows back.
  s.acc.client.drainAll();
  const spent = Array.from(h.core.bridges.values())[0].bytes;
  assert.ok(spent >= 20_000 + 5_000);
  await h.evictAndRecreate();
  assert.ok(Array.from(h.core.bridges.values())[0].bytes >= spent);
});

test("R10 an activity persist from a stale attachment never lowers meeting.bytes", async () => {
  const { h, a } = setup();
  const s = await openStream(h, a, genEd25519Identity());
  await h.evictAndRecreate();
  const before = bridgeAtt(s).meeting.bytes;
  // Both persists fire on one frame: bytes (a whole step is pending) and activity (15 s idle).
  h.advanceMs(16_000);
  await s.d.sendRaw(frame(10));
  assert.equal(bridgeAtt(s).meeting.bytes, before + 16_384 + 10);
  h.advanceMs(16_000);
  await s.acc.sendRaw(frame(10));
  await s.d.sendRaw(frame(10));
  assert.equal(bridgeAtt(s).meeting.bytes, before + 16_384 + 10);
  assert.ok(bridgeAtt(s).persistedActivityMs >= NOW_MS + 32_000);
});

test("R10 deadlines fire from alarm() with no traffic, and on wake before an overdue alarm", async () => {
  const { h, a } = setup();
  const s = await openStream(h, a, genEd25519Identity());
  assert.ok(h.alarmMs !== null && h.alarmMs <= NOW_MS + 60_000, `alarm ${h.alarmMs}`);
  await h.evictAndRecreate();
  assert.ok(h.alarmMs !== null && h.alarmMs <= NOW_MS + 60_000);
  h.setNow(NOW_MS + 60_000);
  await h.triggerAlarm();
  assert.notEqual(s.d.client.closed, null);
  assert.notEqual(s.acc.client.closed, null);

  // A frame that arrives on a wake before the overdue alarm is not forwarded.
  const s2 = await openStream(h, a, genEd25519Identity());
  h.setNow(NOW_MS + 120_000 + 1);
  await s2.d.sendRaw(frame(7));
  assert.deepEqual(s2.acc.client.drainAll(), []);
  assert.equal(s2.d.client.closed.code, 1000);
  assert.equal(s2.acc.client.closed.code, 1000);
});

test("R10 a hydrate after the deadline closes the bridge before live(I) is rebuilt", async () => {
  const { h, a } = setup({ TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA: "1" });
  const k = genEd25519Identity();
  const s = await openStream(h, a, k);
  await s.control.disconnect();
  h.setNow(NOW_MS + 61_000);
  await h.evictAndRecreate();
  assert.equal(h.core.bridges.size, 0);
  assert.notEqual(s.d.client.closed, null);
  assert.notEqual(s.acc.client.closed, null);
  const k2 = genEd25519Identity();
  await registerOk(h, k2, meetingTicket(a, k2, NOW_UNIX + 40, NOW_UNIX + 640));
});

test("R10 live(I) skips a bridge past its deadline before the alarm ran", async () => {
  const { h, a } = setup({ TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA: "1" });
  const s = await openStream(h, a, genEd25519Identity());
  await s.control.disconnect();
  h.setNow(NOW_MS + 61_000);
  const k2 = genEd25519Identity();
  await registerOk(h, k2, meetingTicket(a, k2, NOW_UNIX + 40, NOW_UNIX + 640));
});

test("R10 expired SQLite rows are deleted on register and alarm", async () => {
  const { h, a } = setup();
  for (let i = 0; i < 2; i += 1) {
    const k = genEd25519Identity();
    const c = await registerOk(h, k, meetingTicket(a, k));
    await c.disconnect();
  }
  assert.equal(sqlCount(h, "meeting_admissions"), 2);
  assert.equal(sqlCount(h, "meeting_bindings"), 2);

  // Bindings end at the registration deadline, admissions leave the window at 900 s.
  h.setNow(REG_DEADLINE_MS);
  const k = genEd25519Identity();
  await registerOk(h, k, meetingTicket(a, k, NOW_UNIX + 400, NOW_UNIX + 1000));
  assert.equal(sqlCount(h, "meeting_admissions"), 3);
  assert.equal(sqlCount(h, "meeting_bindings"), 1);

  h.setNow(NOW_MS + 900_000);
  await h.triggerAlarm();
  assert.equal(sqlCount(h, "meeting_admissions"), 1);
  h.setNow(REG_DEADLINE_MS + 1_000_000);
  await h.triggerAlarm();
  assert.equal(sqlCount(h, "meeting_admissions"), 0);
  assert.equal(sqlCount(h, "meeting_bindings"), 0);
});

test("R13 expired bindings and spent entries are dropped eagerly", async () => {
  const { h, a, b } = setup();
  const k = genEd25519Identity();
  const s = await openStream(h, a, k);
  await s.d.disconnect();

  // Past the registration deadline, with no alarm run and the table far from full.
  h.setNow(REG_DEADLINE_MS);
  const spent = await dial(h, k);
  assert.deepEqual(spent.d.client.drainJson(), [{ op: "error", code: "offline" }]);

  await registerOk(h, k, meetingTicket(b, k, NOW_UNIX + 400, NOW_UNIX + 1000));
});

test("R3 other admission tiers cannot take a delegated key before its deadline", async () => {
  const secret = "relay-shared-secret";
  const tier3 = genEd25519Identity();
  const { h, a } = setup({
    TENDRIL_RELAY_AUTH_SECRET: secret,
    TENDRIL_RELAY_ISSUER_PUBS: tier3.pubB64,
    TENDRIL_RELAY_AUTH_SCOPE: "register-only",
  });
  const k = genEd25519Identity();
  const hmacRegister = async () => {
    const c = await h.connect("/v1/relay");
    await c.sendJson({
      op: "register",
      pub: k.pubB64,
      sig: signV1Register(k, HOST, c.challenge.nonce),
      auth: computeHmacAuth(secret, "register", HOST, c.challenge.nonce, k.rawPub),
    });
    return c;
  };
  const tier3Ticket = () => mintTicket(tier3, HOST, "register", k.pubB64, NOW_UNIX - 100, NOW_UNIX + 1000);
  const refused = async (c) => assert.deepEqual(c.client.drainJson(), [{ op: "error", code: "unauthorized" }]);

  const control = await registerOk(h, k, meetingTicket(a, k));
  await refused(await hmacRegister());
  await registerErr(h, k, tier3Ticket(), "unauthorized");

  // The binding outlives the control socket.
  await control.disconnect();
  await refused(await hmacRegister());
  await registerErr(h, k, tier3Ticket(), "unauthorized");

  h.setNow(REG_DEADLINE_MS - 1000);
  await refused(await hmacRegister());

  h.setNow(REG_DEADLINE_MS);
  const taken = await hmacRegister();
  assert.deepEqual(taken.client.drainJson(), [{ op: "registered", pub: k.pubB64 }]);
});

test("R7 held registrations cannot burst streams past the window, and the window survives hydrate", async () => {
  const { h, a } = setup({ TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS: "3" });
  const long = (k) => meetingTicket(a, k, NOW_UNIX - 100, NOW_UNIX + 1040);
  const keys = Array.from({ length: 6 }, () => genEd25519Identity());

  // Admit 3 keys, hold them until those admissions leave the window, then admit 3 more.
  const controls = [];
  for (const k of keys.slice(0, 3)) {
    controls.push(await registerOk(h, k, long(k)));
  }
  h.setNow(NOW_MS + 900_000);
  for (const k of keys.slice(3)) {
    controls.push(await registerOk(h, k, long(k)));
  }

  // Six held registrations, but only 3 streams may be claimed in 900 s.
  for (const [i, k] of keys.entries()) {
    const { d, connId } = await dial(h, k);
    assert.deepEqual(controls[i].client.drainJson(), [{ op: "incoming", conn_id: connId }]);
    if (i === 3) {
      // The stream window is storage, not memory: an eviction does not reset it.
      await h.evictAndRecreate();
    }
    const acc = await accept(h, k, connId, long(k));
    if (i < 3) {
      assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: connId }]);
      assert.deepEqual(d.client.drainJson(), [{ op: "ready", conn_id: connId }]);
    } else {
      assert.deepEqual(acc.client.drainJson(), [{ op: "error", code: "rate_limited" }]);
    }
  }
  assert.equal(sqlCount(h, "meeting_streams"), 3);

  // The claims leave the window 960 s later, and a fresh registration streams again.
  h.setNow(NOW_MS + 1_860_000);
  const k = genEd25519Identity();
  const fresh = meetingTicket(a, k, NOW_UNIX + 1700, NOW_UNIX + 2300);
  const control = await registerOk(h, k, fresh);
  const { d, connId } = await dial(h, k);
  control.client.drainJson();
  const acc = await accept(h, k, connId, fresh);
  assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: connId }]);
  assert.deepEqual(d.client.drainJson(), [{ op: "ready", conn_id: connId }]);
  assert.equal(sqlCount(h, "meeting_streams"), 1);
});

test("R7 a claim stays in the window for the stream lifetime after it", async () => {
  const { h, a } = setup({ TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS: "3" });
  const long = (k) => meetingTicket(a, k, NOW_UNIX - 100, NOW_UNIX + 1040);
  const late = (k) => meetingTicket(a, k, NOW_UNIX + 800, NOW_UNIX + 1400);

  // Claim 3 streams at T-59 (T = NOW + 59); each lives until T+1.
  const streams = [];
  for (let i = 0; i < 3; i += 1) {
    const k = genEd25519Identity();
    const control = await registerOk(h, k, long(k));
    const { d, connId } = await dial(h, k);
    control.client.drainJson();
    const acc = await accept(h, k, connId, long(k));
    assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: connId }]);
    d.client.drainJson();
    streams.push({ d, acc });
  }
  h.setNow(NOW_MS + 59_000);
  for (const { d, acc } of streams) {
    await d.sendRaw(frame(4));
    assert.deepEqual(acc.client.drainAll(), [frame(4)]);
  }
  h.setNow(NOW_MS + 60_000);
  for (const { d, acc } of streams) {
    await d.sendRaw(frame(4));
    assert.deepEqual(acc.client.drainAll(), []);
    assert.equal(d.client.closed.code, 1000);
  }

  // Claims in [T+841, T+900] stay refused until 960 s after the first claims.
  h.setNow(NOW_MS + 900_000);
  const k = genEd25519Identity();
  const control = await registerOk(h, k, late(k));
  const { d, connId } = await dial(h, k);
  control.client.drainJson();
  for (const at of [900_000, 959_000]) {
    h.setNow(NOW_MS + at);
    const refused = await accept(h, k, connId, late(k));
    assert.deepEqual(refused.client.drainJson(), [{ op: "error", code: "rate_limited" }]);
  }
  h.setNow(NOW_MS + 960_000);
  const acc = await accept(h, k, connId, late(k));
  assert.deepEqual(acc.client.drainJson(), [{ op: "ready", conn_id: connId }]);
  assert.deepEqual(d.client.drainJson(), [{ op: "ready", conn_id: connId }]);
});
