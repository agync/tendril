import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { check_share_uri_not_expired } from "../pkg/tendril_wasm.js";
import { TendrilWebClient, initTendril, parseShareUri } from "../src/index.js";
import { b64url, ed25519Key, pct } from "./live_peer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const WASM_PATH = path.join(WEB_ROOT, "pkg", "tendril_wasm_bg.wasm");
const SHARE_ROUTES_DOMAIN = Buffer.from("tendril-share-routes-v1\0", "latin1");

let wasmReady = false;
async function ensureWasm() {
  if (!wasmReady) {
    await initTendril({ module_or_path: fs.readFileSync(WASM_PATH) });
    wasmReady = true;
  }
}

function validX25519PubB64() {
  const { publicKey } = crypto.generateKeyPairSync("x25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  return b64url(der.subarray(der.length - 32));
}

function makeEd25519() {
  const seed = crypto.randomBytes(32);
  const priv = ed25519Key(b64url(seed));
  const spki = crypto.createPublicKey(priv).export({ type: "spki", format: "der" });
  return {
    priv,
    pubB64: b64url(spki.subarray(spki.length - 32)),
  };
}

function makeShareId() {
  return `shr_${crypto.randomBytes(8).toString("hex")}`;
}

function buildShareUri({
  host = "share-host",
  sid = makeShareId(),
  sk = b64url(crypto.randomBytes(32)),
  k = validX25519PubB64(),
  sh = b64url(crypto.randomBytes(32)),
  id = null,
  seq = null,
  aud = null,
  sub = null,
  rp = null,
  ep = [],
  exp = null,
  rq = 1,
  signKey = null,
} = {}) {
  const key = signKey ?? makeEd25519().priv;
  let out = `tendril://share?v=1&host=${pct(host)}&sid=${sid}&sk=${sk}&k=${k}&sh=${sh}`;
  if (id !== null) out += `&id=${pct(id)}`;
  if (seq !== null) out += `&seq=${seq}`;
  if (aud !== null) out += `&aud=${aud}`;
  if (sub !== null) out += `&sub=${sub}`;
  if (rp !== null) out += `&rp=${rp}`;
  if (ep.length > 0) out += `&ep=${ep.map(pct).join(",")}`;
  if (exp !== null) out += `&exp=${exp}`;
  if (rq !== null) {
    out += `&rq=${rq}`;
    const sig = crypto.sign(null, Buffer.concat([SHARE_ROUTES_DOMAIN, Buffer.from(out)]), key);
    out += `&rs=${b64url(sig)}`;
  }
  return { uri: out, sid, sk, k, sh, rp };
}

function installCountingWebSocket() {
  const Original = globalThis.WebSocket;
  const opened = [];
  class CountingWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      super();
      opened.push(String(url));
      this.url = String(url);
      this.readyState = CountingWebSocket.CLOSED;
      throw new Error("unexpected WebSocket dial");
    }
    close() {}
  }
  globalThis.WebSocket = CountingWebSocket;
  return {
    opened,
    restore() {
      globalThis.WebSocket = Original;
    },
  };
}

test("parseShareUri parses all audiences and fragment wrappers while omitting sk", async () => {
  await ensureWasm();
  const relayEd = makeEd25519();
  const deviceSub = validX25519PubB64();
  const anchorSub = b64url(crypto.randomBytes(32));
  const relayHint = "wss://relay.example/v1/relay";

  const cases = [
    {
      label: "any omitted",
      opts: { ep: [relayHint], rp: relayEd.pubB64, id: "host-a", seq: 3, exp: 1_900_000_000 },
      expectedAud: "any",
      expectedSub: null,
    },
    {
      label: "any explicit",
      opts: { aud: "any", ep: ["wt://127.0.0.1:4433"] },
      expectedAud: "any",
      expectedSub: null,
    },
    {
      label: "claim",
      opts: { aud: "claim", ep: [relayHint], rp: relayEd.pubB64 },
      expectedAud: "claim",
      expectedSub: null,
    },
    {
      label: "device",
      opts: { aud: "device", sub: deviceSub, ep: ["broker+wss://broker.example/b"] },
      expectedAud: "device",
      expectedSub: deviceSub,
    },
    {
      label: "anchor",
      opts: { aud: "anchor", sub: anchorSub, ep: [relayHint], rp: relayEd.pubB64 },
      expectedAud: "anchor",
      expectedSub: anchorSub,
    },
  ];

  for (const tc of cases) {
    const built = buildShareUri(tc.opts);
    for (const input of [
      built.uri,
      `#${built.uri}`,
      `https://app.example/open#${built.uri}`,
    ]) {
      const parsed = parseShareUri(input);
      assert.equal("sk" in parsed, false, `${tc.label}: sk must be omitted`);
      assert.equal(JSON.stringify(parsed).includes(built.sk), false, `${tc.label}: sk leaked`);
      assert.equal(parsed.v, 1);
      assert.equal(parsed.host, "share-host");
      assert.equal(parsed.sid, built.sid);
      assert.equal(parsed.k, built.k);
      assert.equal(parsed.sh, built.sh);
      assert.equal(parsed.aud, tc.expectedAud);
      assert.equal(parsed.sub, tc.expectedSub);
      assert.equal(parsed.rp, tc.opts.rp ?? null);
      assert.deepEqual(parsed.ep, tc.opts.ep);
      assert.equal(parsed.exp, tc.opts.exp ?? null);
      assert.equal(parsed.rq, 1);
      assert.equal(typeof parsed.rs, "string");
      assert.equal(parsed.rs.length, 86);
    }
  }
});

test("parseShareUri rejects pre-fragment leaks, length caps, unsigned, ordering, and forbidden hints", async () => {
  await ensureWasm();
  const relayEd = makeEd25519();
  const valid = buildShareUri({ ep: ["wt://127.0.0.1:4433"] });
  const unsigned = buildShareUri({ ep: ["wt://127.0.0.1:4433"], rq: null });
  const missingRs = valid.uri.slice(0, valid.uri.lastIndexOf("&rs="));
  const outOfOrder = valid.uri
    .replace(
      `host=share-host&sid=${valid.sid}`,
      `sid=${valid.sid}&host=share-host`
    );
  const longHint = `wss://relay.example/${"a".repeat(220)}`;
  const over1024 = buildShareUri({
    ep: [longHint, longHint, longHint, longHint],
    rp: relayEd.pubB64,
  });
  assert.ok(over1024.uri.length > 1024, "fixture URI must exceed 1024 bytes");

  const over2048Wrapper = `https://app.example/${"a".repeat(2050)}#${valid.uri}`;
  assert.ok(over2048Wrapper.length > 2048, "fixture wrapper must exceed 2048 bytes");

  const badInputs = [
    ["raw sk= before #", `https://app.example/open?sk=${valid.sk}#${valid.uri}`],
    ["percent-encoded sk= before #", `https://app.example/open?%73%6b%3dabc#${valid.uri}`],
    ["raw tendril://share before #", `https://app.example/open?u=tendril://share#${valid.uri}`],
    [
      "percent-encoded tendril://share before #",
      `https://app.example/open?u=tendril%3A%2F%2Fshare#${valid.uri}`,
    ],
    ["wrapper over 2048 bytes", over2048Wrapper],
    ["URI over 1024 bytes", over1024.uri],
    ["unsigned missing rq and rs", unsigned.uri],
    ["missing rs", missingRs],
    ["out-of-order params", outOfOrder],
    ["/v2/relay hint", buildShareUri({ ep: ["wss://relay.example/v2/relay"] }).uri],
    ["iroh://v2 hint", buildShareUri({ ep: ["iroh://v2"] }).uri],
    ["local ipc hint", buildShareUri({ ep: ["local:tendril"] }).uri],
    ["unix ipc hint", buildShareUri({ ep: ["unix:///tmp/tendril.sock"] }).uri],
  ];

  for (const [label, input] of badInputs) {
    assert.throws(
      () => parseShareUri(input),
      (err) => err?.code === "invalid_share_uri",
      `expected invalid_share_uri for ${label}`
    );
  }
});

test("check_share_uri_not_expired enforces the 60 s skew window", async () => {
  await ensureWasm();
  const exp = 1_700_000_900;
  const built = buildShareUri({ ep: ["wt://127.0.0.1:4433"], exp });

  assert.doesNotThrow(() => check_share_uri_not_expired(built.uri, exp + 60));
  assert.throws(
    () => check_share_uri_not_expired(built.uri, exp + 61),
    (err) => err?.code === "share_expired"
  );
  assert.doesNotThrow(() => check_share_uri_not_expired(`https://app.example/#${built.uri}`, exp));
});

test("connectShare rejects invalid and expired URIs without dialing or mutating roster", async () => {
  await ensureWasm();
  const ws = installCountingWebSocket();
  let persistCalls = 0;
  const client = await TendrilWebClient.create({
    onPersistRoster() {
      persistCalls += 1;
    },
  });
  const rosterBefore = client.exportRosterJson();
  try {
    const relayEd = makeEd25519();
    const pastExp = Math.floor(Date.now() / 1000) - 120;
    const expired = buildShareUri({
      ep: ["ws://127.0.0.1:4433/v1/relay"],
      rp: relayEd.pubB64,
      exp: pastExp,
    });
    const unsigned = buildShareUri({
      ep: ["ws://127.0.0.1:4433/v1/relay"],
      rp: relayEd.pubB64,
      rq: null,
    });
    const leaked = `https://app.example/open?sk=secret#${
      buildShareUri({ ep: ["ws://127.0.0.1:4433/v1/relay"], rp: relayEd.pubB64 }).uri
    }`;
    const v2Relay = buildShareUri({ ep: ["wss://relay.example/v2/relay"] });
    const anchorMissingCreds = buildShareUri({
      aud: "anchor",
      sub: b64url(crypto.randomBytes(32)),
      ep: ["ws://127.0.0.1:4433/v1/relay"],
      rp: relayEd.pubB64,
    });
    const valid = buildShareUri({
      ep: ["ws://127.0.0.1:4433/v1/relay"],
      rp: relayEd.pubB64,
    });

    await assert.rejects(
      () => client.connectShare(expired.uri, { allowInsecureWs: true }),
      (err) => err?.code === "share_expired"
    );
    await assert.rejects(
      () => client.connectShare(unsigned.uri, { allowInsecureWs: true }),
      (err) => err?.code === "invalid_share_uri"
    );
    await assert.rejects(
      () => client.connectShare(leaked, { allowInsecureWs: true }),
      (err) => err?.code === "invalid_share_uri"
    );
    await assert.rejects(
      () => client.connectShare(v2Relay.uri),
      (err) => err?.code === "invalid_share_uri"
    );
    await assert.rejects(
      () => client.connectShare(anchorMissingCreds.uri, { allowInsecureWs: true }),
      (err) => err?.code === "invalid_share_uri"
    );
    await assert.rejects(
      () => client.connectShare(valid.uri, { endpoint: "wss://relay.example/v2/relay" }),
      (err) => err?.code === "invalid_share_uri"
    );
    await assert.rejects(
      () => client.connectShare(valid.uri, { endpoint: "iroh://v2" }),
      (err) => err?.code === "invalid_share_uri"
    );

    assert.equal(ws.opened.length, 0, "must not open any WebSocket on pre-dial rejection");
    assert.equal(persistCalls, 0, "must never call onPersistRoster");
    assert.equal(client.exportRosterJson(), rosterBefore, "must never modify client roster");
  } finally {
    client.free();
    ws.restore();
  }
});
