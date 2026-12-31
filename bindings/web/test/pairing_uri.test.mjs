import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  TendrilWebClient,
  b64urlDecode,
  classifyPairingCode,
  filterWebCompatibleEndpoints,
  initTendril,
  initTendrilP2p,
  parsePairingUri,
  relayAuthOriginAllowed,
} from "../src/index.js";
import { redactHint } from "../src/redact.js";
import {
  b64url,
  buildUri,
  deadPort,
  ed25519Key,
  liveHost,
  spawnPeer,
  spawnRelay,
} from "./live_peer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const WASM_PATH = path.join(WEB_ROOT, "pkg", "tendril_wasm_bg.wasm");
const P2P_WASM_PATH = path.join(WEB_ROOT, "pkg-p2p", "tendril_wasm_bg.wasm");
const NO_BROWSER =
  /pairing URI contains no browser-compatible endpoints \(need wt:\/\/, iroh:\/\/ or wss:\/\/\)/;

let wasmReady = false;
async function ensureWasm() {
  if (!wasmReady) {
    await initTendril({ module_or_path: fs.readFileSync(WASM_PATH) });
    wasmReady = true;
  }
}

function delay(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Counts WebSocket upgrades to `/v1/relay` and answers none of them. Other requests (for example
 * a host service probing new loopback listeners with `GET /`) are ignored, never counted.
 */
async function upgradeCounter() {
  let upgrades = 0;
  const server = net.createServer((sock) => {
    let head = "";
    sock.on("data", (chunk) => {
      head += chunk.toString("latin1");
      if (head.includes("\r\n\r\n")) {
        if (/^GET \/v1\/relay /.test(head) && /upgrade: websocket/i.test(head)) upgrades += 1;
        sock.destroy();
      }
    });
    sock.on("error", () => {});
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    url: `ws://127.0.0.1:${server.address().port}/v1/relay`,
    count: () => upgrades,
    close: () => new Promise((r) => server.close(r)),
  };
}

/** Records the relay dial messages a client sends; every dial is refused after the challenge. */
function installFakeWebSocket() {
  const dials = [];
  const opened = [];
  const Original = globalThis.WebSocket;
  class FakeWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      super();
      this.url = url;
      opened.push(url);
      this.readyState = FakeWebSocket.CONNECTING;
      this.binaryType = "blob";
      setTimeout(() => {
        this.readyState = FakeWebSocket.OPEN;
        this.dispatchEvent(new Event("open"));
        const host = new URL(url).hostname;
        this.#message({
          op: "challenge",
          host,
          nonce: b64url(crypto.randomBytes(32)),
          auth_required: ["dial"],
        });
      }, 0);
    }
    #message(obj) {
      const ev = new Event("message");
      ev.data = JSON.stringify(obj);
      this.dispatchEvent(ev);
    }
    send(data) {
      const msg = JSON.parse(data);
      dials.push({ url: this.url, msg });
      setTimeout(() => this.#message({ op: "error", code: "unauthorized" }), 0);
    }
    close() {
      if (this.readyState === FakeWebSocket.CLOSED) return;
      this.readyState = FakeWebSocket.CLOSED;
      setTimeout(() => this.dispatchEvent(new Event("close")), 0);
    }
  }
  globalThis.WebSocket = FakeWebSocket;
  return {
    dials,
    opened,
    restore() {
      globalThis.WebSocket = Original;
    },
  };
}

async function hostFixture(hostId = "uri-host") {
  const { WasmIdentity } = await import("../pkg/tendril_wasm.js");
  const id = WasmIdentity.generate(hostId);
  try {
    const info = JSON.parse(id.info_json());
    const persisted = JSON.parse(id.to_json());
    return { info, seedB64: persisted.signing_seed_b64 };
  } finally {
    id.free();
  }
}

async function clientWithActiveHost(host, extra = {}) {
  const { WasmRoster } = await import("../pkg/tendril_wasm.js");
  const roster = new WasmRoster();
  try {
    roster.insert_pinned_host(
      host.info.host_id,
      host.info.host_id,
      host.info.static_pub,
      host.info.signing_pub,
      0,
      extra.relayHintsJson ?? null
    );
    return await TendrilWebClient.create({
      hostId: "uri-client",
      rosterBytes: roster.to_json_bytes(),
      ...extra.options,
    });
  } finally {
    roster.free();
  }
}

test("signing fixture: the identity signing seed is the Ed25519 key of rp", async () => {
  await ensureWasm();
  const host = await hostFixture();
  const pub = crypto
    .createPublicKey(ed25519Key(host.seedB64))
    .export({ format: "der", type: "spki" });
  assert.equal(b64url(pub.subarray(-32)), host.info.relay_pub);
});

test("parsePairingUri reports providers, rp, rq and whether the URI is signed", async () => {
  await ensureWasm();
  const host = await hostFixture();
  const common = {
    code: "TND-ABCD-EFGH-JKLM",
    k: host.info.static_pub,
    sh: host.info.signing_pub_hash,
    rp: host.info.relay_pub,
    ep: ["wss://relay.example/v1/relay", "direct:192.0.2.1:7000"],
  };
  const signed = parsePairingUri(buildUri({ ...common, rq: 7, seedB64: host.seedB64 }));
  assert.deepEqual(signed.providers, ["relay", "direct"]);
  assert.equal(signed.relay_pub_b64, host.info.relay_pub);
  assert.equal(signed.route_seq, 7);
  assert.equal(signed.route_signed, true);
  const unsigned = parsePairingUri(buildUri(common));
  assert.equal(unsigned.route_signed, false);
  assert.equal(unsigned.route_seq, null);
  assert.equal(unsigned.expires_at, null);
  const withExp = parsePairingUri(
    buildUri({ ...common, exp: 1_700_000_900, rq: 7, seedB64: host.seedB64 })
  );
  assert.equal(withExp.expires_at, 1_700_000_900);
  assert.equal(withExp.route_signed, true);
  assert.throws(() => parsePairingUri("tendril://pair?v=1"), Error);
});

test("pair and pairV2 reject expired URI pre-dial with zero upgrades; applyRouteUri ignores exp", async () => {
  await ensureWasm();
  const host = await hostFixture("exp-web-host");
  const counter = await upgradeCounter();
  const client = await clientWithActiveHost(host);
  try {
    const exp = 1_700_000_900;
    const uri = buildUri({
      code: "TND-ABCD-EFGH-JKLM",
      k: host.info.static_pub,
      sh: host.info.signing_pub_hash,
      rp: host.info.relay_pub,
      ep: [counter.url],
      exp,
      rq: 5,
      seedB64: host.seedB64,
    });

    for (const fn of ["pair", "pairV2"]) {
      await assert.rejects(
        () =>
          client[fn]({
            pairingUri: uri,
            allowInsecureWs: true,
            nowUnix: exp + 61,
            timeoutMs: 2000,
          }),
        (err) => err.code === "pairing_code_expired" && err.committed === false
      );
    }
    assert.equal(counter.count(), 0, "expired URI must not open any WebSocket");

    // At exp + 60, client still attempts to dial (counter drops the upgrade immediately).
    await assert.rejects(() =>
      client.pair({
        pairingUri: uri,
        allowInsecureWs: true,
        nowUnix: exp + 60,
        timeoutMs: 1000,
      })
    );
    assert.ok(counter.count() >= 1, "exp + 60 must still attempt dial");

    // Expired signed URI still works for offline applyRouteUri.
    const applied = await client.applyRouteUri(uri);
    assert.equal(applied.applied, true);
    assert.equal(applied.routes.length, 1);
    assert.equal(applied.routes[0].hint, counter.url);
  } finally {
    client.free();
    await counter.close();
  }
});

test("filterWebCompatibleEndpoints keeps iroh with p2p, wss, loopback ws, in provider order", () => {
  const id = "a".repeat(64);
  const hints = [
    "wss://relay.example/v1/relay",
    `iroh://${id}?relay=https://r.example/&addr=192.0.2.1:4433`,
    "direct:192.0.2.1:7000",
    "overlay://100.64.0.2:7000",
    "broker+wss://broker.example/b",
    "wss://relay.example/v2/relay",
    "wss://relay.example/x/../v2/relay",
    "local:/tmp/sock",
    "unix:///tmp/sock",
    "ws://192.0.2.9/v1/relay",
    "ws://127.0.0.1:9/v1/relay",
    "wss://169.254.169.254/v1/relay",
  ];
  const { candidates, skipped } = filterWebCompatibleEndpoints(hints, { p2p: true });
  assert.deepEqual(candidates, [
    { hint: hints[1], endpoint: `iroh://${id}?addr=192.0.2.1:4433`, provider: "p2p" },
    { hint: hints[0], endpoint: hints[0], provider: "relay" },
    { hint: hints[10], endpoint: hints[10], provider: "relay" },
    { hint: hints[4], endpoint: "wss://broker.example/b", provider: "broker" },
  ]);
  assert.deepEqual(Object.fromEntries(skipped.map((s) => [s.hint, s.reason])), {
    [hints[2]]: "browser_unsupported",
    [hints[3]]: "browser_unsupported",
    [hints[5]]: "relay_v2_not_authorized",
    [hints[6]]: "relay_v2_not_authorized",
    [hints[7]]: "ipc_from_uri",
    [hints[8]]: "ipc_from_uri",
    [hints[9]]: "insecure_ws",
    [hints[11]]: "blocked_address",
  });

  const brokerWsInsecure = filterWebCompatibleEndpoints(["broker+ws://broker.example/b"], {
    allowInsecureWs: true,
  });
  assert.deepEqual(brokerWsInsecure.candidates, [
    {
      hint: "broker+ws://broker.example/b",
      endpoint: "ws://broker.example/b",
      provider: "broker",
    },
  ]);
  assert.throws(
    () => filterWebCompatibleEndpoints(["broker+ws://broker.example/b"]),
    (err) =>
      NO_BROWSER.test(err.message) &&
      err.skipped.length === 1 &&
      err.skipped[0].reason === "insecure_ws"
  );
  assert.deepEqual(
    filterWebCompatibleEndpoints(["broker+ws://127.0.0.1:8080/b"]).candidates,
    [
      {
        hint: "broker+ws://127.0.0.1:8080/b",
        endpoint: "ws://127.0.0.1:8080/b",
        provider: "broker",
      },
    ]
  );

  const noP2p = filterWebCompatibleEndpoints(hints.slice(0, 2));
  assert.deepEqual(
    noP2p.candidates.map((c) => c.provider),
    ["relay"]
  );
  assert.equal(noP2p.skipped[0].reason, "p2p_feature_disabled");
  assert.equal(
    filterWebCompatibleEndpoints(["ws://192.0.2.9/v1/relay"], { allowInsecureWs: true }).candidates
      .length,
    1
  );
  assert.equal(
    filterWebCompatibleEndpoints([`iroh://${id}?relay=https://r.example/`], { p2p: true })
      .candidates[0].endpoint,
    `iroh://${id}`
  );
  assert.throws(
    () => filterWebCompatibleEndpoints(["direct:192.0.2.1:7000", "local:/x"]),
    (err) => NO_BROWSER.test(err.message) && err.skipped.length === 2
  );
});

test("redactHint keeps only ws(s) standard hosts, host:port hints and iroh ids", () => {
  const id = "ab".repeat(32);
  const kept = [
    ["direct:192.0.2.1:7000", "direct:192.0.2.1:7000"],
    ["overlay://[fd7a::1]:9100", "overlay://[fd7a::1]:9100"],
    ["wss://relay.example.com/v1/relay?tok=secret", "wss://relay.example.com"],
    ["WSS://Relay.Example.com:8443/v2/relay", "wss://relay.example.com:8443"],
    ["wss://relay-host.example.com/v1/relay", "wss://relay-host.example.com"],
    ["ws://127.0.0.1:9000/v1/relay#key", "ws://127.0.0.1:9000"],
    ["relay:wss://relay.example.com/v1/relay", "relay:wss://relay.example.com"],
    ["broker+wss://broker.example.com/x?y=z", "broker+wss://broker.example.com"],
    [`iroh://${id}?relay=https://r.example/&addr=192.0.2.1:4433`, `iroh://${id}`],
    [`p2p:iroh://${id.toUpperCase()}`, `p2p:iroh://${id}`],
    [
      "wt://192.168.1.10:4433/secret?certhash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "wt://192.168.1.10:4433",
    ],
    [
      "wt://[::1]:4433/?certhash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "wt://[::1]:4433",
    ],
  ];
  for (const [hint, want] of kept) {
    assert.equal(redactHint(hint), want, hint);
  }
  for (const hint of [
    "iroh://code=TND-ABCD-EFGH-JKLM&tok=secret",
    `iroh://${id}x`,
    "foo://TND-ABCD-EFGH",
    "foo://opaque-host/secret",
    "https://relay.example.com/v1/relay",
    "wss://user:pw@relay.example.com/v1/relay",
    "wss://tnd-abcd-efgh-jklm.example/v1/relay",
    "wss://abcd-efgh.x/",
    "relay:wss://Ab12-cd34.example/v1/relay",
    "direct:abcd-efgh:9",
    "overlay://node-abcd-efgh.ts.net:9100",
    "wss://relay.example.com\u00e9/x",
    "broker+iroh://" + id,
    "p2p:wss://relay.example.com/v1/relay",
    "direct:192.0.2.1:7000?tok=secret",
    "wt://user:pw@192.168.1.10:4433/",
    "wt://TND-ABCD-EFGH:4433/",
    "local:/run/tendril.sock",
    "not a url",
  ]) {
    assert.equal(redactHint(hint), "<redacted>", hint);
  }
});

test("classifyPairingCode and relayAuthOriginAllowed call the core rules", async () => {
  await ensureWasm();
  assert.equal(classifyPairingCode("TND-ABCD-EFGH"), "lan2_group");
  assert.equal(classifyPairingCode("TND-ABCD-EFGH-JKLM"), "remote3_group");
  assert.throws(
    () => classifyPairingCode("1234-5678"),
    (err) => err.code === "pairing_code_invalid"
  );
  assert.equal(
    relayAuthOriginAllowed("wss://relay.example/v1/relay", ["wss://relay.example:443"]),
    true
  );
  assert.equal(
    relayAuthOriginAllowed("wss://relay.example:8443/v1/relay", ["wss://relay.example"]),
    false
  );
  assert.equal(
    relayAuthOriginAllowed("wss://other.example/v1/relay", ["wss://relay.example"]),
    false
  );
  assert.throws(
    () => relayAuthOriginAllowed("wss://relay.example/", "wss://relay.example"),
    TypeError
  );
});

test("pair rejects malformed and 2-group codes, and URIs without browser routes, with zero dials", async () => {
  await ensureWasm();
  const host = await hostFixture();
  const counter = await upgradeCounter();
  const client = await TendrilWebClient.create({ hostId: "uri-zero-dial" });
  try {
    await assert.rejects(
      () =>
        client.pair({ relayUrl: counter.url, targetPub: host.info.relay_pub, code: "1234-5678" }),
      (err) => err.code === "pairing_code_invalid"
    );
    await assert.rejects(
      () => client.pairV2({ relayUrl: counter.url, code: new TextEncoder().encode("bad") }),
      (err) => err.code === "pairing_code_invalid"
    );
    await assert.rejects(
      () =>
        client.pair({
          relayUrl: counter.url,
          targetPub: host.info.relay_pub,
          code: "TND-ABCD-EFGH",
        }),
      (err) => err.code === "pairing_path_disallowed"
    );
    const lanUri = buildUri({
      code: "TND-ABCD-EFGH",
      k: host.info.static_pub,
      sh: host.info.signing_pub_hash,
      ep: ["direct:127.0.0.1:7000"],
    });
    await assert.rejects(
      () => client.pairV2({ pairingUri: lanUri }),
      (err) => err.code === "pairing_path_disallowed"
    );
    const directOnly = buildUri({
      code: "TND-ABCD-EFGH-JKLM",
      k: host.info.static_pub,
      sh: host.info.signing_pub_hash,
      ep: ["direct:192.0.2.1:7000", "overlay://100.64.0.2:7000"],
    });
    await assert.rejects(() => client.pair({ pairingUri: directOnly }), NO_BROWSER);
    await assert.rejects(
      () =>
        client.pair({
          pairingUri: directOnly,
          code: "TND-ABCD-EFGH-JKLM",
          saveRoute: true,
          routePolicy: "none",
        }),
      /saveRoute conflicts with routePolicy none/
    );
    assert.equal(counter.count(), 0);
    assert.equal(client.getPeer(host.info.host_id), null);
  } finally {
    client.free();
    await counter.close();
  }
});

test("relay credentials reach URI relays only when their origin is configured", async () => {
  await ensureWasm();
  const host = await hostFixture();
  const fake = installFakeWebSocket();
  const client = await TendrilWebClient.create({ hostId: "uri-d14" });
  try {
    const uri = buildUri({
      code: "TND-ABCD-EFGH-JKLM",
      k: host.info.static_pub,
      sh: host.info.signing_pub_hash,
      rp: host.info.relay_pub,
      ep: ["wss://relay-a.example/v1/relay", "wss://relay-b.example:8443/v1/relay"],
    });
    const secret = new Uint8Array(32).fill(7);
    let failures = null;
    await assert.rejects(
      () =>
        client.pair({
          pairingUri: uri,
          relayAuthSecret: secret,
          relayAuthOrigins: ["wss://relay-b.example:8443"],
          timeoutMs: 5000,
        }),
      (err) => {
        failures = err.failures;
        return err.committed === false;
      }
    );
    assert.equal(
      secret.every((b) => b === 0),
      true,
      "caller secret must be zeroized"
    );
    assert.deepEqual(
      fake.opened.map((u) => new URL(u).host),
      ["relay-a.example", "relay-b.example:8443"]
    );
    assert.match(failures[0].error, /^relay_auth_unconfigured: /);
    assert.deepEqual(
      fake.dials.map((d) => [new URL(d.url).host, d.msg.auth?.kind ?? null]),
      [["relay-b.example:8443", "hmac"]]
    );
    assert.equal(fake.dials[0].msg.target_pub, host.info.relay_pub);

    fake.dials.length = 0;
    await assert.rejects(() =>
      client.pair({
        relayUrl: "wss://relay-c.example/v1/relay",
        targetPub: host.info.relay_pub,
        code: "TND-ABCD-EFGH-JKLM",
        relayAuthTicket: JSON.stringify({ v: 1, relay_host: "relay-c.example" }),
        timeoutMs: 5000,
      })
    );
    assert.equal(
      fake.dials[0].msg.auth?.kind,
      "ticket",
      "the explicit relayUrl always gets credentials"
    );
  } finally {
    fake.restore();
    client.free();
  }
});

test("explicit pairing rejects /v2/relay before dialing and dials a URL#key relay with that key", async () => {
  await ensureWasm();
  const host = await hostFixture();
  const fake = installFakeWebSocket();
  const client = await TendrilWebClient.create({ hostId: "uri-explicit-key" });
  try {
    const key = host.info.relay_pub;
    for (const relayUrl of [
      "wss://relay-c.example/v2/relay",
      `wss://relay-c.example/v2/relay#${key}`,
      "WSS://relay-c.example/v2/relay",
      `Wss://relay-c.example/v2/relay#${key}`,
    ]) {
      await assert.rejects(
        () => client.pair({ relayUrl, code: "TND-ABCD-EFGH-JKLM" }),
        /\/v2\/relay is not used for pairing; pair over another route, then use connectV2/
      );
    }
    assert.deepEqual(fake.opened, []);
    await assert.rejects(() =>
      client.pair({
        relayUrl: `wss://relay-c.example/v1/relay#${key}`,
        targetPub: b64url(crypto.randomBytes(32)),
        code: "TND-ABCD-EFGH-JKLM",
        relayAuthTicket: JSON.stringify({ v: 1 }),
        timeoutMs: 5000,
      })
    );
    assert.deepEqual(fake.opened, ["wss://relay-c.example/v1/relay"]);
    assert.equal(fake.dials[0].msg.target_pub, key);
    // URL schemes are case-insensitive: an upper-case `URL#key` is split the same way.
    await assert.rejects(() =>
      client.pair({
        relayUrl: `WSS://relay-c.example/v1/relay#${key}`,
        targetPub: b64url(crypto.randomBytes(32)),
        code: "TND-ABCD-EFGH-JKLM",
        relayAuthTicket: JSON.stringify({ v: 1 }),
        timeoutMs: 5000,
      })
    );
    assert.equal(fake.opened.length, 2);
    assert.equal(fake.opened[1], "wss://relay-c.example/v1/relay");
    assert.equal(fake.dials[1].msg.target_pub, key);
  } finally {
    fake.restore();
    client.free();
  }
});

test("live: an explicit URL#key pairing reaches the key's mailbox and stores the relay once", async () => {
  await ensureWasm();
  const host = await liveHost("explicit-key-host");
  const { relay, peer, fields } = host;
  const client = await TendrilWebClient.create({ hostId: "explicit-key-client" });
  try {
    const peerPair = peer.call({ op: "pair" });
    const paired = await client.pair({
      relayUrl: `${relay.wsUrl}#${fields.rp}`,
      code: fields.code,
    });
    await peerPair;
    assert.deepEqual(paired.routes_persisted, [{ hint: relay.wsUrl, source: "operator" }]);
    assert.deepEqual(client.peerRoutes(paired.host_id).routes, [
      { hint: relay.wsUrl, source: "operator" },
    ]);
  } finally {
    client.free();
    host.close();
  }
});

test("applyRouteUri applies signed routes offline and the route setters persist", async () => {
  await ensureWasm();
  const host = await hostFixture();
  const persisted = [];
  const client = await clientWithActiveHost(host, {
    options: { onPersistRoster: async (json) => persisted.push(JSON.parse(json)) },
  });
  const peerId = host.info.host_id;
  try {
    assert.deepEqual(client.getPeer(peerId).routes, []);
    const signedUri = (rq, ep) =>
      buildUri({
        code: "TND-ABCD-EFGH-JKLM",
        k: host.info.static_pub,
        sh: host.info.signing_pub_hash,
        rp: host.info.relay_pub,
        ep,
        rq,
        seedB64: host.seedB64,
      });
    const applied = await client.applyRouteUri(
      signedUri(4, ["wss://relay.example/v1/relay", "direct:192.0.2.1:7000"])
    );
    assert.equal(applied.applied, true);
    assert.deepEqual(applied.routes, [
      { hint: "wss://relay.example/v1/relay", source: "signed" },
      { hint: "direct:192.0.2.1:7000", source: "signed" },
    ]);
    assert.equal(client.peerRoutes(peerId).route_meta.seq, 4);
    const stale = await client.applyRouteUri(signedUri(3, ["wss://old.example/v1/relay"]));
    assert.equal(stale.applied, false);
    assert.equal(stale.reason, "stale_route_seq");
    const approved = await client.applyRouteUri(signedUri(3, ["wss://old.example/v1/relay"]), {
      replaceRoutes: true,
    });
    assert.equal(approved.applied, true);
    await assert.rejects(
      () =>
        client.applyRouteUri(
          buildUri({
            code: "TND-ABCD-EFGH-JKLM",
            k: host.info.static_pub,
            sh: host.info.signing_pub_hash,
            ep: ["direct:192.0.2.1:7000"],
          })
        ),
      (err) => err.code === "invalid_pairing_uri" && /not host-signed/.test(err.message)
    );

    const routes = await client.setPeerRoutes(peerId, ["wss://mine.example/v1/relay"]);
    assert.ok(
      routes.some((r) => r.hint === "wss://mine.example/v1/relay" && r.source === "operator")
    );
    await assert.rejects(
      () => client.setPeerRoutes(peerId, ["wss://169.254.169.254/v1/relay"]),
      (err) => err.code === "invalid_pairing_uri" && !err.message.includes("169.254")
    );
    await client.clearPeerRoutes(peerId, "signed");
    assert.deepEqual(client.peerRoutes(peerId).routes, [
      { hint: "wss://mine.example/v1/relay", source: "operator" },
    ]);
    await client.clearPeerRoutes(peerId);
    assert.deepEqual(client.peerRoutes(peerId).routes, []);
    assert.equal(persisted.length, 5, "every successful route mutation persists once");
  } finally {
    client.free();
  }
});

/** Replaces the `pkg-p2p` dial exports with stubs that record their arguments and refuse. */
async function stubIrohDials() {
  const p2p = await import("../pkg-p2p/tendril_wasm.js");
  await initTendrilP2p({ module_or_path: fs.readFileSync(P2P_WASM_PATH) });
  const calls = [];
  const { dial, dial_with_options: dialWithOptions, dial_v2: dialV2 } = p2p.WasmIrohStream;
  p2p.WasmIrohStream.dial = async (...args) => {
    calls.push({ endpoint: args[0], hint: args[3] });
    throw new Error("stub iroh dial refused");
  };
  p2p.WasmIrohStream.dial_with_options = async (...args) => {
    calls.push({ endpoint: args[0], hint: args[4] });
    throw new Error("stub iroh dial refused");
  };
  p2p.WasmIrohStream.dial_v2 = async (...args) => {
    calls.push({ endpoint: args[0], endpointIds: JSON.parse(args[1]), hint: args[5], v2: true });
    throw new Error("stub iroh dial_v2 refused");
  };
  return {
    calls,
    restore() {
      p2p.WasmIrohStream.dial = dial;
      p2p.WasmIrohStream.dial_with_options = dialWithOptions;
      p2p.WasmIrohStream.dial_v2 = dialV2;
    },
  };
}

test("iroh hints dial lookup-free; operator iroh endpoints keep relay= and lookup", async () => {
  await ensureWasm();
  const stub = await stubIrohDials();
  const host = await hostFixture("uri-iroh-host");
  const peerId = host.info.host_id;
  const nodeId = "a".repeat(64);
  const signedUri = (ep, rq = 2) =>
    buildUri({
      code: "TND-ABCD-EFGH-JKLM",
      k: host.info.static_pub,
      sh: host.info.signing_pub_hash,
      ep,
      rq,
      seedB64: host.seedB64,
    });
  const pairer = await TendrilWebClient.create({ hostId: "uri-iroh-pairer" });
  const client = await clientWithActiveHost(host);
  try {
    await assert.rejects(() =>
      pairer.pair({
        pairingUri: signedUri([`iroh://${nodeId}?relay=https://r.example/`]),
        timeoutMs: 2000,
      })
    );
    const operator = `iroh://${nodeId}?relay=https://op.example/`;
    await assert.rejects(() =>
      pairer.pair({ endpoint: operator, code: "TND-ABCD-EFGH-JKLM", timeoutMs: 2000 })
    );
    assert.deepEqual(stub.calls.splice(0), [
      { endpoint: `iroh://${nodeId}`, hint: true },
      { endpoint: operator, hint: false },
    ]);

    await client.setPeerRoutes(peerId, [operator]);
    await assert.rejects(() => client.connect({ targetHostId: peerId, timeoutMs: 2000 }));
    assert.deepEqual(stub.calls.splice(0), [{ endpoint: operator, hint: false }]);

    await client.clearPeerRoutes(peerId);
    const applied = await client.applyRouteUri(
      signedUri([`iroh://${nodeId}?relay=https://r.example/`], 5)
    );
    assert.equal(applied.applied, true);
    await assert.rejects(() => client.connect({ targetHostId: peerId, timeoutMs: 2000 }));
    assert.deepEqual(stub.calls.splice(0), [{ endpoint: `iroh://${nodeId}`, hint: true }]);
  } finally {
    stub.restore();
    pairer.free();
    client.free();
  }
});

test("endpoint-free connect skips off-loopback ws:// stored routes as insecure_ws", async () => {
  await ensureWasm();
  const host = await hostFixture("uri-insecure-host");
  const peerId = host.info.host_id;
  const loopback = "ws://127.0.0.1:9/v1/relay";
  const insecure = "ws://relay.example.net:9/v1/relay";
  // Pairing URIs and route setters refuse an off-loopback ws:// route; a roster written
  // elsewhere can still hold one, and connect reports it as insecure_ws without dialing.
  const seed = await clientWithActiveHost(host);
  let rosterJson;
  try {
    await seed.setPeerRoutes(peerId, [loopback]);
    rosterJson = seed.exportRosterJson().replaceAll(loopback, insecure);
  } finally {
    seed.free();
  }
  const fake = installFakeWebSocket();
  const client = await TendrilWebClient.create({
    hostId: "uri-client",
    rosterBytes: new TextEncoder().encode(rosterJson),
  });
  try {
    assert.deepEqual(client.peerRoutes(peerId).routes, [{ hint: insecure, source: "operator" }]);
    await assert.rejects(
      () => client.connect({ targetHostId: peerId, timeoutMs: 2000 }),
      (err) =>
        err.skipped.some((s) => s.hint === insecure && s.reason === "insecure_ws") &&
        (err.failures ?? []).length === 0
    );
    assert.equal(fake.opened.length, 0);
  } finally {
    fake.restore();
    client.free();
  }
});

test("live: a URI pairing tries routes in order, aborts on a bad rs, persists signed routes, and connects endpoint-free", async () => {
  await ensureWasm();
  const relay = await spawnRelay();
  const peer = spawnPeer();
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-web-uri-"));
  try {
    const peerInit = await peer.call({ op: "init", state_dir: stateDir, host_id: "uri-live-host" });
    const seedB64 = JSON.parse(
      fs.readFileSync(path.join(stateDir, "identity.json"), "utf8")
    ).signing_seed_b64;
    await peer.call({ op: "serve_relay", relay_url: relay.wsUrl, expected_host: "127.0.0.1" });
    const code = (await peer.call({ op: "issue_code", kind: "remote" })).code;
    const dead = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
    const ep = [dead, relay.wsUrl, "direct:127.0.0.1:9"];
    const uriFields = {
      host: "uri-live-host",
      code,
      k: peerInit.static_pub,
      sh: peerInit.signing_pub_hash,
      id: "uri-live-host",
      rp: peerInit.relay_pub,
      ep,
      rq: 3,
    };
    const dead2 = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
    const forged = buildUri({
      ...uriFields,
      ep: [dead, relay.wsUrl, dead2],
      seedB64: b64url(crypto.randomBytes(32)),
    });
    const signed = buildUri({ ...uriFields, seedB64 });

    let persists = 0;
    const client = await TendrilWebClient.create({
      hostId: "uri-live-client",
      onPersistRoster: async () => {
        persists += 1;
      },
    });
    try {
      // An invalid route statement aborts before msg3: nothing persisted, the code stays live.
      peer.send({ op: "pair" });
      await assert.rejects(
        () => client.pair({ pairingUri: forged }),
        (err) =>
          err.code === "invalid_pairing_uri" &&
          /route statement does not verify/.test(err.message) &&
          err.committed === false &&
          err.failures.length === 1 &&
          err.failures[0].hint === dead
      );
      assert.equal((await peer.recv()).ok, false);
      assert.equal(client.getPeer("uri-live-host"), null);
      assert.equal(persists, 0);

      const peerPair = peer.call({ op: "pair" });
      const paired = await client.pair({ pairingUri: signed, deviceName: "uri-web" });
      const hostPair = await peerPair;
      assert.equal(paired.sas, hostPair.sas);
      assert.equal(paired.host_confirmed, true);
      assert.equal(paired.route_check, "verified");
      assert.deepEqual(paired.route, {
        hint: relay.wsUrl,
        endpoint: relay.wsUrl,
        provider: "relay",
      });
      assert.deepEqual(
        paired.failures.map((f) => f.hint),
        [dead]
      );
      assert.deepEqual(paired.skipped, [
        { hint: "direct:127.0.0.1:9", reason: "browser_unsupported" },
      ]);
      assert.deepEqual(
        paired.routes_persisted.map((r) => [r.hint, r.source]),
        ep.map((h) => [h, "signed"])
      );
      assert.equal(client.getPeer("uri-live-host").route_meta.seq, 3);
      assert.equal(persists, 1);

      await peer.call({ op: "confirm", peer_id: hostPair.device_id, sas: hostPair.sas });
      const grant = (
        await peer.call({ op: "mint", peer_id: hostPair.device_id, caps: ["fs.read"] })
      ).grant;

      // Endpoint-free Day-2 connect: the stored dead relay fails, the live one wins.
      const peerConnect = peer.call({ op: "connect" });
      const session = await client.connect({
        targetHostId: "uri-live-host",
        grantJson: JSON.stringify(grant),
      });
      await peerConnect;
      assert.equal(session.isEstablished(), true);
      assert.equal(session.route.endpoint, relay.wsUrl);
      assert.deepEqual(
        session.failures.map((f) => f.hint),
        [dead]
      );
      assert.equal(session.authorize("fs.read"), true);
      await session.sendData("hello-stored-route");
      assert.equal(
        (await peer.call({ op: "recv", timeout_ms: 2000 })).data_utf8,
        "hello-stored-route"
      );
      await session.close(1000, "done");
      await peer.call({ op: "recv", timeout_ms: 2000 });

      // With every stored route dead the error is typed and lists the recovery paths.
      await client.setPeerRoutes("uri-live-host", []);
      await client.clearPeerRoutes("uri-live-host", "signed");
      await assert.rejects(
        () => client.connect({ targetHostId: "uri-live-host", grantJson: JSON.stringify(grant) }),
        /no dialable stored routes for uri-live-host; advertise a configured relay as a stable route/
      );
    } finally {
      client.free();
    }

    // An unsigned URI stores nothing by default and the committed route with saveRoute.
    const unsigned = buildUri({ ...uriFields, ep: [relay.wsUrl], rq: null });
    for (const saveRoute of [false, true]) {
      const c = await TendrilWebClient.create({ hostId: `uri-unsigned-${saveRoute}` });
      try {
        const freshCode = (await peer.call({ op: "issue_code", kind: "remote" })).code;
        const pp = peer.call({ op: "pair" });
        const res = await c.pair({ pairingUri: unsigned, code: freshCode, saveRoute });
        await pp;
        assert.equal(res.route_check, "unsigned");
        assert.deepEqual(
          res.routes_persisted,
          saveRoute ? [{ hint: relay.wsUrl, source: "committed" }] : []
        );
        if (!saveRoute) assert.equal(res.routes_reason, "unsigned_uri");
      } finally {
        c.free();
      }
    }
  } finally {
    peer.close();
    relay.child.kill();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});


test("live: pairing checks rp before rs and ranks failures by error code", async () => {
  await ensureWasm();
  const { WasmPairInitiator } = await import("../pkg/tendril_wasm.js");
  const host = await liveHost("rank-host");
  const { relay, peer, fields } = host;
  const realFeed = WasmPairInitiator.prototype.feed_bytes;
  let forge = null;
  WasmPairInitiator.prototype.feed_bytes = function (bytes, roster) {
    const out = realFeed.call(this, bytes, roster);
    const res = JSON.parse(out);
    return res.host_verified && forge ? JSON.stringify({ ...res, ...forge }) : out;
  };
  const client = await TendrilWebClient.create({ hostId: "rank-client" });
  try {
    // A transport failure first, then an rp mismatch: exhaustion reports the rp mismatch.
    const dead = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
    forge = { relay_pub_ok: false };
    peer.send({ op: "pair" });
    await assert.rejects(
      () => client.pair({ pairingUri: buildUri({ ...fields, ep: [dead, relay.wsUrl] }) }),
      (err) =>
        err.code === "host_key_unverified" &&
        err.committed === false &&
        err.failures.map((f) => f.hint).join(",") === `${dead},${relay.wsUrl}`
    );
    assert.equal((await peer.recv()).ok, false);

    // A wrong rp and an invalid statement on one candidate: rp ranks first, so the next
    // candidate is still tried instead of aborting.
    const dead2 = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
    forge = { relay_pub_ok: false, route_check: "invalid" };
    peer.send({ op: "pair" });
    await assert.rejects(
      () => client.pair({ pairingUri: buildUri({ ...fields, ep: [relay.wsUrl, dead2] }) }),
      (err) =>
        err.code === "host_key_unverified" &&
        err.failures.map((f) => f.hint).join(",") === `${relay.wsUrl},${dead2}`
    );
    assert.equal((await peer.recv()).ok, false);

    // An invalid statement alone is fatal and coded.
    forge = { route_check: "invalid" };
    peer.send({ op: "pair" });
    await assert.rejects(
      () => client.pair({ pairingUri: buildUri({ ...fields, ep: [relay.wsUrl, dead2] }) }),
      (err) => err.code === "invalid_pairing_uri" && err.failures.length === 0
    );
    assert.equal((await peer.recv()).ok, false);
  } finally {
    WasmPairInitiator.prototype.feed_bytes = realFeed;
    client.free();
    host.close();
  }
});

test("live: explicit connect binds the recovery rp, keeps persistence fail-closed, and rate-limits route sets inside the lock", async () => {
  await ensureWasm();
  const { WasmRoster, WasmSessionClient } = await import("../pkg/tendril_wasm.js");
  const host = await liveHost("explicit-host");
  const { relay, peer, fields, seedB64 } = host;
  const hostId = fields.id;
  let persists = 0;
  let failAt = null;
  let gate = null;
  const client = await TendrilWebClient.create({
    hostId: "explicit-client",
    onPersistRoster: async () => {
      persists += 1;
      if (gate) await gate;
      if (persists === failAt) throw new Error("disk full");
    },
  });
  const realNow = performance.now;
  const realFeed = WasmSessionClient.prototype.feed_bytes;
  const realTake = WasmSessionClient.prototype.take_route_sets;
  const realApply = WasmRoster.prototype.apply_route_announcement;
  try {
    const peerPair = peer.call({ op: "pair" });
    await client.pair({ pairingUri: buildUri({ ...fields, ep: [relay.wsUrl], rq: 3, seedB64 }) });
    const hostPair = await peerPair;
    await peer.call({ op: "confirm", peer_id: hostPair.device_id, sas: hostPair.sas });
    const grantJson = JSON.stringify(
      (await peer.call({ op: "mint", peer_id: hostPair.device_id, caps: ["fs.read"] })).grant
    );
    const explicit = async (extra) => {
      const peerConnect = peer.call({ op: "connect" });
      const session = await client.connect({
        relayUrl: relay.wsUrl,
        targetHostId: hostId,
        grantJson,
        ...extra,
      });
      await peerConnect;
      return session;
    };

    // The recovery URI's rp names the mailbox: no targetPub, or a stale one, still reaches it.
    const recovery = buildUri({ ...fields, ep: [relay.wsUrl], rq: 5, seedB64 });
    for (const targetPub of [null, b64url(crypto.randomBytes(32))]) {
      const session = await explicit({ recoveryUri: recovery, targetPub, timeoutMs: 5000 });
      assert.equal(session.isEstablished(), true);
      await session.close(1000, "done");
      await peer.call({ op: "recv", timeout_ms: 2000 });
    }
    assert.equal(client.getPeer(hostId).route_meta.seq, 5);

    // A failed persist of recovery routes rolls the route change back; the client stays usable.
    // The handshake itself changed nothing, so the recovery routes are the first persist.
    const newRelay = "wss://new.example.test/v1/relay";
    const moved = buildUri({ ...fields, ep: [relay.wsUrl, newRelay], rq: 9, seedB64 });
    failAt = persists + 1;
    const peerConnect = peer.call({ op: "connect" });
    await assert.rejects(
      () =>
        client.connect({
          relayUrl: relay.wsUrl,
          targetHostId: hostId,
          grantJson,
          recoveryUri: moved,
        }),
      /disk full/
    );
    await peerConnect;
    await peer.call({ op: "recv", timeout_ms: 2000 }).catch(() => {});
    failAt = null;
    const view = client.getPeer(hostId);
    assert.equal(view.route_meta.seq, 5);
    assert.equal(
      view.routes.some((r) => r.hint === newRelay),
      false
    );
    await client.setPeerRoutes(hostId, []);

    // Route sets: the 10 s limit is checked and stamped inside the roster critical section, so
    // a lock held past the window cannot let two sets through back to back.
    const session = await explicit({ targetPub: fields.rp });
    let applied = 0;
    let kick = null;
    let release = null;
    WasmSessionClient.prototype.take_route_sets = function () {
      realTake.call(this);
      if (kick) {
        const k = kick;
        kick = null;
        k();
      }
      return JSON.stringify(["AA"]);
    };
    WasmRoster.prototype.apply_route_announcement = function () {
      applied += 1;
      return JSON.stringify({ outcome: "applied", added: [], removed: [] });
    };
    let skew = 0;
    performance.now = () => realNow.call(performance) + skew;
    let held = null;
    gate = new Promise((r) => {
      release = r;
    });
    kick = () => {
      held = client.setPeerRoutes(hostId, []);
    };
    await peer.call({ op: "send", data_utf8: "first" });
    const first = session.pollEvent(5000);
    await delay(100);
    skew += 11000;
    gate = null;
    release();
    await held;
    assert.equal((await first).status, "event");
    assert.equal(applied, 1);
    await peer.call({ op: "send", data_utf8: "second" });
    assert.equal((await session.pollEvent(5000)).status, "event");
    assert.equal(applied, 1);
    assert.deepEqual(session.lastRouteSet, { outcome: "ignored", reason: "rate_limited" });
    WasmSessionClient.prototype.take_route_sets = realTake;
    WasmRoster.prototype.apply_route_announcement = realApply;
    performance.now = realNow;
    await session.close(1000, "done");
    await peer.call({ op: "recv", timeout_ms: 2000 });

    // A connect that changes nothing persists nothing.
    const quiet = persists;
    const plain = await explicit({ targetPub: fields.rp });
    assert.equal(persists, quiet);
    await plain.close(1000, "done");
    await peer.call({ op: "recv", timeout_ms: 2000 });

    // A failed persist of handshake evidence fails the client closed. The stub stands in for
    // evidence the handshake wrote to the roster.
    const anchor = await hostFixture("explicit-evidence");
    WasmSessionClient.prototype.feed_bytes = function (bytes, now, elapsed, roster) {
      const out = realFeed.call(this, bytes, now, elapsed, roster);
      if (JSON.parse(out).established) {
        roster.add_trust_anchor("handshake-evidence", anchor.info.signing_pub);
      }
      return out;
    };
    failAt = persists + 1;
    const peerConnect2 = peer.call({ op: "connect" });
    await assert.rejects(
      () =>
        client.connect({
          relayUrl: relay.wsUrl,
          targetPub: fields.rp,
          targetHostId: hostId,
          grantJson,
        }),
      /disk full/
    );
    await peerConnect2.catch(() => {});
    await assert.rejects(
      () => client.setPeerRoutes(hostId, []),
      /client locked after roster persistence failure/
    );
  } finally {
    WasmSessionClient.prototype.feed_bytes = realFeed;
    WasmSessionClient.prototype.take_route_sets = realTake;
    WasmRoster.prototype.apply_route_announcement = realApply;
    performance.now = realNow;
    client.free();
    host.close();
  }
});

test("session_candidates ranks /v2/relay ahead of /v1/relay and admits broker with allowInsecureWs", async () => {
  await ensureWasm();
  const { WasmRoster } = await import("../pkg/tendril_wasm.js");
  const host = await hostFixture("v2-rank-host");
  const roster = new WasmRoster();
  try {
    roster.insert_pinned_host(
      host.info.host_id,
      host.info.host_id,
      host.info.static_pub,
      host.info.signing_pub,
      0,
      null
    );
    const json = JSON.parse(roster.to_json());
    json.entries[host.info.host_id].v2_secrets = {
      mailbox_secret: b64url(crypto.randomBytes(32)),
      reconnect_secret: b64url(crypto.randomBytes(32)),
    };
    json.entries[host.info.host_id].routes = [
      { hint: "wss://198.51.100.10/v1/relay", source: "operator" },
      { hint: "wss://dns.example.test/v2/relay", source: "operator" },
      { hint: "broker+ws://insecure-broker.example.test/b", source: "operator" },
      { hint: "broker+wss://broker.example.test/b", source: "operator" },
    ];
    roster.replace_from_json(JSON.stringify(json));

    const defaultV2 = JSON.parse(
      roster.session_candidates(host.info.host_id, JSON.stringify({ wire: 2 }))
    );
    assert.deepEqual(
      defaultV2.candidates.map((c) => c.hint),
      [
        "wss://dns.example.test/v2/relay",
        "wss://198.51.100.10/v1/relay",
        "broker+wss://broker.example.test/b",
      ]
    );
    assert.deepEqual(defaultV2.skipped, [
      { hint: "broker+ws://insecure-broker.example.test/b", reason: "insecure_ws" },
    ]);

    const insecureV2 = JSON.parse(
      roster.session_candidates(
        host.info.host_id,
        JSON.stringify({ wire: 2, allow_insecure_ws: true })
      )
    );
    assert.deepEqual(
      insecureV2.candidates.map((c) => c.hint),
      [
        "wss://dns.example.test/v2/relay",
        "wss://198.51.100.10/v1/relay",
        "broker+ws://insecure-broker.example.test/b",
        "broker+wss://broker.example.test/b",
      ]
    );
  } finally {
    roster.free();
  }
});

test("session_candidates ranks operator routes ahead of every rung, then rung then source", async () => {
  await ensureWasm();
  const { WasmRoster } = await import("../pkg/tendril_wasm.js");
  const host = await hostFixture("source-rank-host");
  const roster = new WasmRoster();
  try {
    roster.insert_pinned_host(
      host.info.host_id,
      host.info.host_id,
      host.info.static_pub,
      host.info.signing_pub,
      0,
      null
    );
    const json = JSON.parse(roster.to_json());
    json.entries[host.info.host_id].routes = [
      { hint: "wss://198.51.100.10/v1/relay", source: "committed" },
      { hint: "wss://signed.example.test/v1/relay", source: "signed" },
      { hint: "wss://operator.example.test/v1/relay", source: "operator" },
      {
        hint: "wt://192.168.1.10:4433/?certhash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        source: "signed",
      },
    ];
    roster.replace_from_json(JSON.stringify(json));
    const out = JSON.parse(
      roster.session_candidates(host.info.host_id, JSON.stringify({ webtransport: true }))
    );
    assert.deepEqual(
      out.candidates.map((c) => [c.provider, c.source]),
      [
        ["relay", "operator"],
        ["direct", "signed"],
        ["relay", "signed"],
        ["relay", "committed"],
      ]
    );
  } finally {
    roster.free();
  }
});

test("WasmPathPlanner honours candidate sources and rejects an unknown one", async () => {
  await ensureWasm();
  const { WasmPathPlanner } = await import("../pkg/tendril_wasm.js");
  const cands = [
    { id: 0, addr: "192.168.1.20:7000", provider: "direct", source: "signed" },
    { id: 1, addr: "wss://relay.example.test/v1/relay", provider: "relay", source: "operator" },
  ];
  const planner = new WasmPathPlanner(JSON.stringify(cands), "{}");
  try {
    planner.start(0);
    const actions = JSON.parse(planner.drain_actions());
    assert.equal(actions[0].candidate.id, 1);
  } finally {
    planner.free();
  }
  assert.throws(
    () => new WasmPathPlanner(JSON.stringify([{ ...cands[0], source: "bogus" }]), "{}"),
    /unknown route source/
  );
});

test("live: broker+ws:// pairs, connects endpoint-free, falls back across dead route, and connectV2 prefers /v2/relay over /v1/relay", async () => {
  await ensureWasm();
  const host = await liveHost("broker-v2-host", { serveBroker: true });
  const { relay, broker, peer, fields, seedB64 } = host;
  assert.ok(broker?.endpoint?.startsWith("broker+ws://127.0.0.1:"), JSON.stringify(broker));
  const client = await TendrilWebClient.create({ hostId: "broker-v2-client" });
  try {
    // 1. Pair over broker+ws:// via pairing URI with a dead primary relay route.
    const dead = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
    const peerPair = peer.call({ op: "pair" });
    const paired = await client.pair({
      pairingUri: buildUri({ ...fields, ep: [dead, broker.endpoint], rq: 3, seedB64 }),
      timeoutMs: 8000,
    });
    await peerPair;
    assert.equal(paired.route.provider, "broker");
    assert.equal(paired.route.hint, broker.endpoint);

    const confirmedPeerId = paired.device_id;
    await peer.call({ op: "confirm", peer_id: confirmedPeerId, sas: paired.sas });
    const grant = (await peer.call({ op: "mint", peer_id: confirmedPeerId, caps: ["fs.read"] })).grant;

    // Replace routes with dead + broker+ws:// and connect endpoint-free.
    await client.clearPeerRoutes(fields.id, "signed");
    await client.setPeerRoutes(fields.id, [dead, broker.endpoint]);
    const peerConn = peer.call({ op: "connect" });
    const sess = await client.connect({
      targetHostId: fields.id,
      grantJson: JSON.stringify(grant),
      timeoutMs: 8000,
    });
    await peerConn;
    assert.equal(sess.route.provider, "broker");
    assert.equal(sess.route.hint, broker.endpoint);
    await sess.sendData("hello-broker");
    assert.equal((await peer.call({ op: "recv", timeout_ms: 2000 })).data_utf8, "hello-broker");
    await sess.close(1000, "done");
    await peer.call({ op: "recv", timeout_ms: 2000 }).catch(() => {});

    // 2. Wire v2 pair + /v2/relay vs /v1/relay priority on connectV2.
    const v2Client = await TendrilWebClient.create({ hostId: "v2-priority-client" });
    try {
      const code2 = (await peer.call({ op: "issue_code", kind: "remote" })).code;
      const p2Accept = peer.call({ op: "pair_v2_accept" });
      const paired2 = await v2Client.pairV2({
        pairingUri: buildUri({ ...fields, code: code2, ep: [relay.wsUrl], rq: 4, seedB64 }),
        timeoutMs: 8000,
      });
      const hostP2 = await p2Accept;
      await peer.call({ op: "confirm", peer_id: hostP2.device_id, sas: hostP2.sas });
      const grant2 = (await peer.call({ op: "mint", peer_id: hostP2.device_id, caps: ["fs.read"] })).grant;

      const v2RelayUrl = relay.wsUrl.replace("/v1/relay", "/v2/relay");
      const deadV1 = `ws://127.0.0.1:${await deadPort()}/v1/relay`;
      await v2Client.setPeerRoutes(fields.id, [deadV1, v2RelayUrl, broker.endpoint]);
      await peer.call({ op: "serve_relay_v2", relay_url: v2RelayUrl, expected_host: "127.0.0.1" });
      const p2Conn = peer.call({ op: "accept_v2" });
      const sess2 = await v2Client.connectV2({
        targetHostId: fields.id,
        grantJson: JSON.stringify(grant2),
        timeoutMs: 8000,
      });
      await p2Conn;
      assert.equal(sess2.route.hint, v2RelayUrl);
      assert.equal(sess2.route.provider, "relay");
      await sess2.sendData("hello-v2-priority");
      assert.equal((await peer.call({ op: "recv", timeout_ms: 2000 })).data_utf8, "hello-v2-priority");
      await sess2.close(1000, "done");
      await peer.call({ op: "recv", timeout_ms: 2000 }).catch(() => {});
    } finally {
      v2Client.free();
    }
  } finally {
    client.free();
    host.close();
  }
});

test("pair, connect, and connectV2 send 0-RTT init_frame when fast_open=true and fall back when omitted", async () => {
  await ensureWasm();
  const host = await hostFixture("fast-open-host");
  const { v1RosterBytes, v2RosterBytes } = await (async () => {
    const { WasmRoster } = await import("../pkg/tendril_wasm.js");
    const r = new WasmRoster();
    try {
      r.insert_pinned_host(
        host.info.host_id,
        host.info.host_id,
        host.info.static_pub,
        host.info.signing_pub,
        0,
        null
      );
      const v1 = r.to_json_bytes();
      const doc = JSON.parse(r.to_json());
      const entry = doc.entries[host.info.host_id];
      entry.min_wire_version = 2;
      entry.v2_secrets = {
        reconnect_secret: b64url(Buffer.alloc(32, 0x11)),
        mailbox_secret: b64url(Buffer.alloc(32, 0x22)),
      };
      r.replace_from_json(JSON.stringify(doc));
      const v2 = r.to_json_bytes();
      return { v1RosterBytes: v1, v2RosterBytes: v2 };
    } finally {
      r.free();
    }
  })();

  const installSpyWs = (advertiseFastOpen) => {
    const records = [];
    const Original = globalThis.WebSocket;
    class SpyWebSocket extends EventTarget {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSING = 2;
      static CLOSED = 3;
      constructor(url) {
        super();
        this.url = url;
        this.readyState = SpyWebSocket.CONNECTING;
        this.binaryType = "arraybuffer";
        this.rec = { url, dial: null, postReadyBinary: [] };
        records.push(this.rec);
        setTimeout(() => {
          this.readyState = SpyWebSocket.OPEN;
          this.dispatchEvent(new Event("open"));
          const challenge = {
            op: "challenge",
            host: new URL(url).hostname,
            nonce: b64url(crypto.randomBytes(32)),
            max_frame: 65521,
          };
          if (url.includes("/v2/relay")) {
            challenge.epoch = Math.floor(Date.now() / 1000 / 3600);
          }
          if (advertiseFastOpen !== undefined) {
            challenge.fast_open = advertiseFastOpen;
          }
          this.#emitText(challenge);
        }, 0);
      }
      #emitText(obj) {
        const ev = new Event("message");
        ev.data = JSON.stringify(obj);
        this.dispatchEvent(ev);
      }
      send(data) {
        if (typeof data === "string") {
          const msg = JSON.parse(data);
          this.rec.dial = msg;
          setTimeout(() => {
            this.#emitText({ op: "ready", conn_id: msg.conn_id });
            if (advertiseFastOpen) {
              setTimeout(() => this.close(), 15);
            }
          }, 0);
        } else {
          this.rec.postReadyBinary.push(new Uint8Array(data));
          setTimeout(() => this.close(), 5);
        }
      }
      close() {
        if (this.readyState === SpyWebSocket.CLOSED) return;
        this.readyState = SpyWebSocket.CLOSED;
        setTimeout(() => this.dispatchEvent(new Event("close")), 0);
      }
    }
    globalThis.WebSocket = SpyWebSocket;
    return {
      records,
      restore: () => {
        globalThis.WebSocket = Original;
      },
    };
  };

  for (const fastOpen of [true, undefined]) {
    const spy = installSpyWs(fastOpen);
    const idMod = await import("../pkg/tendril_wasm.js");
    const cliId = idMod.WasmIdentity.generate("fast-open-cli");
    const idBytes = cliId.to_json_bytes();
    cliId.free();
    const v1Client = await TendrilWebClient.create({
      identityBytes: idBytes.slice(),
      rosterBytes: v1RosterBytes.slice(),
    });
    const v2Client = await TendrilWebClient.create({
      identityBytes: idBytes.slice(),
      rosterBytes: v2RosterBytes.slice(),
    });
    try {
      const code = "TND-ABCD-EFGH-JKLM";
      const relayV1 = "ws://127.0.0.1:49999/v1/relay";
      const relayV2 = "ws://127.0.0.1:49999/v2/relay";
      const uri = buildUri({
        k: host.info.static_pub,
        sh: host.info.signing_pub_hash,
        rp: host.info.relay_pub,
        id: host.info.host_id,
        code,
        ep: [relayV1],
        rq: 1,
        seedB64: host.seedB64,
      });

      await assert.rejects(() =>
        v1Client.pair({ pairingUri: uri, allowInsecureWs: true, timeoutMs: 2000 })
      );
      assert.equal(spy.records.length, 1, "pair did not dial");
      await assert.rejects(() =>
        v1Client.connect({
          relayUrl: relayV1,
          targetPub: host.info.relay_pub,
          targetHostId: host.info.host_id,
          allowInsecureWs: true,
          timeoutMs: 2000,
        })
      );
      assert.equal(spy.records.length, 2, "connect(v1) did not dial");
      await v2Client.setPeerRoutes(host.info.host_id, [relayV2]);
      await assert.rejects(() =>
        v2Client.connectV2({
          targetHostId: host.info.host_id,
          allowInsecureWs: true,
          timeoutMs: 2000,
        })
      );
      assert.equal(spy.records.length, 3, "connectV2 did not dial");
      for (const rec of spy.records) {
        if (fastOpen) {
          assert.equal(typeof rec.dial.init_frame, "string", `${rec.url} missing init_frame`);
          assert.ok(b64urlDecode(rec.dial.init_frame).length > 0);
          assert.equal(
            rec.postReadyBinary.length,
            0,
            `${rec.url} must not resend msg1 when fastOpenSent=true`
          );
        } else {
          assert.equal(rec.dial.init_frame, undefined, `${rec.url} must omit init_frame`);
          assert.equal(
            rec.postReadyBinary.length,
            1,
            `${rec.url} must fall back to binary msg1 after Ready`
          );
        }
      }
    } finally {
      v1Client.free();
      v2Client.free();
      spy.restore();
    }
  }
});

const CLI_BIN = path.join(path.resolve(WEB_ROOT, "..", ".."), "target", "debug", "tendril");
const cli = (stateDir, ...args) =>
  execFileSync(CLI_BIN, ["--state-dir", stateDir, ...args], { encoding: "utf8" }).trim();

/** Runs `tendril serve` on a relay and yields its JSON stdout events one by one. */
function serveHost(stateDir, relayUrl) {
  const child = spawn(
    CLI_BIN,
    [
      "--state-dir",
      stateDir,
      "serve",
      "--relay",
      relayUrl,
      "--relay-host",
      "127.0.0.1",
      "--issue-code",
      "remote",
    ],
    { stdio: ["ignore", "pipe", "inherit"] }
  );
  const lines = [];
  const waiters = [];
  let failure = null;
  const exited = new Promise((resolve) => {
    child.once("exit", resolve);
    child.once("error", (err) => {
      failure = err;
      for (const w of waiters.splice(0)) w.reject(err);
      resolve();
    });
  });
  readline.createInterface({ input: child.stdout }).on("line", (line) => {
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      return;
    }
    if (waiters.length > 0) waiters.shift().resolve(obj);
    else lines.push(obj);
  });
  return {
    next(timeoutMs = 15000) {
      if (lines.length > 0) return Promise.resolve(lines.shift());
      if (failure) return Promise.reject(failure);
      return new Promise((resolve, reject) => {
        const waiter = {
          resolve: (obj) => {
            clearTimeout(t);
            resolve(obj);
          },
          reject: (err) => {
            clearTimeout(t);
            reject(err);
          },
        };
        const t = setTimeout(() => {
          const i = waiters.indexOf(waiter);
          if (i >= 0) waiters.splice(i, 1);
          reject(new Error("timed out waiting for tendril serve"));
        }, timeoutMs);
        waiters.push(waiter);
      });
    },
    /** Kills the host and resolves once it has exited. */
    stop() {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      return exited;
    },
  };
}

test("live: a host that revoked the device ends a Wire v1 session with a refusal", async () => {
  await ensureWasm();
  const relay = await spawnRelay();
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-web-refusal-"));
  cli(stateDir, "init", "--host-id", "refusal-host");
  let host = serveHost(stateDir, relay.wsUrl);
  const client = await TendrilWebClient.create({ hostId: "refusal-client" });
  try {
    const listening = await host.next();
    assert.equal(listening.event, "listening");
    assert.ok(listening.pairing_uri, "serve printed no pairing URI");
    const [paired, hostSide] = await Promise.all([
      client.pair({ pairingUri: listening.pairing_uri, deviceName: "refusal-web", timeoutMs: 8000 }),
      host.next(),
    ]);
    assert.equal(hostSide.event, "paired");
    cli(stateDir, "confirm", paired.device_id, "--sas", paired.sas);
    const grant = cli(stateDir, "mint", paired.device_id, "--cap", "fs.read");
    const deviceId = hostSide.device_id ?? paired.device_id;

    // A host loads its roster when it starts, so revoke and restart it.
    await host.stop();
    cli(stateDir, "revoke", deviceId);
    host = serveHost(stateDir, relay.wsUrl);
    assert.equal((await host.next()).event, "listening");

    const session = await client.connect({
      targetHostId: "refusal-host",
      grantJson: grant,
      timeoutMs: 8000,
    });
    let closed = null;
    for (let i = 0; i < 20 && !closed; i += 1) {
      const ev = await session.pollEvent(500);
      if (ev.status === "event" && ev.event === "closed") closed = ev;
      if (ev.status === "eof") break;
    }
    assert.ok(closed, "no closed event");
    assert.equal(closed.code, 4001);
    assert.equal(closed.refusal, "revoked");
    await session.close(1000, "done");
  } finally {
    client.free();
    await host.stop();
    relay.child.kill();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("iroh://v2 hints skip pairing, derive v2 IDs on connectV2, and suppress same-origin /v1/relay", async () => {
  await ensureWasm();
  assert.throws(
    () => filterWebCompatibleEndpoints(["iroh://v2?relay=https://r.example/"], { p2p: true }),
    (err) => err.skipped?.[0]?.reason === "p2p_v2_not_authorized"
  );

  const stub = await stubIrohDials();
  const host = await hostFixture("uri-iroh-v2-host");
  const pairer = await TendrilWebClient.create({ hostId: "uri-iroh-v2-pairer" });
  try {
    await assert.rejects(
      () =>
        pairer.pair({
          endpoint: "iroh://v2?relay=https://r.example/",
          code: "TND-ABCD-EFGH-JKLM",
          timeoutMs: 1000,
        }),
      /iroh:\/\/v2 is not used for pairing/
    );

    const { WasmRoster } = await import("../pkg/tendril_wasm.js");
    const roster = new WasmRoster();
    try {
      roster.insert_pinned_host(
        host.info.host_id,
        host.info.host_id,
        host.info.static_pub,
        host.info.signing_pub,
        0,
        null
      );
      const raw = JSON.parse(roster.to_json());
      raw.entries[host.info.host_id].v2_secrets = {
        mailbox_secret: Buffer.alloc(32, 0x42).toString("base64url"),
        reconnect_secret: Buffer.alloc(32, 0x11).toString("base64url"),
      };
      raw.entries[host.info.host_id].min_wire_version = 2;
      raw.entries[host.info.host_id].routes = [
        { hint: "wss://mail.example.test/v1/relay", source: "signed" },
        { hint: "wss://mail.example.test/v2/relay", source: "signed" },
        { hint: "wss://other.example.test/v1/relay", source: "signed" },
        {
          hint: "iroh://5866666666666666666666666666666666666666666666666666666666666666",
          source: "signed",
        },
        { hint: "iroh://v2?relay=https://r.example/", source: "signed" },
      ];
      roster.replace_from_json(JSON.stringify(raw));

      const plan = JSON.parse(
        roster.session_candidates(host.info.host_id, JSON.stringify({ wire: 2, p2p: true }))
      );
      const keptHints = plan.candidates.map((c) => c.hint);
      assert.ok(keptHints.includes("iroh://v2?relay=https://r.example/"));
      assert.ok(keptHints.includes("wss://mail.example.test/v2/relay"));
      assert.ok(keptHints.includes("wss://other.example.test/v1/relay"));
      assert.ok(!keptHints.includes("wss://mail.example.test/v1/relay"));
      assert.ok(
        !keptHints.includes(
          "iroh://5866666666666666666666666666666666666666666666666666666666666666"
        )
      );

      const ids = JSON.parse(roster.derive_v2_p2p_ids_for_peer_json(host.info.host_id, 3599));
      assert.equal(ids.endpoint_ids.length, 2);

      const cli = await TendrilWebClient.create({ rosterJson: roster.to_json() });
      try {
        await assert.rejects(() =>
          cli.connect({
            endpoint: "iroh://v2",
            targetHostId: host.info.host_id,
            timeoutMs: 1000,
          })
        );
        await assert.rejects(() =>
          cli.connectV2({
            endpoint: "iroh://v2?relay=https://r.example/",
            targetHostId: host.info.host_id,
            timeoutMs: 1000,
          })
        );
        assert.equal(stub.calls.length, 1);
        assert.equal(stub.calls[0].v2, true);
        assert.equal(stub.calls[0].hint, false);
        assert.ok(Array.isArray(stub.calls[0].endpointIds) && stub.calls[0].endpointIds.length >= 1);
      } finally {
        cli.free();
      }
    } finally {
      roster.free();
    }
  } finally {
    stub.restore();
    pairer.free();
  }
});

/** A code of the right shape that is not `code`. */
const wrongCode = (code) => code.slice(0, -1) + (code.endsWith("A") ? "B" : "A");

test("live: a wrong code carries a stable code on both wires", async () => {
  await ensureWasm();
  const host = await liveHost("code-host");
  const { relay, peer, fields, seedB64 } = host;
  const client = await TendrilWebClient.create({ hostId: "code-client" });
  try {
    let accept = peer.call({ op: "pair" }).catch(() => null);
    await assert.rejects(
      () => client.pair({ relayUrl: `${relay.wsUrl}#${fields.rp}`, code: wrongCode(fields.code) }),
      (err) => err.code === "pairing_auth_failed"
    );
    await accept;
    // The peer runs one command at a time: issue the code before the accept.
    const code = (await peer.call({ op: "issue_code", kind: "remote" })).code;
    accept = peer.call({ op: "pair_v2_accept" }).catch(() => null);
    await assert.rejects(
      () =>
        client.pairV2({
          pairingUri: buildUri({
            ...fields,
            code: wrongCode(code),
            ep: [relay.wsUrl],
            rq: 3,
            seedB64,
          }),
          timeoutMs: 8000,
        }),
      (err) => err.code === "pairing_auth_failed"
    );
    await accept;
  } finally {
    client.free();
    host.close();
  }
});

/** Pairs `client` through a URI that pins the host. */
async function pairByUri({ relay, peer, fields, seedB64 }, client) {
  const peerPair = peer.call({ op: "pair" });
  const paired = await client.pair({
    pairingUri: buildUri({ ...fields, ep: [relay.wsUrl], rq: 3, seedB64 }),
  });
  return { paired, hostPair: await peerPair };
}

test("live: a confirm repeats with the same SAS after a URI pairing and a reopen", async () => {
  await ensureWasm();
  const host = await liveHost("repeat-host");
  const client = await TendrilWebClient.create({ hostId: "repeat-client" });
  let reopened = null;
  try {
    const { paired } = await pairByUri(host, client);
    const otherSas = paired.sas === "000000" ? "111111" : "000000";
    const mismatch = (err) => err.code === "pairing_sas_mismatch";
    await client.confirmPeer(paired.host_id, paired.sas);
    await assert.rejects(() => client.confirmPeer(paired.host_id, otherSas), mismatch);
    reopened = await TendrilWebClient.create({
      hostId: "repeat-client",
      identityBytes: client.exportIdentityBytes(),
      rosterBytes: client.exportRosterBytes(),
    });
    await reopened.confirmPeer(paired.host_id, paired.sas);
    await assert.rejects(() => reopened.confirmPeer(paired.host_id, otherSas), mismatch);
  } finally {
    reopened?.free();
    client.free();
    host.close();
  }
});

test("live: peers, session path and path checks", async () => {
  await ensureWasm();
  const host = await liveHost("peers-host");
  const { relay, peer, fields } = host;
  const client = await TendrilWebClient.create({ hostId: "peers-client" });
  let reopened = null;
  try {
    const { paired, hostPair } = await pairByUri(host, client);
    const [row] = client.peers();
    assert.deepEqual(Object.keys(row).sort(), [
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
    ]);
    assert.equal(row.peer_id, paired.host_id);
    assert.equal(row.direction, "host");
    assert.equal(row.state, "active");
    assert.equal(row.has_routes, true);
    assert.equal(row.unlinked_key_hint, false);
    assert.deepEqual(row.shared_signing_key_peers, []);
    reopened = await TendrilWebClient.create({
      hostId: "peers-client",
      identityBytes: client.exportIdentityBytes(),
      rosterBytes: client.exportRosterBytes(),
    });
    assert.deepEqual(reopened.peers(), client.peers());

    await peer.call({ op: "confirm", peer_id: hostPair.device_id, sas: hostPair.sas });
    const { grant } = await peer.call({
      op: "mint",
      peer_id: hostPair.device_id,
      caps: ["fs.read:/photos/*"],
    });
    const peerConnect = peer.call({ op: "connect" });
    const session = await client.connect({
      relayUrl: relay.wsUrl,
      targetPub: fields.rp,
      targetHostId: fields.id,
      grantJson: JSON.stringify(grant),
    });
    await peerConnect;
    assert.equal(session.path, "relay");
    assert.deepEqual(session.routeInfo, {
      provider: "relay",
      path_class: "remote",
      upgraded: false,
    });
    assert.equal(session.routeJson().includes("127.0.0.1"), false);
    assert.deepEqual(JSON.parse(session.routeJson()), session.routeInfo);
    assert.equal(session.authorizePath("fs.read", "/photos/a.jpg"), true);
    assert.equal(session.authorizePath("fs.read", "/photos/Summer%202026.jpg"), true);
    for (const [action, p] of [
      ["fs.write", "/photos/a.jpg"],
      ["fs.read", "/docs/a.jpg"],
      ["fs.read", "/photos/Summer 2026.jpg"],
      ["fs.read", "/photos/%2e%2e/secret"],
      ["fs.read", "/photos/%c3%a9.jpg"],
      ["fs.read", "/photos/..?x"],
      ["fs.read", "/photos/..#x"],
    ]) {
      assert.equal(session.authorizePath(action, p), false, `${action} ${p}`);
    }

    // The same strings are tested in every binding: the one form of path text.
    for (const [name, encoded] of [
      ["a&b (1)+\u00e9?#%'!~", "a%26b%20(1)%2B%C3%A9%3F%23%25'!~"],
      ["e\u0301", "e%CC%81"],
    ]) {
      assert.equal(encodeURIComponent(name), encoded);
      assert.equal(session.authorizePath("fs.read", `/photos/${encoded}`), true, encoded);
      assert.equal(decodeURIComponent(encoded), name);
    }
    assert.equal(session.authorizePath("fs.read", `/photos/${encodeURIComponent("*")}`), false);
    assert.equal(session.authorizePath("fs.read", "/photos/%2A"), false);
    await session.close(1000, "done");
  } finally {
    reopened?.free();
    client.free();
    host.close();
  }
});

test("live: a typed code pairs in any case and without hyphens", async () => {
  await ensureWasm();
  const host = await liveHost("typed-host");
  const { relay, peer, fields, seedB64 } = host;
  const clients = [];
  const create = async (hostId) => {
    const client = await TendrilWebClient.create({ hostId });
    clients.push(client);
    return client;
  };
  try {
    const typed = [(code) => code.toLowerCase(), (code) => code.replaceAll("-", "")];
    for (const [i, form] of typed.entries()) {
      for (const wire of [1, 2]) {
        const client = await create(`typed-client-${wire}-${i}`);
        const code = (await peer.call({ op: "issue_code", kind: "remote" })).code;
        const accept = peer.call({ op: wire === 1 ? "pair" : "pair_v2_accept" });
        const pairingUri = buildUri({ ...fields, code, ep: [relay.wsUrl], rq: 3, seedB64 });
        const options = { pairingUri, code: form(code), timeoutMs: 8000 };
        const paired = await (wire === 1 ? client.pair(options) : client.pairV2(options));
        await accept;
        // The signed route statement names the code as issued, not as typed.
        const sources = client.peerRoutes(paired.host_id).routes.map((r) => r.source);
        assert.deepEqual(sources, ["signed"], `wire ${wire} ${options.code}`);
      }
    }
  } finally {
    for (const client of clients) client.free();
    host.close();
  }
});

/** The pin of `host` as a caller would hold it, and a pin with another host's keys. */
async function callerPins(fields) {
  const { WasmIdentity } = await import("../pkg/tendril_wasm.js");
  const pin = { host_id: fields.id, static_pub_b64: fields.k, signing_pub_b64: fields.sh };
  const other = WasmIdentity.generate(fields.id);
  const info = JSON.parse(other.info_json());
  other.free();
  const otherKeys = {
    ...pin,
    static_pub_b64: info.static_pub,
    signing_pub_b64: info.signing_pub_hash,
  };
  return { pin, disagreeing: [otherKeys, { ...pin, host_id: "another-host" }] };
}

for (const [method, acceptOp] of [
  ["pair", "pair"],
  ["pairV2", "pair_v2_accept"],
]) {
  test(`live: ${method} refuses a caller pin that disagrees with the pairing URI`, async () => {
    await ensureWasm();
    const host = await liveHost("pin-host");
    const { relay, peer, fields } = host;
    const client = await TendrilWebClient.create({ hostId: "pin-client" });
    try {
      const { pin, disagreeing } = await callerPins(fields);
      const pairingUri = buildUri({ ...fields, ep: [relay.wsUrl] });
      const accept = peer.call({ op: acceptOp });
      for (const pinnedHost of [...disagreeing, JSON.stringify(disagreeing[0])]) {
        await assert.rejects(
          () => client[method]({ pairingUri, pinnedHost, timeoutMs: 8000 }),
          (err) => err.code === "invalid_pairing_uri" && err.committed === false
        );
      }
      assert.equal(client.getPeer(fields.id), null);
      // The refusals used no code: the same URI still pairs with the right pin.
      const paired = await client[method]({ pairingUri, pinnedHost: pin, timeoutMs: 8000 });
      await accept;
      assert.equal(paired.host_id, fields.id);
    } finally {
      client.free();
      host.close();
    }
  });

  test(`live: ${method} holds the host to the caller's host id when the URI names none`, async () => {
    await ensureWasm();
    const host = await liveHost("pin-host");
    const { relay, peer, fields } = host;
    const client = await TendrilWebClient.create({ hostId: "pin-client" });
    try {
      const { pin } = await callerPins(fields);
      const pairingUri = buildUri({ ...fields, id: null, ep: [relay.wsUrl] });
      peer.send({ op: acceptOp });
      await assert.rejects(
        () =>
          client[method]({
            pairingUri,
            pinnedHost: { ...pin, host_id: "another-host" },
            timeoutMs: 8000,
          }),
        (err) => err.code === "host_key_unverified" && err.committed === false
      );
      assert.equal((await peer.recv()).ok, false);
      const accept = peer.call({ op: acceptOp });
      const paired = await client[method]({
        pairingUri,
        pinnedHost: JSON.stringify(pin),
        timeoutMs: 8000,
      });
      await accept;
      assert.equal(paired.host_id, fields.id);
      assert.equal(paired.host_confirmed, true);
    } finally {
      client.free();
      host.close();
    }
  });

  for (const [form, encode] of [
    ["object", (pin) => pin],
    ["JSON string", (pin) => JSON.stringify(pin)],
  ]) {
    test(`live: ${method} takes the URI's rotation_seq for a ${form} pin without one`, async () => {
      await ensureWasm();
      const host = await liveHost("pin-host");
      const { relay, peer, fields } = host;
      const client = await TendrilWebClient.create({ hostId: "pin-client" });
      try {
        const { pin } = await callerPins(fields);
        const pairingUri = buildUri({ ...fields, seq: 1, ep: [relay.wsUrl] });
        const accept = peer.call({ op: acceptOp });
        for (const rotation_seq of [0, 2]) {
          await assert.rejects(
            () =>
              client[method]({
                pairingUri,
                pinnedHost: encode({ ...pin, rotation_seq }),
                timeoutMs: 8000,
              }),
            (err) => err.code === "invalid_pairing_uri" && err.committed === false
          );
        }
        const pinnedHost = encode(pin);
        const paired = await client[method]({ pairingUri, pinnedHost, timeoutMs: 8000 });
        await accept;
        assert.equal(paired.host_confirmed, true);
        assert.deepEqual(pinnedHost, encode((await callerPins(fields)).pin));
      } finally {
        client.free();
        host.close();
      }
    });
  }
}

test("pair and pairV2 refuse a pinnedHost that is not a pin, with zero dials", async () => {
  await ensureWasm();
  const host = await hostFixture();
  const counter = await upgradeCounter();
  const client = await TendrilWebClient.create({ hostId: "uri-bad-pin" });
  try {
    const pairingUri = buildUri({
      code: "TND-ABCD-EFGH-JKLM",
      k: host.info.static_pub,
      sh: host.info.signing_pub_hash,
      rp: host.info.relay_pub,
      ep: [counter.url],
    });
    const notPins = [() => {}, Symbol("pin"), 1, true, [], "null", "7", "[]", '"pin"', "{", " "];
    for (const method of ["pairV2", "pair"]) {
      for (const pinnedHost of notPins) {
        await assert.rejects(
          () => client[method]({ pairingUri, pinnedHost, timeoutMs: 300 }),
          (err) => err instanceof TypeError && /pinnedHost must be a pin object/.test(err.message),
          `${method} with ${String(pinnedHost)}`
        );
      }
    }
    assert.equal(counter.count(), 0);
  } finally {
    client.free();
    await counter.close();
  }
});

test("live: pair without a pairing URI checks the caller pin", async () => {
  await ensureWasm();
  const host = await liveHost("pin-host");
  const { relay, peer, fields } = host;
  const client = await TendrilWebClient.create({ hostId: "pin-client" });
  try {
    const { pin, disagreeing } = await callerPins(fields);
    const dial = { relayUrl: relay.wsUrl, targetPub: fields.rp, code: fields.code };
    peer.send({ op: "pair" });
    await assert.rejects(
      () => client.pair({ ...dial, pinnedHost: disagreeing[0], timeoutMs: 8000 }),
      (err) => err.code === "host_key_unverified" && err.committed === false
    );
    assert.equal(client.getPeer(fields.id), null);
    assert.equal((await peer.recv()).ok, false);
    await assert.rejects(
      () => client.pair({ ...dial, pinnedHost: { host_id: fields.id } }),
      /pinnedHost needs static_pub_b64 and signing_pub_b64/
    );
    const accept = peer.call({ op: "pair" });
    const paired = await client.pair({ ...dial, pinnedHost: pin, timeoutMs: 8000 });
    await accept;
    assert.equal(paired.host_confirmed, true);
  } finally {
    client.free();
    host.close();
  }
});

test("live: peers flags entries sharing a signing key with a different static key", async () => {
  await ensureWasm();
  const hosts = await Promise.all([
    liveHost("hint-host-a"),
    liveHost("hint-host-b"),
    liveHost("hint-host-c"),
  ]);
  const client = await TendrilWebClient.create({ hostId: "hint-client" });
  let reopened = null;
  try {
    for (const host of hosts) {
      await pairByUri(host, client);
    }
    const doc = JSON.parse(client.exportRosterJson());
    doc.entries["hint-host-b"].signing_pub = doc.entries["hint-host-a"].signing_pub;
    reopened = await TendrilWebClient.create({
      hostId: "hint-client",
      identityBytes: client.exportIdentityBytes(),
      rosterBytes: new TextEncoder().encode(JSON.stringify(doc)),
    });
    const byId = Object.fromEntries(reopened.peers().map((p) => [p.peer_id, p]));
    assert.equal(byId["hint-host-a"].direction, "host");
    assert.equal(byId["hint-host-a"].unlinked_key_hint, true);
    assert.deepEqual(byId["hint-host-a"].shared_signing_key_peers, ["hint-host-b"]);
    assert.equal(byId["hint-host-b"].unlinked_key_hint, true);
    assert.deepEqual(byId["hint-host-b"].shared_signing_key_peers, ["hint-host-a"]);
    assert.equal(byId["hint-host-c"].unlinked_key_hint, false);
    assert.deepEqual(byId["hint-host-c"].shared_signing_key_peers, []);
  } finally {
    reopened?.free();
    client.free();
    for (const host of hosts) {
      host.close();
    }
  }
});
