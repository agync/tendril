import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

import { TendrilRelayCore } from "../src/relay_core.js";
import { initWasm } from "../src/wasm.js";

initWasm(readFileSync(new URL("../pkg/tendril_wasm_bg.wasm", import.meta.url)));

export function b64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function unb64url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(padded, "base64");
}

export function genEd25519Identity() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPub = new Uint8Array(spki.subarray(spki.length - 32));
  return { rawPub, pubB64: b64url(rawPub), privateKey };
}

export function signEd25519(privateKey, bytes) {
  return b64url(cryptoSign(null, Buffer.from(bytes), privateKey));
}

export function signV1Register(id, host, nonceB64) {
  const msg = Buffer.concat([
    Buffer.from("tendril-relay-reg-v1\0"),
    Buffer.from(host, "utf8"),
    unb64url(nonceB64),
  ]);
  return signEd25519(id.privateKey, msg);
}

export function signV1Accept(id, host, nonceB64, connIdB64) {
  const msg = Buffer.concat([
    Buffer.from("tendril-relay-accept-v1\0"),
    Buffer.from(host, "utf8"),
    unb64url(nonceB64),
    unb64url(connIdB64),
  ]);
  return signEd25519(id.privateKey, msg);
}

export function signV2Register(id, host, nonceB64, epoch) {
  const epBuf = Buffer.alloc(8);
  epBuf.writeBigUInt64BE(BigInt(epoch));
  const msg = Buffer.concat([
    Buffer.from("tendril-relay-reg-v2\0"),
    Buffer.from(host, "utf8"),
    unb64url(nonceB64),
    epBuf,
  ]);
  return signEd25519(id.privateKey, msg);
}

export function signV2Accept(id, host, nonceB64, connIdB64, epoch) {
  const epBuf = Buffer.alloc(8);
  epBuf.writeBigUInt64BE(BigInt(epoch));
  const msg = Buffer.concat([
    Buffer.from("tendril-relay-accept-v2\0"),
    Buffer.from(host, "utf8"),
    unb64url(nonceB64),
    unb64url(connIdB64),
    epBuf,
  ]);
  return signEd25519(id.privateKey, msg);
}

export function computeHmacAuth(secretStr, op, host, nonceB64, targetBytes) {
  const mac = createHmac("sha256", Buffer.from(secretStr, "utf8"))
    .update(Buffer.from("tendril-relay-auth-v1\0"))
    .update(Buffer.from(op, "utf8"))
    .update(Buffer.from("\0"))
    .update(Buffer.from(host, "utf8"))
    .update(unb64url(nonceB64))
    .update(Buffer.from(targetBytes))
    .digest();
  return { kind: "hmac", mac: b64url(mac) };
}

export function canonicalTicketJson(unsigned) {
  return JSON.stringify({
    issuer_pub: unsigned.issuer_pub,
    not_after: unsigned.not_after,
    not_before: unsigned.not_before,
    relay_host: unsigned.relay_host,
    role: unsigned.role,
    target_pub: unsigned.target_pub,
    v: unsigned.v,
  });
}

export function mintTicket(issuer, relayHost, role, targetPubOrWild, notBefore, notAfter) {
  const unsigned = {
    v: 1,
    issuer_pub: issuer.pubB64,
    relay_host: relayHost,
    role,
    target_pub: targetPubOrWild,
    not_before: notBefore,
    not_after: notAfter,
  };
  const payload = Buffer.concat([
    Buffer.from("tendril-relay-ticket-v1\0"),
    Buffer.from(canonicalTicketJson(unsigned), "utf8"),
  ]);
  return {
    kind: "ticket",
    ticket: {
      ...unsigned,
      sig: signEd25519(issuer.privateKey, payload),
    },
  };
}

export class MockSocket {
  constructor(peer = null) {
    this.peer = peer;
    this.sent = [];
    this.closed = null;
    this.accepted = false;
    this._attachmentJson = null;
  }

  accept() {
    this.accepted = true;
  }

  send(data) {
    if (this.closed !== null) {
      throw new Error("socket closed");
    }
    const copy = typeof data === "string" ? data : new Uint8Array(data);
    this.peer.sent.push(copy);
  }

  close(code = 1000, reason = "") {
    if (this.closed === null) {
      this.closed = { code, reason };
    }
    if (this.peer && this.peer.closed === null) {
      this.peer.closed = { code, reason };
    }
  }

  serializeAttachment(value) {
    if (value === null || value === undefined) {
      this._attachmentJson = null;
      return;
    }
    const encoded = JSON.stringify(value);
    assert.ok(
      Buffer.byteLength(encoded, "utf8") <= 16_384,
      `attachment exceeded 16 KiB limit: ${encoded.length}`,
    );
    this._attachmentJson = encoded;
  }

  deserializeAttachment() {
    return this._attachmentJson === null ? null : JSON.parse(this._attachmentJson);
  }

  drainJson() {
    const out = [];
    while (this.sent.length > 0 && typeof this.sent[0] === "string") {
      out.push(JSON.parse(this.sent.shift()));
    }
    return out;
  }

  drainAll() {
    return this.sent.splice(0, this.sent.length);
  }
}

export function createHibernatingHarness(env = {}, initialNowMs = 1_760_000_000_000) {
  const db = new DatabaseSync(":memory:");
  let nowMs = initialNowMs;
  const acceptedSockets = new Set();
  let alarmMs = null;

  const ctx = {
    storage: {
      sql: {
        exec(query, ...params) {
          const bound = params.map((p) => (p instanceof ArrayBuffer ? new Uint8Array(p) : p));
          const stmt = db.prepare(query);
          if (/^\s*select\b/i.test(query)) {
            return stmt.all(...bound);
          }
          stmt.run(...bound);
          return [];
        },
      },
      async setAlarm(ms) {
        alarmMs = ms;
      },
      async deleteAlarm() {
        alarmMs = null;
      },
    },
    async blockConcurrencyWhile(fn) {
      return await fn();
    },
    acceptWebSocket(ws) {
      ws.accepted = true;
      acceptedSockets.add(ws);
    },
    getWebSockets() {
      return Array.from(acceptedSockets).filter((ws) => ws.closed === null);
    },
  };

  function makeCore() {
    return new TendrilRelayCore(ctx, env, {
      now: () => nowMs,
      newWebSocketPair: () => {
        const client = new MockSocket();
        const server = new MockSocket(client);
        client.peer = server;
        return [client, server];
      },
      makeUpgradeResponse: (client) => ({ status: 101, webSocket: client }),
    });
  }

  let core = makeCore();

  return {
    db,
    get core() {
      return core;
    },
    get alarmMs() {
      return alarmMs;
    },
    setNow(ms) {
      nowMs = ms;
    },
    advanceMs(delta) {
      nowMs += delta;
    },
    async evictAndRecreate() {
      core = makeCore();
      await core.ready;
      return core;
    },
    async connect(path = "/v1/relay", { host = "relay.example", ip = "v4:198.51.100.1" } = {}) {
      const req = new Request(`https://${host}${path}`, {
        headers: {
          upgrade: "websocket",
          "x-tendril-canonical-host": host,
          "x-tendril-client-ip": ip,
        },
      });
      const res = await core.fetch(req);
      assert.equal(res.status, 101);
      const client = res.webSocket;
      const server = client.peer;
      const messages = client.drainJson();
      return {
        client,
        server,
        challenge: messages[0],
        async sendJson(obj) {
          await core.webSocketMessage(server, JSON.stringify(obj));
        },
        async sendRaw(msg) {
          await core.webSocketMessage(server, msg);
        },
        async disconnect() {
          server.close(1000, "client disconnect");
          await core.webSocketClose(server, 1000, "client disconnect", true);
        },
      };
    },
    async triggerAlarm() {
      await core.alarm();
    },
  };
}
