import {
  canonicalRelayHost,
  decodeB64UrlExact,
  decodeRelayInitFrameB64,
  getProtocolConstants,
  v2EpochForUnix,
  v2EpochWithinSkew,
  validateEd25519PubB64,
  validateRelayAuthSecretBytes,
  validateRelayTicketSchemaJson,
  verifyDelegatedMeetingTicketJson,
  verifyRelayAcceptV1,
  verifyRelayAuthHmacB64,
  verifyRelayRegisterV1,
  verifyRelayTicketJson,
  verifyV2RelayAcceptB64,
  verifyV2RelayRegisterB64,
} from "./wasm.js";

const DEFAULT_MAX_CONNECTIONS = 4096;
const DEFAULT_MAX_CONNS_PER_IP = 64;
const DEFAULT_MAX_MAILBOXES = 1024;
const DEFAULT_MAX_PENDING_PER_MAILBOX = 8;
const DEFAULT_MAX_ACTIVE_PER_MAILBOX = 64;
const DEFAULT_CONTROL_MAX_BYTES = 131_072;
const DEFAULT_ACCEPT_TIMEOUT_MS = 15_000;
const DEFAULT_IDLE_TIMEOUT_MS = 300_000;
// Workers cannot hold a sender back, so what queues for slow readers is bounded instead, in the
// 128 MB isolate that every mailbox shares. Closing a stream keeps its queue, hence two bounds.
// Above this much for open streams, the reader furthest behind is closed.
const MAX_OPEN_BACKLOG_BYTES = 48 * 1024 * 1024;
// Above this much counting closed streams too, any reader still behind is closed as it receives.
const MAX_BACKLOG_BYTES = 64 * 1024 * 1024;
// A reader no further behind than four frames is keeping up: not counted and never cut.
const KEEPING_UP_BACKLOG_BYTES = 256 * 1024;
// A connection that was reset or lost reports `1006`, not clean. Its queue is gone although
// `bufferedAmount` still shows it, so it stops counting soon.
const DROPPED_BACKLOG_MS = 30_000;
const ACTIVITY_PERSIST_INTERVAL_MS = 15_000;
// Ticket clock skew tolerance from spec/relay-v1.md Section 2.5.
const RELAY_TICKET_CLOCK_SKEW_SECS = 30;
// Delegated meeting tickets, spec/relay-v1.md Section 2.5.1.
const DEFAULT_MAX_MEETING_TTL_SECS = 1_200;
// A valid meeting ticket spans up to 900 + 2 * 120 seconds, so a lower cap refuses real hosts.
const MIN_MAX_MEETING_TTL_SECS = 1_140;
const MAX_MEETING_TTL_SECS = 86_400;
const DEFAULT_MEETING_ISSUER_LIVE_QUOTA = 12;
const DEFAULT_MEETING_ISSUER_WINDOW_ADMITS = 16;
const MEETING_ISSUER_WINDOW_MS = 900_000;
const MEETING_STREAM_MAX_MS = 60_000;
// A claimed stream keeps sending for up to MEETING_STREAM_MAX_MS, so its claim stays in the
// window that long past the admission window.
const MEETING_STREAM_WINDOW_MS = MEETING_ISSUER_WINDOW_MS + MEETING_STREAM_MAX_MS;
const MEETING_STREAM_MAX_BYTES = 262_144;
// Bytes between persisted `meeting.bytes` writes; hydrate charges the whole step again.
const MEETING_BYTES_PERSIST_STEP = 16_384;
const MAX_RELAY_SHARDS = 256;

const textEncoder = new TextEncoder();

const HRW_PREFIX_BYTES = textEncoder.encode("tendril-relay-hrw-v1\0");

/** Fixed NUL-terminated HRW domain separators matching ADR 0009 Section 1 and `cluster.rs`. */
export const HRW_DOMAINS = Object.freeze({
  MAILBOX_V1: "mailbox-v1\0",
  MAILBOX_V2: "mailbox-v2\0",
  CONN_V1: "conn-v1\0",
  CONN_V2: "conn-v2\0",
  ISSUER_V1: "issuer-v1\0",
});

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Synchronous FIPS 180-4 SHA-256 returning the big-endian top 128 bits as a BigInt. */
function sha256Prefix128(msg) {
  const bitLen = msg.length * 8;
  const padLen = (msg.length + 9 + 63) & ~63;
  const padded = new Uint8Array(padLen);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 =
        ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 =
        ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return (
    (BigInt(h0 >>> 0) << 96n) |
    (BigInt(h1 >>> 0) << 64n) |
    (BigInt(h2 >>> 0) << 32n) |
    BigInt(h3 >>> 0)
  );
}

function hexToBytesLocal(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function mailboxDomain(isV2OrNs) {
  return isV2OrNs === true || isV2OrNs === "v2"
    ? HRW_DOMAINS.MAILBOX_V2
    : HRW_DOMAINS.MAILBOX_V1;
}

function connDomain(isV2OrNs) {
  return isV2OrNs === true || isV2OrNs === "v2"
    ? HRW_DOMAINS.CONN_V2
    : HRW_DOMAINS.CONN_V1;
}

/**
 * Selects the owning Durable Object shard via ADR 0009 HRW rendezvous hashing:
 * `uint128_be(SHA-256("tendril-relay-hrw-v1\0" || domain || node_id || "\0" || key)[0..16])`
 * over `node_id = "shard-0" .. "shard-(shardCount - 1)"`, tie-broken by ascending UTF-8 bytes.
 */
export function ownerShard(bytes, shardCount, domain = HRW_DOMAINS.MAILBOX_V1) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new Error("ownerShard requires a non-empty Uint8Array");
  }
  if (!Number.isInteger(shardCount) || shardCount < 1 || shardCount > MAX_RELAY_SHARDS) {
    throw new Error(`ownerShard shardCount must be 1..=${MAX_RELAY_SHARDS}`);
  }
  if (shardCount === 1) {
    return 0;
  }
  const domBytes = textEncoder.encode(domain);
  let bestIdx = 0;
  let bestId = "";
  let bestScore = -1n;
  for (let i = 0; i < shardCount; i += 1) {
    const nodeId = `shard-${i}`;
    const idBytes = textEncoder.encode(nodeId);
    const input = new Uint8Array(
      HRW_PREFIX_BYTES.length + domBytes.length + idBytes.length + 1 + bytes.length,
    );
    let pos = 0;
    input.set(HRW_PREFIX_BYTES, pos);
    pos += HRW_PREFIX_BYTES.length;
    input.set(domBytes, pos);
    pos += domBytes.length;
    input.set(idBytes, pos);
    pos += idBytes.length;
    input[pos] = 0;
    pos += 1;
    input.set(bytes, pos);
    const score = sha256Prefix128(input);
    if (score > bestScore || (score === bestScore && nodeId < bestId)) {
      bestScore = score;
      bestId = nodeId;
      bestIdx = i;
    }
  }
  return bestIdx;
}

function ownerShardFromHex(hex, shardCount, domain = HRW_DOMAINS.MAILBOX_V1) {
  return ownerShard(hexToBytesLocal(hex), shardCount, domain);
}

function nsOf(isV2) {
  return isV2 ? "v2" : "v1";
}

function parseShardIndexHeader(raw, shardCount) {
  if (raw === null || raw === undefined) {
    return null;
  }
  const s = String(raw).trim();
  if (!/^(?:0|[1-9]\d*)$/.test(s)) {
    return null;
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < 0 || n >= shardCount) {
    return null;
  }
  return n;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToB64Url(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function constantTimeEqual32(a, b) {
  if (a.length !== 32 || b.length !== 32) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < 32; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function earliestMs(a, b) {
  if (typeof a !== "number") {
    return typeof b === "number" ? b : null;
  }
  return typeof b === "number" ? Math.min(a, b) : a;
}

function isPlainObject(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function parsePositiveIntEnv(raw, fallback) {
  if (raw === undefined || raw === null) {
    return fallback;
  }
  const s = String(raw).trim();
  if (!s) {
    return fallback;
  }
  if (!/^[1-9]\d*$/.test(s)) {
    throw new Error(`invalid positive integer config value: ${s}`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`out-of-range positive integer config value: ${s}`);
  }
  return n;
}

function parseCsvList(raw) {
  if (raw === undefined || raw === null) {
    return [];
  }
  return String(raw)
    .split(/[,\s]+/)
    .map((part) => part.trim())
    .filter(Boolean);
}

/** An admission setting left unset is off; one that is set but blank is a mistake. */
function refuseBlank(env, name) {
  const raw = env[name];
  if (raw !== undefined && raw !== null && /^[,\s]*$/.test(String(raw))) {
    throw new Error(`${name} is set but empty; give it a value or unset it`);
  }
}

function parseMeetingFlag(raw) {
  if (raw === undefined || raw === null) {
    return false;
  }
  const s = String(raw).trim().toLowerCase();
  if (s === "") {
    throw new Error(
      "TENDRIL_RELAY_DELEGATED_MEETING_TICKETS is set but empty; use true, 1, false or 0, or unset it",
    );
  }
  if (s === "false" || s === "0") {
    return false;
  }
  if (s === "true" || s === "1") {
    return true;
  }
  throw new Error(`invalid TENDRIL_RELAY_DELEGATED_MEETING_TICKETS: ${s}`);
}

/** Validates the delegated meeting ticket settings; returns null when the feature is off. */
function parseMeetingConfig(env, allowMailboxStrs, allowedKeys, issuerKeys) {
  const tuning = [
    "TENDRIL_RELAY_MAX_MEETING_TTL",
    "TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA",
    "TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS",
  ];
  if (!parseMeetingFlag(env.TENDRIL_RELAY_DELEGATED_MEETING_TICKETS)) {
    for (const name of tuning) {
      const raw = env[name];
      if (raw !== undefined && raw !== null && String(raw).trim() !== "") {
        throw new Error(`${name} requires TENDRIL_RELAY_DELEGATED_MEETING_TICKETS`);
      }
    }
    return null;
  }
  if (allowMailboxStrs.length === 0) {
    throw new Error("delegated meeting tickets need a mailbox allowlist");
  }
  const issuers = new Set(issuerKeys.map((key) => bytesToHex(key)));
  allowedKeys.forEach((key, i) => {
    if (issuers.has(bytesToHex(key))) {
      throw new Error(`key ${allowMailboxStrs[i]} is both allowlisted and a trusted issuer`);
    }
  });
  const maxTtlSecs = parsePositiveIntEnv(
    env.TENDRIL_RELAY_MAX_MEETING_TTL,
    DEFAULT_MAX_MEETING_TTL_SECS,
  );
  if (maxTtlSecs < MIN_MAX_MEETING_TTL_SECS || maxTtlSecs > MAX_MEETING_TTL_SECS) {
    throw new Error(
      `TENDRIL_RELAY_MAX_MEETING_TTL must be within ${MIN_MAX_MEETING_TTL_SECS}..=${MAX_MEETING_TTL_SECS}`,
    );
  }
  const configured = env.TENDRIL_RELAY_HOST;
  if (configured !== undefined && configured !== null && String(configured).trim() !== "") {
    canonicalRelayHost(String(configured).trim());
  }
  return {
    maxTtlSecs,
    issuerLiveQuota: parsePositiveIntEnv(
      env.TENDRIL_RELAY_MEETING_ISSUER_LIVE_QUOTA,
      DEFAULT_MEETING_ISSUER_LIVE_QUOTA,
    ),
    issuerWindowAdmits: parsePositiveIntEnv(
      env.TENDRIL_RELAY_MEETING_ISSUER_WINDOW_ADMITS,
      DEFAULT_MEETING_ISSUER_WINDOW_ADMITS,
    ),
  };
}

/** Parses and validates Worker/DO environment configuration using `tendril-core` WASM rules. */
export function parseRelayConfig(env = {}) {
  refuseBlank(env, "TENDRIL_RELAY_AUTH_SECRET");
  refuseBlank(env, "TENDRIL_RELAY_ISSUER_PUBS");
  refuseBlank(env, "TENDRIL_RELAY_ALLOW_MAILBOXES");
  refuseBlank(env, "TENDRIL_RELAY_SHARDS");

  const shardCount = parsePositiveIntEnv(env.TENDRIL_RELAY_SHARDS, 1);
  if (shardCount > MAX_RELAY_SHARDS) {
    throw new Error(`TENDRIL_RELAY_SHARDS must be within 1..=${MAX_RELAY_SHARDS}`);
  }

  const secretRaw = env.TENDRIL_RELAY_AUTH_SECRET;
  let authSecretBytes = null;
  if (secretRaw !== undefined && secretRaw !== null) {
    authSecretBytes = textEncoder.encode(String(secretRaw));
    validateRelayAuthSecretBytes(authSecretBytes);
  }

  const issuerStrs = parseCsvList(env.TENDRIL_RELAY_ISSUER_PUBS);
  const issuerKeys = issuerStrs.map((key) => validateEd25519PubB64(key));

  const allowMailboxStrs = parseCsvList(env.TENDRIL_RELAY_ALLOW_MAILBOXES);
  const allowedMailboxes = allowMailboxStrs.map((key) => validateEd25519PubB64(key));

  const hasTier2Or3 = authSecretBytes !== null || issuerStrs.length > 0;
  const requiresRegister = allowedMailboxes.length > 0 || hasTier2Or3;
  const meeting = parseMeetingConfig(env, allowMailboxStrs, allowedMailboxes, issuerKeys);

  const scopeRaw = env.TENDRIL_RELAY_AUTH_SCOPE;
  const hasExplicitScope =
    scopeRaw !== undefined && scopeRaw !== null && String(scopeRaw).trim() !== "";
  const defaultScope = requiresRegister && !hasTier2Or3 ? "register-only" : "all";
  const scopeStr = hasExplicitScope ? String(scopeRaw).trim() : defaultScope;
  if (scopeStr !== "all" && scopeStr !== "register-only") {
    throw new Error(`invalid TENDRIL_RELAY_AUTH_SCOPE: ${scopeStr}`);
  }
  if (hasExplicitScope && scopeStr === "all" && requiresRegister && !hasTier2Or3) {
    throw new Error(
      "TENDRIL_RELAY_AUTH_SCOPE=all requires TENDRIL_RELAY_AUTH_SECRET or TENDRIL_RELAY_ISSUER_PUBS",
    );
  }
  if (hasExplicitScope && !requiresRegister) {
    throw new Error(
      "TENDRIL_RELAY_AUTH_SCOPE requires TENDRIL_RELAY_AUTH_SECRET, TENDRIL_RELAY_ISSUER_PUBS, or TENDRIL_RELAY_ALLOW_MAILBOXES",
    );
  }
  const requiresDial = hasTier2Or3 && scopeStr === "all";

  return {
    authSecretBytes,
    trustedIssuersJson: issuerStrs.length > 0 ? JSON.stringify(issuerStrs) : null,
    allowedMailboxes,
    allowedMailboxesJson: JSON.stringify(allowMailboxStrs),
    meeting,
    authScope: scopeStr,
    requiresRegister,
    requiresDial,
    authRequired: !requiresRegister ? null : requiresDial ? ["register", "dial"] : ["register"],
    maxConnections: parsePositiveIntEnv(env.TENDRIL_RELAY_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS),
    maxConnsPerIp: parsePositiveIntEnv(env.TENDRIL_RELAY_MAX_CONNS_PER_IP, DEFAULT_MAX_CONNS_PER_IP),
    maxMailboxes: parsePositiveIntEnv(env.TENDRIL_RELAY_MAX_MAILBOXES, DEFAULT_MAX_MAILBOXES),
    maxPendingPerMailbox: parsePositiveIntEnv(
      env.TENDRIL_RELAY_MAX_PENDING_PER_MAILBOX,
      DEFAULT_MAX_PENDING_PER_MAILBOX,
    ),
    maxActivePerMailbox: parsePositiveIntEnv(
      env.TENDRIL_RELAY_MAX_ACTIVE_PER_MAILBOX,
      DEFAULT_MAX_ACTIVE_PER_MAILBOX,
    ),
    controlMaxBytes: DEFAULT_CONTROL_MAX_BYTES,
    acceptTimeoutMs: DEFAULT_ACCEPT_TIMEOUT_MS,
    idleTimeoutMs: DEFAULT_IDLE_TIMEOUT_MS,
    shardCount,
  };
}

/** Normalizes `CF-Connecting-IP` (IPv4 exact, IPv6 `/64` prefix) for per-IP limits. */
export function normalizeClientIp(rawIp) {
  if (!rawIp || typeof rawIp !== "string") {
    return "local";
  }
  const s = rawIp.trim();
  if (!s) {
    return "local";
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const octets = s.split(".").map(Number);
    if (octets.every((n) => n >= 0 && n <= 255)) {
      return `v4:${octets.join(".")}`;
    }
  }
  const noZone = s.split("%")[0];
  if (noZone.includes(":")) {
    const halves = noZone.split("::");
    if (halves.length <= 2) {
      const left = halves[0] ? halves[0].split(":") : [];
      const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
      const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
      if (missing >= 0 && (halves.length === 2 || left.length === 8)) {
        const groups = [...left, ...Array(missing).fill("0"), ...right];
        if (groups.length === 8 && groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) {
          const prefix = groups
            .slice(0, 4)
            .map((g) => g.toLowerCase().padStart(4, "0"))
            .join(":");
          return `v6:${prefix}`;
        }
      }
    }
  }
  return "local";
}

function resolvePublicHost(request, env) {
  const configured = env?.TENDRIL_RELAY_HOST;
  if (configured !== undefined && configured !== null && String(configured).trim() !== "") {
    return { ok: true, host: canonicalRelayHost(String(configured).trim()) };
  }
  try {
    const url = new URL(request.url);
    return { ok: true, host: canonicalRelayHost(url.hostname), status: 200 };
  } catch (err) {
    return { ok: false, error: err, status: 400 };
  }
}

/** Creates the Worker `fetch` handler routing `/healthz`, `/v1/relay`, and `/v2/relay`. */
export function createRelayHandler() {
  return {
    async fetch(request, env) {
      const constants = getProtocolConstants();
      const url = new URL(request.url);
      const upgrade = request.headers.get("upgrade");
      const wsKey = request.headers.get("sec-websocket-key");

      if (url.pathname === constants.health_path) {
        if (upgrade !== null || wsKey !== null) {
          return new Response("Not Found", { status: 404 });
        }
        if (request.method === "GET") {
          return new Response("ok", {
            status: 200,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "cache-control": "no-store",
            },
          });
        }
        if (request.method === "HEAD") {
          return new Response(null, {
            status: 200,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "cache-control": "no-store",
            },
          });
        }
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { allow: "GET, HEAD" },
        });
      }

      if (url.pathname.startsWith("/internal/")) {
        return new Response("Not Found", { status: 404 });
      }

      if (url.pathname !== constants.relay_path && url.pathname !== constants.relay_v2_path) {
        return new Response("Not Found", { status: 404 });
      }

      if (request.method !== "GET" || !upgrade || upgrade.toLowerCase() !== "websocket") {
        return new Response("Upgrade Required", {
          status: 426,
          headers: { upgrade: "websocket" },
        });
      }

      let canonicalHost;
      const configured = env?.TENDRIL_RELAY_HOST;
      if (configured !== undefined && configured !== null && String(configured).trim() !== "") {
        try {
          canonicalHost = canonicalRelayHost(String(configured).trim());
        } catch {
          return new Response("Invalid relay host configuration", { status: 500 });
        }
      } else {
        const resolved = resolvePublicHost(request, env);
        if (!resolved.ok) {
          return new Response("Invalid host", { status: 400 });
        }
        canonicalHost = resolved.host;
      }

      let config;
      try {
        config = parseRelayConfig(env);
      } catch (err) {
        console.error(`relay configuration refused: ${err?.message ?? err}`);
        return new Response("Invalid relay configuration", { status: 500 });
      }

      const clientIp = normalizeClientIp(request.headers.get("cf-connecting-ip"));
      const headers = new Headers(request.headers);
      for (const key of Array.from(headers.keys())) {
        if (key.toLowerCase().startsWith("x-tendril-")) {
          headers.delete(key);
        }
      }
      headers.set("x-tendril-canonical-host", canonicalHost);
      headers.set("x-tendril-client-ip", clientIp);

      let targetName = "global";
      if (config.shardCount > 1) {
        const rand = new Uint32Array(1);
        crypto.getRandomValues(rand);
        const shardIdx = rand[0] % config.shardCount;
        headers.set("x-tendril-shard-index", String(shardIdx));
        headers.set("x-tendril-shard-count", String(config.shardCount));
        targetName = `shard-${shardIdx}`;
      }

      const forwarded = new Request(url.toString(), {
        method: request.method,
        headers,
      });
      const stub = env.RELAY.get(env.RELAY.idFromName(targetName));
      return stub.fetch(forwarded);
    },
  };
}

function toUint8Array(message) {
  if (typeof message === "string") {
    return null;
  }
  if (message instanceof Uint8Array) {
    return message;
  }
  if (message instanceof ArrayBuffer) {
    return new Uint8Array(message);
  }
  if (ArrayBuffer.isView(message)) {
    return new Uint8Array(message.buffer, message.byteOffset, message.byteLength);
  }
  return null;
}

function normalizeSqlBlob(raw) {
  if (raw === null || raw === undefined) {
    return null;
  }
  if (raw instanceof Uint8Array) {
    return raw;
  }
  if (raw instanceof ArrayBuffer) {
    return new Uint8Array(raw);
  }
  if (ArrayBuffer.isView(raw)) {
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  return new Uint8Array(raw);
}

function parseStrictAuthProof(raw) {
  if (raw === undefined || raw === null) {
    return { ok: true, auth: null };
  }
  if (!isPlainObject(raw)) {
    return { ok: false };
  }
  const keys = Object.keys(raw);
  if (raw.kind === "hmac") {
    if (keys.length !== 2 || typeof raw.mac !== "string") {
      return { ok: false };
    }
    return { ok: true, auth: { kind: "hmac", mac: raw.mac } };
  }
  if (raw.kind === "ticket") {
    if (keys.length !== 2 || !isPlainObject(raw.ticket)) {
      return { ok: false };
    }
    const ticketJson = JSON.stringify(raw.ticket);
    try {
      validateRelayTicketSchemaJson(ticketJson);
    } catch {
      return { ok: false };
    }
    return { ok: true, auth: { kind: "ticket", ticketJson } };
  }
  return { ok: false };
}

/**
 * Hibernatable Durable Object state machine implementing `/v1/relay` and `/v2/relay`.
 * Keep every socket attachment compact; classic `init_frame` payloads live in SQLite only.
 */
export class TendrilRelayCore {
  constructor(ctx, env, deps = {}) {
    this.ctx = ctx;
    this.env = env || {};
    this.constants = getProtocolConstants();
    this.config = parseRelayConfig(this.env);
    this.sql = ctx.storage.sql;
    this._now = deps.now ?? (() => Date.now());
    this._randomBytes =
      deps.randomBytes ??
      ((len) => {
        const out = new Uint8Array(len);
        crypto.getRandomValues(out);
        return out;
      });
    this._newWebSocketPair = deps.newWebSocketPair ?? (() => new WebSocketPair());
    this._makeUpgradeResponse =
      deps.makeUpgradeResponse ?? ((client) => new Response(null, { status: 101, webSocket: client }));

    this.nextId = 1;
    this.totalSockets = 0;
    this.ipConns = new Map();
    this.awaitingCmd = new Map();
    this.scheduledAlarmMs = null;

    this.v1Mailboxes = new Map();
    this.v1Standby = new Map();
    this.v1Pending = new Map();
    this.v1PendingCounts = new Map();
    this.v1ActivePerMailbox = new Map();

    this.v2Mailboxes = new Map();
    this.v2Standby = new Map();
    this.v2Pending = new Map();
    this.v2PendingCounts = new Map();
    this.v2ActivePerMailbox = new Map();

    this.bridges = new Map();
    this.cleanedSockets = new WeakSet();
    // Sockets that may hold a queue: slow readers, and closed streams that still do.
    this.backlogs = new Map();

    this.shardCount = this.config.shardCount;
    this.isSharded = this.shardCount > 1;
    this.localShard = null;
    this.socketsById = new Map();
    this.displacedSockets = new Map();
    this.promotionWaiters = new Map();
    this.pendingExpiredBridges = [];
    this.processingSockets = new WeakSet();
    this.keyLocks = new Map();

    this.ready = this.ctx.blockConcurrencyWhile(async () => {
      this.sql.exec(
        "CREATE TABLE IF NOT EXISTS pending_init_frames (dial_id INTEGER PRIMARY KEY, frame BLOB NOT NULL)",
      );
      this.sql.exec(
        "CREATE TABLE IF NOT EXISTS meeting_admissions (issuer TEXT NOT NULL, admitted_ms INTEGER NOT NULL)",
      );
      this.sql.exec(
        "CREATE TABLE IF NOT EXISTS meeting_streams (issuer TEXT NOT NULL, claimed_ms INTEGER NOT NULL)",
      );
      this.sql.exec(
        "CREATE TABLE IF NOT EXISTS meeting_bindings (key TEXT PRIMARY KEY, issuer TEXT NOT NULL, deadline_ms INTEGER NOT NULL)",
      );
      if (this.isSharded) {
        this._initShardedSchema();
      }
      await this._hydrate();
    });
  }

  _allocId() {
    const id = this.nextId;
    this.nextId += 1;
    return id;
  }

  _bumpNextId(seenId) {
    if (typeof seenId === "number" && Number.isSafeInteger(seenId) && seenId >= this.nextId) {
      this.nextId = seenId + 1;
    }
  }

  _putInitFrame(dialId, bytes) {
    const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    this.sql.exec(
      "INSERT OR REPLACE INTO pending_init_frames (dial_id, frame) VALUES (?, ?)",
      dialId,
      ab,
    );
  }

  _takeInitFrame(dialId) {
    const rows = Array.from(
      this.sql.exec("SELECT frame FROM pending_init_frames WHERE dial_id = ?", dialId),
    );
    this.sql.exec("DELETE FROM pending_init_frames WHERE dial_id = ?", dialId);
    if (rows.length === 0) {
      return null;
    }
    const row = rows[0];
    const raw = row.frame ?? row[0];
    return normalizeSqlBlob(raw);
  }

  _deleteInitFrame(dialId) {
    this.sql.exec("DELETE FROM pending_init_frames WHERE dial_id = ?", dialId);
  }

  _pruneOrphanInitFrames(liveDialIds) {
    const rows = Array.from(this.sql.exec("SELECT dial_id FROM pending_init_frames"));
    for (const row of rows) {
      const dialId = Number(row.dial_id ?? row[0]);
      if (!liveDialIds.has(dialId)) {
        this._deleteInitFrame(dialId);
      }
    }
  }

  _getMaps(isV2) {
    if (isV2) {
      return {
        mailboxes: this.v2Mailboxes,
        standby: this.v2Standby,
        pending: this.v2Pending,
        pendingCounts: this.v2PendingCounts,
        activeCounts: this.v2ActivePerMailbox,
      };
    }
    return {
      mailboxes: this.v1Mailboxes,
      standby: this.v1Standby,
      pending: this.v1Pending,
      pendingCounts: this.v1PendingCounts,
      activeCounts: this.v1ActivePerMailbox,
    };
  }

  _incrementIp(ip) {
    this.totalSockets += 1;
    this.ipConns.set(ip, (this.ipConns.get(ip) ?? 0) + 1);
  }

  _decrementIp(ip) {
    if (this.totalSockets > 0) {
      this.totalSockets -= 1;
    }
    const cur = this.ipConns.get(ip) ?? 0;
    if (cur <= 1) {
      this.ipConns.delete(ip);
    } else {
      this.ipConns.set(ip, cur - 1);
    }
  }

  _incCount(map, key) {
    map.set(key, (map.get(key) ?? 0) + 1);
  }

  _decCount(map, key) {
    const cur = map.get(key) ?? 0;
    if (cur <= 1) {
      map.delete(key);
    } else {
      map.set(key, cur - 1);
    }
  }

  _sendJson(ws, obj) {
    try {
      ws.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  _safeClose(ws, code = 1000, reason = "closed") {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed.
    }
  }

  _setAttachment(ws, att) {
    ws.serializeAttachment(att);
  }

  _closeWithError(ws, errorCode, wsCode = 1008) {
    this._cleanupSocket(ws);
    this._sendJson(ws, { op: "error", code: errorCode });
    this._safeClose(ws, wsCode, errorCode);
  }

  async _hydrate() {
    if (this.isSharded) {
      const metaRows = Array.from(
        this.sql.exec("SELECT v FROM shard_meta WHERE k = 'local_shard'"),
      );
      if (metaRows.length > 0) {
        const parsed = parseShardIndexHeader(metaRows[0].v, this.shardCount);
        if (parsed !== null) {
          this.localShard = parsed;
        }
      }
    }

    const sockets = this.ctx.getWebSockets();
    const candidateStandby = [];
    const candidatePending = [];
    const candidateBridges = new Map();
    const expiredBridges = [];

    for (const ws of sockets) {
      let att = null;
      try {
        att = ws.deserializeAttachment();
      } catch {
        att = null;
      }
      if (!isPlainObject(att) || typeof att.state !== "string" || att.state === "closed") {
        this._cleanedMark(ws);
        this._safeClose(ws, 1000, "stale");
        continue;
      }
      const ip = typeof att.ip === "string" ? att.ip : "local";
      this._incrementIp(ip);

      if (this.isSharded && typeof att.socketId === "string") {
        this.socketsById.set(att.socketId, ws);
      }

      switch (att.state) {
        case "awaiting_cmd": {
          this.awaitingCmd.set(ws, att.deadlineMs);
          break;
        }
        case "standby_pending":
        case "dialing_rpc":
        case "dialer_claimed": {
          this._cleanedMark(ws);
          if (typeof att.socketId === "string") {
            this.socketsById.delete(att.socketId);
          }
          this._decrementIp(ip);
          this._setAttachment(ws, null);
          this._safeClose(ws, 1000, att.state === "standby_pending" ? "stale" : "offline");
          break;
        }
        case "listener": {
          this._bumpNextId(att.regId);
          if (this._isExpired(att)) {
            this._cleanedMark(ws);
            if (typeof att.socketId === "string") {
              this.socketsById.delete(att.socketId);
            }
            this._decrementIp(ip);
            this._setAttachment(ws, null);
            this._safeClose(ws, 1000, "expired");
            break;
          }
          const maps = this._getMaps(Boolean(att.isV2));
          const existing = maps.mailboxes.get(att.keyHex);
          if (existing) {
            if (att.regId > existing.regId) {
              this._cleanedMark(existing.ws);
              if (typeof existing.att.socketId === "string") {
                this.socketsById.delete(existing.att.socketId);
              }
              this._decrementIp(existing.att.ip);
              this._setAttachment(existing.ws, null);
              this._sendJson(existing.ws, { op: "error", code: "replaced" });
              this._safeClose(existing.ws, 1000, "replaced");
              maps.mailboxes.set(att.keyHex, { ws, att, regId: att.regId });
            } else {
              this._cleanedMark(ws);
              if (typeof att.socketId === "string") {
                this.socketsById.delete(att.socketId);
              }
              this._decrementIp(ip);
              this._setAttachment(ws, null);
              this._sendJson(ws, { op: "error", code: "replaced" });
              this._safeClose(ws, 1000, "replaced");
            }
          } else {
            maps.mailboxes.set(att.keyHex, { ws, att, regId: att.regId });
          }
          break;
        }
        case "standby": {
          this._bumpNextId(att.regId);
          this._bumpNextId(att.standbyId);
          candidateStandby.push({ ws, att });
          break;
        }
        case "dialer_waiting": {
          this._bumpNextId(att.regId);
          this._bumpNextId(att.dialId);
          candidatePending.push({ ws, att });
          break;
        }
        case "bridged": {
          this._bumpNextId(att.bridgeId);
          if (this.isSharded && typeof att.peerShard === "number") {
            this._hydrateCrossShardBridge(ws, att, expiredBridges);
            break;
          }
          let group = candidateBridges.get(att.bridgeId);
          if (!group) {
            group = [];
            candidateBridges.set(att.bridgeId, group);
          }
          group.push({ ws, att });
          break;
        }
        default: {
          this._cleanedMark(ws);
          if (typeof att.socketId === "string") {
            this.socketsById.delete(att.socketId);
          }
          this._decrementIp(ip);
          this._setAttachment(ws, null);
          this._safeClose(ws, 1008, "invalid_state");
        }
      }
    }

    for (const { ws, att } of candidateStandby) {
      const maps = this._getMaps(Boolean(att.isV2));
      const mailbox = maps.mailboxes.get(att.keyHex);
      const localMismatch =
        !this.isSharded &&
        (!mailbox || mailbox.regId !== att.regId || (att.isV2 && mailbox.att.epoch !== att.epoch));
      if (localMismatch || this._isExpired(att)) {
        this._cleanedMark(ws);
        if (typeof att.socketId === "string") {
          this.socketsById.delete(att.socketId);
        }
        this._decrementIp(att.ip);
        this._setAttachment(ws, null);
        this._safeClose(ws, 1000, "listener closed");
        continue;
      }
      let pool = maps.standby.get(att.keyHex);
      if (!pool) {
        pool = [];
        maps.standby.set(att.keyHex, pool);
      }
      pool.push({ ws, att, regId: att.regId, standbyId: att.standbyId });
    }

    for (const pool of this.v1Standby.values()) {
      pool.sort((a, b) => a.standbyId - b.standbyId);
    }
    for (const pool of this.v2Standby.values()) {
      pool.sort((a, b) => a.standbyId - b.standbyId);
    }

    const liveDialIds = new Set();
    for (const { ws, att } of candidatePending) {
      const maps = this._getMaps(Boolean(att.isV2));
      const mailbox = maps.mailboxes.get(att.keyHex);
      const localMismatch =
        !this.isSharded &&
        (!mailbox || mailbox.regId !== att.regId || (att.isV2 && mailbox.att.epoch !== att.epoch));
      if (localMismatch || maps.pending.has(att.connIdHex)) {
        this._cleanedMark(ws);
        if (typeof att.socketId === "string") {
          this.socketsById.delete(att.socketId);
        }
        this._decrementIp(att.ip);
        this._setAttachment(ws, null);
        if (att.hasStoredInit) {
          this._deleteInitFrame(att.dialId);
        }
        this._sendJson(ws, { op: "error", code: "offline" });
        this._safeClose(ws, 1000, "offline");
        continue;
      }
      maps.pending.set(att.connIdHex, { ws, att });
      this._incCount(maps.pendingCounts, att.keyHex);
      if (att.hasStoredInit) {
        liveDialIds.add(att.dialId);
      }
    }

    this._pruneOrphanInitFrames(liveDialIds);

    for (const [bridgeId, members] of candidateBridges.entries()) {
      const dialer = members.find((m) => m.att.role === "dialer");
      const acceptor = members.find((m) => m.att.role === "acceptor");
      if (!dialer || !acceptor || members.length !== 2) {
        for (const m of members) {
          this._cleanedMark(m.ws);
          this._decrementIp(m.att.ip);
          this._setAttachment(m.ws, null);
          this._safeClose(m.ws, 1001, "peer closed");
        }
        continue;
      }
      const meeting = dialer.att.meeting;
      if (
        meeting !== undefined &&
        (!isPlainObject(meeting) ||
          !Number.isFinite(meeting.deadlineMs) ||
          this._now() >= meeting.deadlineMs)
      ) {
        // A meeting stream past its cut-off closes before it can count toward `live(I)`.
        for (const m of members) {
          this._cleanedMark(m.ws);
          this._decrementIp(m.att.ip);
          this._setAttachment(m.ws, null);
          this._safeClose(m.ws, 1000, "meeting stream deadline");
        }
        continue;
      }
      const maps = this._getMaps(Boolean(dialer.att.isV2));
      this._incCount(maps.activeCounts, dialer.att.keyHex);
      const lastActivityMs = Math.max(dialer.att.lastActivityMs ?? 0, acceptor.att.lastActivityMs ?? 0);
      const bridge = {
        bridgeId,
        isV2: Boolean(dialer.att.isV2),
        keyHex: dialer.att.keyHex,
        dialerWs: dialer.ws,
        acceptorWs: acceptor.ws,
        dialerAtt: dialer.att,
        acceptorAtt: acceptor.att,
        lastActivityMs,
      };
      if (meeting !== undefined) {
        // Bytes forwarded since the last persist are unknown; charge a whole step for them.
        const persisted = Number.isSafeInteger(meeting.bytes) ? meeting.bytes : 0;
        meeting.bytes = persisted;
        bridge.meeting = { issuerHex: meeting.issuerHex, regId: meeting.regId };
        bridge.meetingDeadlineMs = meeting.deadlineMs;
        bridge.bytes = persisted + MEETING_BYTES_PERSIST_STEP;
      }
      this.bridges.set(bridgeId, bridge);
    }

    if (this.isSharded && expiredBridges.length > 0) {
      this.pendingExpiredBridges.push(...expiredBridges);
      const flushTask = Promise.resolve().then(() => this._flushExpiredHydratedBridges());
      if (typeof this.ctx.waitUntil === "function") {
        this.ctx.waitUntil(flushTask);
      }
    }

    await this._rescheduleAlarm();
  }

  _cleanedMark(ws) {
    this.cleanedSockets.add(ws);
  }

  _evictStandbyPool(isV2, keyHex, regId = null) {
    const maps = this._getMaps(isV2);
    const pool = maps.standby.get(keyHex);
    if (!pool) {
      return;
    }
    const keep = [];
    for (const slot of pool) {
      if (regId === null || slot.regId === regId) {
        this._cleanedMark(slot.ws);
        this._decrementIp(slot.att.ip);
        this._setAttachment(slot.ws, null);
        this._safeClose(slot.ws, 1000, "listener closed");
      } else {
        keep.push(slot);
      }
    }
    if (keep.length === 0) {
      maps.standby.delete(keyHex);
    } else {
      maps.standby.set(keyHex, keep);
    }
  }

  _failPendingForMailbox(isV2, keyHex, regId, errorCode) {
    const maps = this._getMaps(isV2);
    for (const [connIdHex, entry] of maps.pending.entries()) {
      if (entry.att.keyHex === keyHex && (regId === null || entry.att.regId === regId)) {
        maps.pending.delete(connIdHex);
        this._decCount(maps.pendingCounts, keyHex);
        if (entry.att.hasStoredInit) {
          this._deleteInitFrame(entry.att.dialId);
        }
        this._cleanedMark(entry.ws);
        this._decrementIp(entry.att.ip);
        this._setAttachment(entry.ws, null);
        this._sendJson(entry.ws, { op: "error", code: errorCode });
        this._safeClose(entry.ws, 1000, errorCode);
      }
    }
  }

  _cleanupSocket(ws, peerCloseCode = 1000, peerReason = "peer closed") {
    if (this.cleanedSockets.has(ws)) {
      return;
    }
    this.cleanedSockets.add(ws);

    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    this._setAttachment(ws, null);
    if (!isPlainObject(att) || typeof att.state !== "string" || att.state === "closed") {
      return;
    }

    const ip = typeof att.ip === "string" ? att.ip : "local";
    if (att.state !== "bridged") {
      this._decrementIp(ip);
    }

    switch (att.state) {
      case "awaiting_cmd": {
        this.awaitingCmd.delete(ws);
        break;
      }
      case "registering_rpc":
      case "standby_pending":
      case "dialing_rpc": {
        break;
      }
      case "listener": {
        const maps = this._getMaps(Boolean(att.isV2));
        const cur = maps.mailboxes.get(att.keyHex);
        if (cur && cur.ws === ws) {
          maps.mailboxes.delete(att.keyHex);
          this._evictStandbyPool(Boolean(att.isV2), att.keyHex, att.regId);
          this._failPendingForMailbox(Boolean(att.isV2), att.keyHex, att.regId, "offline");
        }
        break;
      }
      case "standby": {
        const maps = this._getMaps(Boolean(att.isV2));
        const pool = maps.standby.get(att.keyHex);
        if (pool) {
          const next = pool.filter((slot) => slot.ws !== ws);
          if (next.length === 0) {
            maps.standby.delete(att.keyHex);
          } else {
            maps.standby.set(att.keyHex, next);
          }
        }
        break;
      }
      case "dialer_waiting": {
        const maps = this._getMaps(Boolean(att.isV2));
        const cur = maps.pending.get(att.connIdHex);
        if (cur && cur.ws === ws) {
          maps.pending.delete(att.connIdHex);
          this._decCount(maps.pendingCounts, att.keyHex);
        }
        if (att.hasStoredInit) {
          this._deleteInitFrame(att.dialId);
        }
        break;
      }
      case "bridged": {
        const bridge = this.bridges.get(att.bridgeId);
        this._releaseSlot(att.bridgeId, ws, ip);
        if (bridge) {
          this.bridges.delete(att.bridgeId);
          const maps = this._getMaps(bridge.isV2);
          this._decCount(maps.activeCounts, bridge.keyHex);
          const peerWs = ws === bridge.dialerWs ? bridge.acceptorWs : bridge.dialerWs;
          const peerAtt = ws === bridge.dialerWs ? bridge.acceptorAtt : bridge.dialerAtt;
          if (!this.cleanedSockets.has(peerWs)) {
            this.cleanedSockets.add(peerWs);
            this._releaseSlot(att.bridgeId, peerWs, peerAtt.ip);
            this._setAttachment(peerWs, null);
            this._safeClose(peerWs, peerCloseCode, peerReason);
          }
          this._backlog();
        }
        break;
      }
      default:
        break;
    }
  }

  _holdBacklog(bridgeId, ws) {
    let held = this.backlogs.get(ws);
    if (!held) {
      held = { bridgeId, expiresMs: null, ip: null };
      this.backlogs.set(ws, held);
    }
    return held;
  }

  /**
   * Gives back the address slot of a bridged socket that is closing. `close()` does not drop
   * what is queued, so a socket that holds a queue keeps both until its entry goes away.
   */
  _releaseSlot(bridgeId, ws, ip) {
    if (ws.bufferedAmount > 0) {
      this._holdBacklog(bridgeId, ws).ip = ip;
    } else {
      this._decrementIp(ip);
    }
  }

  /**
   * A close event does not prove that a queue was dropped (a reader may send a close and go on
   * holding the connection), so after a clean one it counts as long as an idle stream may live.
   */
  _expireBacklog(ws, ttlMs) {
    const held = this.backlogs.get(ws);
    if (held) {
      held.expiresMs ??= this._now() + ttlMs;
    }
  }

  /** Drops drained entries; returns the bytes queued and the slowest open reader. */
  _backlog() {
    const nowMs = this._now();
    let total = 0;
    let openTotal = 0;
    let slowest = null;
    let most = 0;
    for (const [ws, { bridgeId, expiresMs, ip }] of this.backlogs) {
      const queued = ws.bufferedAmount;
      const open = this.bridges.has(bridgeId);
      const done = open ? queued <= KEEPING_UP_BACKLOG_BYTES : queued === 0;
      if (done || (expiresMs !== null && nowMs >= expiresMs)) {
        this.backlogs.delete(ws);
        if (ip !== null) {
          this._decrementIp(ip);
        }
        continue;
      }
      total += queued;
      if (open) {
        openTotal += queued;
        if (queued > most) {
          slowest = ws;
          most = queued;
        }
      }
    }
    return { total, openTotal, slowest };
  }

  /**
   * After a frame for `readerWs`, returns the reader whose stream must close, or null. A runtime
   * without `bufferedAmount` always gets null, so its queues are not bounded.
   */
  _readerToCut(bridgeId, readerWs) {
    const queued = readerWs.bufferedAmount;
    if (!(queued > KEEPING_UP_BACKLOG_BYTES)) {
      return null;
    }
    this._holdBacklog(bridgeId, readerWs);
    const { total, openTotal, slowest } = this._backlog();
    // Closing frees nothing, so here only the stream that is still adding is closed.
    if (total > MAX_BACKLOG_BYTES) {
      return readerWs;
    }
    return openTotal > MAX_OPEN_BACKLOG_BYTES ? slowest : null;
  }

  _nextDeadlineMs() {
    let earliest = null;
    const consider = (ms) => {
      if (typeof ms === "number" && Number.isFinite(ms)) {
        if (earliest === null || ms < earliest) {
          earliest = ms;
        }
      }
    };

    for (const deadlineMs of this.awaitingCmd.values()) {
      consider(deadlineMs);
    }
    for (const entry of this.v1Pending.values()) {
      consider(entry.att.deadlineMs);
    }
    for (const entry of this.v2Pending.values()) {
      consider(entry.att.deadlineMs);
    }
    for (const entry of [...this.v1Mailboxes.values(), ...this.v2Mailboxes.values()]) {
      consider(entry.att.expiryMs);
    }
    for (const pool of [...this.v1Standby.values(), ...this.v2Standby.values()]) {
      for (const slot of pool) {
        consider(slot.att.expiryMs);
      }
    }
    for (const bridge of this.bridges.values()) {
      consider(bridge.lastActivityMs + this.config.idleTimeoutMs);
      consider(bridge.meetingDeadlineMs);
    }
    if (this.isSharded) {
      this._considerShardedDeadlines(consider);
    }
    return earliest;
  }

  async _rescheduleAlarm() {
    const earliest = this._nextDeadlineMs();
    if (earliest === null) {
      if (this.scheduledAlarmMs !== null && typeof this.ctx.storage.deleteAlarm === "function") {
        await this.ctx.storage.deleteAlarm();
      }
      this.scheduledAlarmMs = null;
      return;
    }
    if (this.scheduledAlarmMs === earliest) {
      return;
    }
    await this.ctx.storage.setAlarm(earliest);
    this.scheduledAlarmMs = earliest;
  }

  _mailboxAllowlisted(keyBytes) {
    return this.config.allowedMailboxes.some((allowed) => constantTimeEqual32(allowed, keyBytes));
  }

  _verifyAdmission(op, role, relayHost, nonceBytes, targetKeyBytes, auth) {
    const requires =
      role === "dial" ? this.config.requiresDial : this.config.requiresRegister;
    if (!requires) {
      return true;
    }
    if ((op === "register" || op === "accept") && this._mailboxAllowlisted(targetKeyBytes)) {
      return true;
    }
    if (!auth) {
      return false;
    }
    if (auth.kind === "hmac") {
      if (!this.config.authSecretBytes) {
        return false;
      }
      try {
        verifyRelayAuthHmacB64(
          this.config.authSecretBytes,
          op,
          relayHost,
          nonceBytes,
          targetKeyBytes,
          auth.mac,
        );
        return true;
      } catch {
        return false;
      }
    }
    if (auth.kind === "ticket") {
      if (!this.config.trustedIssuersJson) {
        return false;
      }
      try {
        const nowUnix = Math.floor(this._now() / 1000);
        verifyRelayTicketJson(
          auth.ticketJson,
          this.config.trustedIssuersJson,
          relayHost,
          op,
          targetKeyBytes,
          nowUnix,
        );
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  /**
   * Admission for `register`, `standby` and `accept`: the existing tiers first, then (v1
   * `register` and `accept` only) a delegated meeting ticket. Returns null when refused.
   */
  _admitRegisterOrAccept(op, relayHost, nonceBytes, keyBytes, auth, allowDelegated) {
    if (this._verifyAdmission(op, "register", relayHost, nonceBytes, keyBytes, auth)) {
      return { kind: "standard" };
    }
    const meeting = this.config.meeting;
    if (!allowDelegated || !meeting || !auth || auth.kind !== "ticket") {
      return null;
    }
    try {
      const issuer = verifyDelegatedMeetingTicketJson(
        auth.ticketJson,
        this.config.allowedMailboxesJson,
        this.config.trustedIssuersJson ?? "[]",
        relayHost,
        keyBytes,
        Math.floor(this._now() / 1000),
        meeting.maxTtlSecs,
      );
      return { kind: "delegated", issuerHex: bytesToHex(issuer) };
    } catch {
      return null;
    }
  }

  _pruneMeeting(nowMs) {
    this.sql.exec(
      "DELETE FROM meeting_admissions WHERE admitted_ms <= ?",
      nowMs - MEETING_ISSUER_WINDOW_MS,
    );
    this.sql.exec(
      "DELETE FROM meeting_streams WHERE claimed_ms <= ?",
      nowMs - MEETING_STREAM_WINDOW_MS,
    );
    this.sql.exec("DELETE FROM meeting_bindings WHERE deadline_ms <= ?", nowMs);
  }

  _meetingStreamWindowCount(issuerHex) {
    const rows = Array.from(
      this.sql.exec("SELECT COUNT(*) AS c FROM meeting_streams WHERE issuer = ?", issuerHex),
    );
    return rows.length === 0 ? 0 : Number(rows[0].c ?? rows[0][0]);
  }

  _meetingBindingIssuer(keyHex) {
    const rows = Array.from(
      this.sql.exec("SELECT issuer FROM meeting_bindings WHERE key = ?", keyHex),
    );
    return rows.length === 0 ? null : String(rows[0].issuer ?? rows[0][0]);
  }

  _meetingWindowCount(issuerHex) {
    const rows = Array.from(
      this.sql.exec("SELECT COUNT(*) AS c FROM meeting_admissions WHERE issuer = ?", issuerHex),
    );
    return rows.length === 0 ? 0 : Number(rows[0].c ?? rows[0][0]);
  }

  _meetingStreamRunning(regId, nowMs) {
    for (const bridge of this.bridges.values()) {
      if (bridge.meeting?.regId === regId && nowMs < bridge.meetingDeadlineMs) {
        return true;
      }
    }
    return false;
  }

  /**
   * Counts the delegated registrations of `issuerHex` that are open and unexpired plus those
   * with a running stream. Derived from the hydrated maps, so it survives eviction.
   */
  _meetingLive(issuerHex, nowMs, excludeRegId) {
    const live = new Set();
    for (const entry of this.v1Mailboxes.values()) {
      const meeting = entry.att.meeting;
      if (meeting?.issuerHex === issuerHex && !this._isExpired(entry.att)) {
        live.add(entry.regId);
      }
    }
    for (const bridge of this.bridges.values()) {
      if (bridge.meeting?.issuerHex === issuerHex && nowMs < bridge.meetingDeadlineMs) {
        live.add(bridge.meeting.regId);
      }
    }
    if (excludeRegId !== null) {
      live.delete(excludeRegId);
    }
    return live.size;
  }

  /** Applies the issuer binding, quota and window of Section 2.5.1; returns an error code. */
  _meetingRegisterRefusal(keyHex, delegated, nowMs) {
    const prev = this.v1Mailboxes.get(keyHex);
    const boundIssuer = this._meetingBindingIssuer(keyHex);
    if (!delegated) {
      return boundIssuer === null ? null : "unauthorized";
    }
    if ((boundIssuer !== null && boundIssuer !== delegated.issuerHex) || (prev && !prev.att.meeting)) {
      return "unauthorized";
    }
    const meeting = this.config.meeting;
    const replaced =
      prev?.att.meeting?.issuerHex === delegated.issuerHex &&
      !this._meetingStreamRunning(prev.regId, nowMs)
        ? prev.regId
        : null;
    if (
      this._meetingLive(delegated.issuerHex, nowMs, replaced) >= meeting.issuerLiveQuota ||
      this._meetingWindowCount(delegated.issuerHex) >= meeting.issuerWindowAdmits
    ) {
      return "rate_limited";
    }
    return null;
  }

  _isExpired(att) {
    return typeof att.expiryMs === "number" && this._now() >= att.expiryMs;
  }

  _purgeExpiredMailboxes() {
    for (const entry of [...this.v1Mailboxes.values(), ...this.v2Mailboxes.values()]) {
      if (this._isExpired(entry.att)) {
        this._expireSocket(entry.ws);
      }
    }
  }

  /** Ends an expired registration or standby socket found at lookup, before its alarm runs. */
  _expireSocket(ws) {
    this._cleanupSocket(ws);
    this._safeClose(ws, 1000, "expired");
  }

  /**
   * Returns the time in ms at which a `register` or `standby` admitted by a ticket stops being
   * valid (the first second after `not_after` plus clock skew), or null when no ticket bounds it.
   */
  _admissionExpiryMs(keyBytes, auth) {
    if (!this.config.requiresRegister || this._mailboxAllowlisted(keyBytes)) {
      return null;
    }
    if (!auth || auth.kind !== "ticket") {
      return null;
    }
    const notAfter = JSON.parse(auth.ticketJson).not_after;
    return (notAfter + RELAY_TICKET_CLOCK_SKEW_SECS + 1) * 1000;
  }

  async fetch(request) {
    await this.ready;
    const url = new URL(request.url);
    if (url.hostname === "do.internal" && url.pathname.startsWith("/internal/")) {
      return await this._handleInternalFetch(request, url);
    }
    if (url.pathname.startsWith("/internal/")) {
      return new Response("Not Found", { status: 404 });
    }
    const isV2 = url.pathname === this.constants.relay_v2_path;
    if (!isV2 && url.pathname !== this.constants.relay_path) {
      return new Response("Not Found", { status: 404 });
    }
    const upgrade = request.headers.get("upgrade");
    if (request.method !== "GET" || !upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("Upgrade Required", { status: 426, headers: { upgrade: "websocket" } });
    }
    if (this.isSharded) {
      const countHdr = request.headers.get("x-tendril-shard-count");
      if (countHdr !== null && Number(countHdr) !== this.shardCount) {
        return new Response("Shard count mismatch", { status: 400 });
      }
      const idx = parseShardIndexHeader(request.headers.get("x-tendril-shard-index"), this.shardCount);
      if (idx === null) {
        return new Response("Missing or invalid shard index", { status: 400 });
      }
      if (!this._ensureLocalShard(idx)) {
        return new Response("Shard index mismatch", { status: 400 });
      }
    }

    let host = request.headers.get("x-tendril-canonical-host");
    if (!host) {
      const resolved = resolvePublicHost(request, this.env);
      if (!resolved.ok) {
        return new Response("Invalid host", { status: 400 });
      }
      host = resolved.host;
    } else {
      try {
        host = canonicalRelayHost(host);
      } catch {
        return new Response("Invalid host", { status: 400 });
      }
    }
    const ip = request.headers.get("x-tendril-client-ip") || "local";

    const [client, server] = this._newWebSocketPair();

    // Frees the slots of closed sockets whose queues have since gone.
    this._backlog();
    if (this.totalSockets >= this.config.maxConnections) {
      server.accept();
      this._sendJson(server, { op: "error", code: "capacity_exceeded" });
      this._safeClose(server, 1008, "capacity_exceeded");
      return this._makeUpgradeResponse(client);
    }
    if ((this.ipConns.get(ip) ?? 0) >= this.config.maxConnsPerIp) {
      server.accept();
      this._sendJson(server, { op: "error", code: "rate_limited" });
      this._safeClose(server, 1008, "rate_limited");
      return this._makeUpgradeResponse(client);
    }

    const nonceBytes = this._randomBytes(32);
    const nonceB64 = bytesToB64Url(nonceBytes);
    const nowMs = this._now();
    const serverEpoch = isV2 ? v2EpochForUnix(Math.floor(nowMs / 1000)) : null;

    this.ctx.acceptWebSocket(server);
    this._incrementIp(ip);

    const att = {
      state: "awaiting_cmd",
      isV2,
      host,
      ip,
      nonceB64,
      serverEpoch,
      deadlineMs: nowMs + this.config.acceptTimeoutMs,
    };
    this._setAttachment(server, att);
    this.awaitingCmd.set(server, att.deadlineMs);

    const challenge = isV2
      ? {
          op: "challenge",
          nonce: nonceB64,
          host,
          epoch: serverEpoch,
          max_frame: this.constants.max_relay_frame_len,
          fast_open: true,
          standby: true,
        }
      : {
          op: "challenge",
          nonce: nonceB64,
          host,
          max_frame: this.constants.max_relay_frame_len,
          fast_open: true,
          standby: true,
        };
    if (this.config.authRequired) {
      challenge.auth_required = this.config.authRequired;
    }
    this._sendJson(server, challenge);

    await this._rescheduleAlarm();
    return this._makeUpgradeResponse(client);
  }

  async webSocketMessage(ws, message) {
    await this.ready;
    if (this.cleanedSockets.has(ws)) {
      return;
    }

    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (!isPlainObject(att) || typeof att.state !== "string" || att.state === "closed") {
      this._safeClose(ws, 1008, "invalid_state");
      return;
    }

    if (att.state === "bridged") {
      if (this.isSharded && typeof att.peerShard === "number") {
        await this._forwardBridgedFrameSharded(ws, att, message);
        return;
      }
      const bin = toUint8Array(message);
      if (bin === null) {
        this._cleanupSocket(ws, 1008, "text frame rejected on bridged stream");
        this._safeClose(ws, 1008, "text frame rejected on bridged stream");
        await this._rescheduleAlarm();
        return;
      }
      if (bin.byteLength === 0 || bin.byteLength > this.constants.max_relay_frame_len) {
        const closeCode = bin.byteLength === 0 ? 1008 : 1009;
        this._cleanupSocket(ws, closeCode, "invalid binary frame length");
        this._safeClose(ws, closeCode, "invalid binary frame length");
        await this._rescheduleAlarm();
        return;
      }
      const bridge = this.bridges.get(att.bridgeId);
      if (!bridge) {
        this._cleanupSocket(ws, 1001, "bridge missing");
        this._safeClose(ws, 1001, "bridge missing");
        await this._rescheduleAlarm();
        return;
      }
      if (bridge.meeting) {
        // Checked before anything is forwarded: a wake can run before an overdue alarm.
        const overdue = this._now() >= bridge.meetingDeadlineMs;
        const overBudget = bridge.bytes + bin.byteLength > MEETING_STREAM_MAX_BYTES;
        if (overdue || overBudget) {
          const reason = overdue ? "meeting stream deadline" : "meeting stream byte cap";
          this._cleanupSocket(ws, 1000, reason);
          this._safeClose(ws, 1000, reason);
          await this._rescheduleAlarm();
          return;
        }
      }
      const peerWs = ws === bridge.dialerWs ? bridge.acceptorWs : bridge.dialerWs;
      try {
        peerWs.send(bin);
      } catch {
        this._cleanupSocket(ws, 1001, "peer send failed");
        this._safeClose(ws, 1001, "peer send failed");
        await this._rescheduleAlarm();
        return;
      }
      const cut = this._readerToCut(att.bridgeId, peerWs);
      if (cut !== null) {
        // The reader to cut may belong to another stream than the one that sent this frame.
        this._cleanupSocket(cut, 1001, "slow reader");
        this._safeClose(cut, 1001, "slow reader");
        await this._rescheduleAlarm();
        if (!this.bridges.has(att.bridgeId)) {
          return;
        }
      }
      const nowMs = this._now();
      // The bridge holds the single in-memory attachment of each socket, so a lazy activity
      // persist never writes a stale copy over `meeting.bytes`.
      const sendAtt = ws === bridge.dialerWs ? bridge.dialerAtt : bridge.acceptorAtt;
      bridge.lastActivityMs = nowMs;
      sendAtt.lastActivityMs = nowMs;
      if (bridge.meeting) {
        bridge.bytes += bin.byteLength;
        if (bridge.bytes - bridge.dialerAtt.meeting.bytes >= MEETING_BYTES_PERSIST_STEP) {
          bridge.dialerAtt.meeting.bytes = bridge.bytes;
          this._setAttachment(bridge.dialerWs, bridge.dialerAtt);
        }
      }
      if (nowMs - (sendAtt.persistedActivityMs ?? 0) >= ACTIVITY_PERSIST_INTERVAL_MS) {
        sendAtt.persistedActivityMs = nowMs;
        this._setAttachment(ws, sendAtt);
        await this._rescheduleAlarm();
      }
      return;
    }

    if (att.state !== "awaiting_cmd") {
      if (this.isSharded) {
        await this._cleanupSocketSharded(ws);
      } else {
        this._cleanupSocket(ws);
      }
      this._safeClose(ws, 1008, "unexpected_message");
      await this._rescheduleAlarm();
      return;
    }

    if (typeof message !== "string") {
      this._closeWithError(ws, "invalid_request");
      await this._rescheduleAlarm();
      return;
    }
    if (textEncoder.encode(message).byteLength > this.config.controlMaxBytes) {
      this._closeWithError(ws, "invalid_request");
      await this._rescheduleAlarm();
      return;
    }

    let msg;
    try {
      msg = JSON.parse(message);
    } catch {
      this._closeWithError(ws, "invalid_request");
      await this._rescheduleAlarm();
      return;
    }
    if (!isPlainObject(msg) || typeof msg.op !== "string") {
      this._closeWithError(ws, "invalid_request");
      await this._rescheduleAlarm();
      return;
    }

    const parsedAuth = parseStrictAuthProof(msg.auth);
    if (!parsedAuth.ok) {
      this._closeWithError(ws, "invalid_request");
      await this._rescheduleAlarm();
      return;
    }

    const nonceBytes = decodeB64UrlExact(att.nonceB64, 32);

    if (this.isSharded) {
      if (this.processingSockets.has(ws)) {
        return;
      }
      this.processingSockets.add(ws);
      this.awaitingCmd.delete(ws);
      try {
        switch (msg.op) {
          case "register":
            await this._handleRegisterSharded(ws, att, msg, nonceBytes, parsedAuth.auth);
            break;
          case "standby":
            await this._handleStandbySharded(ws, att, msg, nonceBytes, parsedAuth.auth);
            break;
          case "dial":
            await this._handleDialSharded(ws, att, msg, nonceBytes, parsedAuth.auth);
            break;
          case "accept":
            await this._handleAcceptSharded(ws, att, msg, nonceBytes, parsedAuth.auth);
            break;
          default:
            this._closeWithError(ws, "invalid_request");
            break;
        }
      } catch {
        let latestAtt = null;
        try {
          latestAtt = ws.deserializeAttachment();
        } catch {
          latestAtt = null;
        }
        const alreadyBridged = isPlainObject(latestAtt) && latestAtt.state === "bridged";
        const alreadyCleaned = this.cleanedSockets.has(ws);
        await this._cleanupSocketSharded(ws);
        if (!alreadyCleaned && !alreadyBridged) {
          this._sendJson(ws, { op: "error", code: "offline" });
        }
        this._safeClose(ws, 1000, "offline");
      } finally {
        this.processingSockets.delete(ws);
        await this._rescheduleAlarm();
      }
      return;
    }

    switch (msg.op) {
      case "register":
        this._handleRegister(ws, att, msg, nonceBytes, parsedAuth.auth);
        break;
      case "standby":
        this._handleStandby(ws, att, msg, nonceBytes, parsedAuth.auth);
        break;
      case "dial":
        this._handleDial(ws, att, msg, nonceBytes, parsedAuth.auth);
        break;
      case "accept":
        this._handleAccept(ws, att, msg, nonceBytes, parsedAuth.auth);
        break;
      default:
        this._closeWithError(ws, "invalid_request");
        break;
    }

    await this._rescheduleAlarm();
  }

  _handleRegister(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    const fastOpen = msg.fast_open === true;
    if (msg.fast_open !== undefined && typeof msg.fast_open !== "boolean") {
      this._closeWithError(ws, "invalid_request");
      return;
    }

    let keyBytes;
    let keyB64;
    let epoch = null;

    if (isV2) {
      if (
        typeof msg.mailbox_id !== "string" ||
        typeof msg.sig !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        decodeB64UrlExact(msg.mailbox_id, 32);
        decodeB64UrlExact(msg.sig, 64);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        if (!v2EpochWithinSkew(att.serverEpoch, msg.epoch)) {
          this._closeWithError(ws, "unauthorized");
          return;
        }
        keyBytes = verifyV2RelayRegisterB64(
          msg.mailbox_id,
          msg.epoch,
          att.host,
          nonceBytes,
          msg.sig,
        );
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.mailbox_id;
      epoch = msg.epoch;
    } else {
      if (typeof msg.pub !== "string" || typeof msg.sig !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        keyBytes = verifyRelayRegisterV1(msg.pub, msg.sig, att.host, nonceBytes);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.pub;
    }

    const admission = this._admitRegisterOrAccept(
      "register",
      att.host,
      nonceBytes,
      keyBytes,
      auth,
      !isV2,
    );
    if (admission === null) {
      this._closeWithError(ws, "unauthorized");
      return;
    }
    const delegated = admission.kind === "delegated" ? admission : null;

    const keyHex = bytesToHex(keyBytes);
    const maps = this._getMaps(isV2);
    const nowMs = this._now();
    if (!isV2 && this.config.meeting) {
      this._pruneMeeting(nowMs);
      const stale = maps.mailboxes.get(keyHex);
      if (stale && this._isExpired(stale.att)) {
        this._expireSocket(stale.ws);
      }
      const refusal = this._meetingRegisterRefusal(keyHex, delegated, nowMs);
      if (refusal !== null) {
        this._closeWithError(ws, refusal);
        return;
      }
    }
    const totalMailboxes = () => this.v1Mailboxes.size + this.v2Mailboxes.size;
    if (!maps.mailboxes.has(keyHex) && totalMailboxes() >= this.config.maxMailboxes) {
      this._purgeExpiredMailboxes();
    }
    if (!maps.mailboxes.has(keyHex) && totalMailboxes() >= this.config.maxMailboxes) {
      this._closeWithError(ws, "capacity_exceeded");
      return;
    }

    const prev = maps.mailboxes.get(keyHex);
    if (prev && this._isExpired(prev.att)) {
      // An expired registration is ended quietly; only a live one is told `replaced`.
      this._expireSocket(prev.ws);
    } else if (prev) {
      maps.mailboxes.delete(keyHex);
      this._evictStandbyPool(isV2, keyHex, prev.regId);
      this._failPendingForMailbox(isV2, keyHex, prev.regId, "offline");
      this._cleanedMark(prev.ws);
      this._decrementIp(prev.att.ip);
      this._setAttachment(prev.ws, null);
      this._sendJson(prev.ws, { op: "error", code: "replaced" });
      this._safeClose(prev.ws, 1000, "replaced");
    }

    const regId = this._allocId();
    const expiryMs = earliestMs(
      isV2 ? (epoch + 2) * this.constants.v2_epoch_secs * 1000 : null,
      this._admissionExpiryMs(keyBytes, auth),
    );

    this.awaitingCmd.delete(ws);
    const nextAtt = {
      state: "listener",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      keyB64,
      regId,
      epoch,
      // A delegated registration never takes `init_frame` through `incoming`.
      fastOpen: fastOpen && delegated === null,
      expiryMs,
    };
    if (delegated !== null) {
      nextAtt.meeting = {
        issuerHex: delegated.issuerHex,
        regId,
        deadlineMs: expiryMs,
        streamUsed: false,
      };
      this.sql.exec(
        "INSERT INTO meeting_admissions (issuer, admitted_ms) VALUES (?, ?)",
        delegated.issuerHex,
        nowMs,
      );
      this.sql.exec(
        "INSERT OR REPLACE INTO meeting_bindings (key, issuer, deadline_ms) VALUES (?, ?, ?)",
        keyHex,
        delegated.issuerHex,
        expiryMs,
      );
    }
    this._setAttachment(ws, nextAtt);
    maps.mailboxes.set(keyHex, { ws, att: nextAtt, regId });

    if (isV2) {
      this._sendJson(ws, { op: "registered", mailbox_id: keyB64, epoch });
    } else {
      this._sendJson(ws, { op: "registered", pub: keyB64 });
    }
  }

  _handleStandby(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    let keyBytes;
    let keyB64;
    let epoch = null;

    if (isV2) {
      if (
        typeof msg.mailbox_id !== "string" ||
        typeof msg.sig !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        decodeB64UrlExact(msg.mailbox_id, 32);
        decodeB64UrlExact(msg.sig, 64);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        if (!v2EpochWithinSkew(att.serverEpoch, msg.epoch)) {
          this._closeWithError(ws, "unauthorized");
          return;
        }
        keyBytes = verifyV2RelayRegisterB64(
          msg.mailbox_id,
          msg.epoch,
          att.host,
          nonceBytes,
          msg.sig,
        );
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.mailbox_id;
      epoch = msg.epoch;
    } else {
      if (typeof msg.pub !== "string" || typeof msg.sig !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        keyBytes = verifyRelayRegisterV1(msg.pub, msg.sig, att.host, nonceBytes);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.pub;
    }

    if (this._admitRegisterOrAccept("register", att.host, nonceBytes, keyBytes, auth, false) === null) {
      this._closeWithError(ws, "unauthorized");
      return;
    }

    const keyHex = bytesToHex(keyBytes);
    const maps = this._getMaps(isV2);
    const mailbox = maps.mailboxes.get(keyHex);
    if (mailbox && this._isExpired(mailbox.att)) {
      this._expireSocket(mailbox.ws);
      this._closeWithError(ws, "offline");
      return;
    }
    if (!mailbox || (isV2 && mailbox.att.epoch !== epoch)) {
      this._closeWithError(ws, "offline");
      return;
    }
    if (mailbox.att.meeting) {
      this._closeWithError(ws, "unauthorized");
      return;
    }

    let pool = maps.standby.get(keyHex) ?? [];
    for (const slot of pool.filter((s) => this._isExpired(s.att))) {
      this._expireSocket(slot.ws);
    }
    pool = (maps.standby.get(keyHex) ?? []).filter(
      (slot) => slot.regId === mailbox.regId && !this.cleanedSockets.has(slot.ws),
    );
    if (pool.length >= this.constants.max_standby_per_mailbox) {
      maps.standby.set(keyHex, pool);
      this._closeWithError(ws, "rate_limited");
      return;
    }

    const standbyId = this._allocId();
    this.awaitingCmd.delete(ws);
    const nextAtt = {
      state: "standby",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      regId: mailbox.regId,
      standbyId,
      epoch,
      expiryMs: earliestMs(mailbox.att.expiryMs, this._admissionExpiryMs(keyBytes, auth)),
    };
    this._setAttachment(ws, nextAtt);
    pool.push({ ws, att: nextAtt, regId: mailbox.regId, standbyId });
    maps.standby.set(keyHex, pool);

    if (isV2) {
      this._sendJson(ws, { op: "standby_ready", mailbox_id: keyB64, epoch });
    } else {
      this._sendJson(ws, { op: "standby_ready" });
    }
  }

  _handleDial(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    let targetBytes;
    let connIdBytes;
    let targetB64;
    let epoch = null;
    let dialTokenB64 = null;

    if (isV2) {
      if (
        typeof msg.target_mailbox_id !== "string" ||
        typeof msg.conn_id !== "string" ||
        typeof msg.dial_token !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        targetBytes = decodeB64UrlExact(msg.target_mailbox_id, 32);
        connIdBytes = decodeB64UrlExact(msg.conn_id, 16);
        decodeB64UrlExact(msg.dial_token, 32);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      targetB64 = msg.target_mailbox_id;
      epoch = msg.epoch;
      dialTokenB64 = msg.dial_token;
    } else {
      if (typeof msg.target_pub !== "string" || typeof msg.conn_id !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        targetBytes = decodeB64UrlExact(msg.target_pub, 32);
        connIdBytes = decodeB64UrlExact(msg.conn_id, 16);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      targetB64 = msg.target_pub;
    }

    // Option 1A: verify dial admission BEFORE init_frame/epoch/mailbox checks to avoid presence oracle.
    if (!this._verifyAdmission("dial", "dial", att.host, nonceBytes, targetBytes, auth)) {
      this._closeWithError(ws, "unauthorized");
      return;
    }

    let initFrameB64 = null;
    let initBytes = null;
    if (msg.init_frame !== undefined && msg.init_frame !== null) {
      if (typeof msg.init_frame !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      initFrameB64 = msg.init_frame;
      try {
        initBytes = decodeRelayInitFrameB64(initFrameB64);
      } catch (err) {
        const code = err?.code === "frame_too_large" ? "frame_too_large" : "bad_request";
        this._closeWithError(ws, code);
        return;
      }
    }

    if (isV2 && !v2EpochWithinSkew(att.serverEpoch, epoch)) {
      this._closeWithError(ws, "offline");
      return;
    }

    const keyHex = bytesToHex(targetBytes);
    const connIdHex = bytesToHex(connIdBytes);
    const connIdB64 = msg.conn_id;
    const maps = this._getMaps(isV2);
    if (!isV2 && this.config.meeting) {
      this._pruneMeeting(this._now());
    }
    const mailbox = maps.mailboxes.get(keyHex);
    if (mailbox && this._isExpired(mailbox.att)) {
      this._expireSocket(mailbox.ws);
      this._closeWithError(ws, "offline");
      return;
    }
    if (!mailbox || (isV2 && mailbox.att.epoch !== epoch)) {
      this._closeWithError(ws, "offline");
      return;
    }
    if (mailbox.att.meeting) {
      if (mailbox.att.meeting.streamUsed) {
        this._closeWithError(ws, "offline");
        return;
      }
      if (initFrameB64 !== null) {
        this._closeWithError(ws, "bad_request");
        return;
      }
    }

    const activeCount = maps.activeCounts.get(keyHex) ?? 0;
    const pendingCount = maps.pendingCounts.get(keyHex) ?? 0;
    if (
      activeCount >= this.config.maxActivePerMailbox ||
      pendingCount >= this.config.maxPendingPerMailbox
    ) {
      this._closeWithError(ws, "rate_limited");
      return;
    }
    if (maps.pending.has(connIdHex)) {
      this._closeWithError(ws, "invalid_request");
      return;
    }

    const incomingMsg = isV2
      ? {
          op: "incoming",
          mailbox_id: targetB64,
          epoch: mailbox.att.epoch,
          conn_id: connIdB64,
          dial_nonce: att.nonceB64,
          dial_token: dialTokenB64,
          ...(mailbox.att.fastOpen && initFrameB64 !== null ? { init_frame: initFrameB64 } : {}),
        }
      : {
          op: "incoming",
          conn_id: connIdB64,
          ...(mailbox.att.fastOpen && initFrameB64 !== null ? { init_frame: initFrameB64 } : {}),
        };

    // Prefer a pre-warmed standby acceptor socket when available.
    const pool = maps.standby.get(keyHex);
    let standbySlot = null;
    if (pool && pool.length > 0) {
      while (pool.length > 0) {
        const candidate = pool.shift();
        if (this.cleanedSockets.has(candidate.ws)) {
          continue;
        }
        if (this._isExpired(candidate.att)) {
          this._cleanedMark(candidate.ws);
          this._decrementIp(candidate.att.ip);
          this._setAttachment(candidate.ws, null);
          this._safeClose(candidate.ws, 1000, "expired");
          continue;
        }
        if (candidate.regId === mailbox.regId) {
          if (this._sendJson(candidate.ws, incomingMsg)) {
            standbySlot = candidate;
            break;
          }
          this._cleanupSocket(candidate.ws);
          this._safeClose(candidate.ws, 1001, "standby write failed");
        }
      }
      if (pool.length === 0) {
        maps.standby.delete(keyHex);
      }
    }

    if (standbySlot) {
      this._bridgeSockets(
        isV2,
        keyHex,
        connIdB64,
        ws,
        att,
        standbySlot.ws,
        standbySlot.att,
        mailbox.att.fastOpen ? null : initBytes,
        false,
      );
      return;
    }

    // Classic fallback: queue pending dial and notify listener.
    const dialId = this._allocId();
    const storeInit = !mailbox.att.fastOpen && initBytes !== null;
    if (storeInit) {
      this._putInitFrame(dialId, initBytes);
    }

    if (!this._sendJson(mailbox.ws, incomingMsg)) {
      if (storeInit) {
        this._deleteInitFrame(dialId);
      }
      this._cleanupSocket(mailbox.ws);
      this._safeClose(mailbox.ws, 1001, "listener write failed");
      this._closeWithError(ws, "offline");
      return;
    }

    this.awaitingCmd.delete(ws);
    const dialerAtt = {
      state: "dialer_waiting",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      connIdHex,
      connIdB64,
      dialId,
      regId: mailbox.regId,
      epoch: mailbox.att.epoch,
      mailboxFastOpen: Boolean(mailbox.att.fastOpen),
      hasStoredInit: storeInit,
      deadlineMs: this._now() + this.config.acceptTimeoutMs,
    };
    this._setAttachment(ws, dialerAtt);
    maps.pending.set(connIdHex, { ws, att: dialerAtt });
    this._incCount(maps.pendingCounts, keyHex);
  }

  _handleAccept(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    let acceptorBytes;
    let connIdBytes;
    let epoch = null;

    if (isV2) {
      if (
        typeof msg.mailbox_id !== "string" ||
        typeof msg.conn_id !== "string" ||
        typeof msg.sig !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        decodeB64UrlExact(msg.mailbox_id, 32);
        decodeB64UrlExact(msg.conn_id, 16);
        decodeB64UrlExact(msg.sig, 64);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        if (!v2EpochWithinSkew(att.serverEpoch, msg.epoch)) {
          this._closeWithError(ws, "unauthorized");
          return;
        }
        const verified = verifyV2RelayAcceptB64(
          msg.mailbox_id,
          msg.epoch,
          att.host,
          nonceBytes,
          msg.conn_id,
          msg.sig,
        );
        acceptorBytes = verified.subarray(0, 32);
        connIdBytes = verified.subarray(32, 48);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      epoch = msg.epoch;
    } else {
      if (
        typeof msg.pub !== "string" ||
        typeof msg.conn_id !== "string" ||
        typeof msg.sig !== "string"
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        const verified = verifyRelayAcceptV1(
          msg.pub,
          msg.conn_id,
          msg.sig,
          att.host,
          nonceBytes,
        );
        acceptorBytes = verified.subarray(0, 32);
        connIdBytes = verified.subarray(32, 48);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
    }

    const admission = this._admitRegisterOrAccept(
      "accept",
      att.host,
      nonceBytes,
      acceptorBytes,
      auth,
      !isV2,
    );
    if (admission === null) {
      this._closeWithError(ws, "unauthorized");
      return;
    }

    const acceptorKeyHex = bytesToHex(acceptorBytes);
    const connIdHex = bytesToHex(connIdBytes);
    const maps = this._getMaps(isV2);
    const pending = maps.pending.get(connIdHex);
    if (!pending) {
      this._closeWithError(ws, "invalid_request");
      return;
    }
    if (pending.att.keyHex !== acceptorKeyHex || (isV2 && pending.att.epoch !== epoch)) {
      this._closeWithError(ws, "unauthorized");
      return;
    }
    const owner = maps.mailboxes.get(acceptorKeyHex);
    if (!owner || owner.regId !== pending.att.regId || this._isExpired(owner.att)) {
      // The dial's registration has ended or expired: end it, which fails the dial offline.
      if (owner && owner.regId === pending.att.regId) {
        this._expireSocket(owner.ws);
      } else {
        this._failPendingForMailbox(isV2, acceptorKeyHex, pending.att.regId, "offline");
      }
      this._closeWithError(ws, "invalid_request");
      return;
    }
    const ownerMeeting = owner.att.meeting;
    if (
      ownerMeeting
        ? admission.kind !== "delegated" ||
          admission.issuerHex !== ownerMeeting.issuerHex ||
          ownerMeeting.streamUsed
        : admission.kind === "delegated"
    ) {
      this._closeWithError(ws, "unauthorized");
      return;
    }
    if (ownerMeeting) {
      this._pruneMeeting(this._now());
    }
    if (
      ownerMeeting &&
      this._meetingStreamWindowCount(ownerMeeting.issuerHex) >=
        this.config.meeting.issuerWindowAdmits
    ) {
      this._closeWithError(ws, "rate_limited");
      return;
    }
    if ((maps.activeCounts.get(acceptorKeyHex) ?? 0) >= this.config.maxActivePerMailbox) {
      this._closeWithError(ws, "rate_limited");
      return;
    }

    maps.pending.delete(connIdHex);
    this._decCount(maps.pendingCounts, acceptorKeyHex);

    const binaryInject = pending.att.hasStoredInit
      ? this._takeInitFrame(pending.att.dialId)
      : null;

    let meetingStream = null;
    if (ownerMeeting) {
      // The claim spends the registration's one stream before `ready` goes out.
      const claimedMs = this._now();
      ownerMeeting.streamUsed = true;
      this._setAttachment(owner.ws, owner.att);
      this.sql.exec(
        "INSERT INTO meeting_streams (issuer, claimed_ms) VALUES (?, ?)",
        ownerMeeting.issuerHex,
        claimedMs,
      );
      this._failPendingForMailbox(isV2, acceptorKeyHex, owner.regId, "offline");
      meetingStream = {
        issuerHex: ownerMeeting.issuerHex,
        regId: owner.regId,
        registrationDeadlineMs: ownerMeeting.deadlineMs,
        claimedMs,
      };
    }

    this._bridgeSockets(
      isV2,
      acceptorKeyHex,
      msg.conn_id,
      pending.ws,
      pending.att,
      ws,
      att,
      pending.att.mailboxFastOpen ? null : binaryInject,
      true,
      meetingStream,
    );
  }

  _bridgeSockets(
    isV2,
    keyHex,
    connIdB64,
    dialerWs,
    dialerAttPrev,
    acceptorWs,
    acceptorAttPrev,
    binaryInject,
    sendAcceptorReady,
    meetingStream = null,
  ) {
    const readyMsg = { op: "ready", conn_id: connIdB64 };
    if (sendAcceptorReady && !this._sendJson(acceptorWs, readyMsg)) {
      this._cleanupSocket(acceptorWs, 1001, "ready delivery failed");
      this._safeClose(acceptorWs, 1001, "ready delivery failed");
      this._closeWithError(dialerWs, "offline");
      return;
    }

    const bridgeId = this._allocId();
    const nowMs = this._now();

    this.awaitingCmd.delete(dialerWs);
    this.awaitingCmd.delete(acceptorWs);

    const dialerAtt = {
      state: "bridged",
      isV2,
      ip: dialerAttPrev.ip,
      keyHex,
      bridgeId,
      role: "dialer",
      lastActivityMs: nowMs,
      persistedActivityMs: nowMs,
    };
    const acceptorAtt = {
      state: "bridged",
      isV2,
      ip: acceptorAttPrev.ip,
      keyHex,
      bridgeId,
      role: "acceptor",
      lastActivityMs: nowMs,
      persistedActivityMs: nowMs,
    };

    let meetingDeadlineMs;
    if (meetingStream !== null) {
      // `dialerAtt` carries the canonical byte count and stream deadline of the bridge.
      meetingDeadlineMs = Math.min(
        meetingStream.claimedMs + MEETING_STREAM_MAX_MS,
        meetingStream.registrationDeadlineMs,
      );
      dialerAtt.meeting = {
        issuerHex: meetingStream.issuerHex,
        regId: meetingStream.regId,
        deadlineMs: meetingDeadlineMs,
        bytes: 0,
      };
      acceptorAtt.meeting = { issuerHex: meetingStream.issuerHex, regId: meetingStream.regId };
    }

    this._setAttachment(dialerWs, dialerAtt);
    this._setAttachment(acceptorWs, acceptorAtt);

    const maps = this._getMaps(isV2);
    this._incCount(maps.activeCounts, keyHex);
    const bridge = {
      bridgeId,
      isV2,
      keyHex,
      dialerWs,
      acceptorWs,
      dialerAtt,
      acceptorAtt,
      lastActivityMs: nowMs,
    };
    if (meetingStream !== null) {
      bridge.meeting = { issuerHex: meetingStream.issuerHex, regId: meetingStream.regId };
      bridge.meetingDeadlineMs = meetingDeadlineMs;
      bridge.bytes = 0;
    }
    this.bridges.set(bridgeId, bridge);

    if (!this._sendJson(dialerWs, readyMsg)) {
      this._cleanupSocket(dialerWs, 1001, "ready delivery failed");
      this._safeClose(dialerWs, 1001, "ready delivery failed");
      return;
    }

    if (binaryInject !== null && binaryInject.byteLength > 0) {
      try {
        acceptorWs.send(binaryInject);
      } catch {
        this._cleanupSocket(acceptorWs, 1001, "init_frame inject failed");
        this._safeClose(acceptorWs, 1001, "init_frame inject failed");
      }
    }
  }

  async webSocketClose(ws, code, _reason, wasClean) {
    await this.ready;
    if (this.isSharded) {
      await this._cleanupSocketSharded(ws, 1000, "peer closed", { waitSendQueue: true });
    } else {
      this._cleanupSocket(ws);
    }
    const dropped = code === 1006 && wasClean === false;
    this._expireBacklog(ws, dropped ? DROPPED_BACKLOG_MS : this.config.idleTimeoutMs);
    await this._rescheduleAlarm();
  }

  async webSocketError(ws) {
    await this.ready;
    if (this.isSharded) {
      await this._cleanupSocketSharded(ws, 1011, "websocket error");
    } else {
      this._cleanupSocket(ws, 1011, "websocket error");
    }
    this._expireBacklog(ws, DROPPED_BACKLOG_MS);
    await this._rescheduleAlarm();
  }

  async alarm() {
    await this.ready;
    if (this.isSharded) {
      await this._alarmSharded();
      return;
    }
    this.scheduledAlarmMs = null;
    const nowMs = this._now();

    for (const [ws, deadlineMs] of Array.from(this.awaitingCmd.entries())) {
      if (deadlineMs !== undefined && nowMs >= deadlineMs) {
        this._closeWithError(ws, "timeout");
      }
    }

    for (const entry of [...this.v1Pending.values(), ...this.v2Pending.values()]) {
      if (nowMs >= entry.att.deadlineMs) {
        this._closeWithError(entry.ws, "timeout");
      }
    }

    for (const entry of [...this.v1Mailboxes.values(), ...this.v2Mailboxes.values()]) {
      if (typeof entry.att.expiryMs === "number" && nowMs >= entry.att.expiryMs) {
        this._cleanupSocket(entry.ws);
        this._safeClose(entry.ws, 1000, "expired");
      }
    }

    for (const pool of [...this.v1Standby.values(), ...this.v2Standby.values()]) {
      for (const slot of Array.from(pool)) {
        if (typeof slot.att.expiryMs === "number" && nowMs >= slot.att.expiryMs) {
          this._cleanupSocket(slot.ws);
          this._safeClose(slot.ws, 1000, "expired");
        }
      }
    }

    for (const bridge of Array.from(this.bridges.values())) {
      if (bridge.meetingDeadlineMs !== undefined && nowMs >= bridge.meetingDeadlineMs) {
        this._cleanupSocket(bridge.dialerWs, 1000, "meeting stream deadline");
        this._safeClose(bridge.dialerWs, 1000, "meeting stream deadline");
      } else if (nowMs - bridge.lastActivityMs >= this.config.idleTimeoutMs) {
        this._cleanupSocket(bridge.dialerWs, 1000, "idle timeout");
        this._safeClose(bridge.dialerWs, 1000, "idle timeout");
      }
    }

    if (this.config.meeting) {
      this._pruneMeeting(nowMs);
    }
    await this._rescheduleAlarm();
  }

  _initShardedSchema() {
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS shard_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS shard_counters (name TEXT PRIMARY KEY, val INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_mailboxes (ns TEXT NOT NULL, key_hex TEXT NOT NULL, reg_id INTEGER NOT NULL, holder_shard INTEGER NOT NULL, socket_id TEXT NOT NULL, epoch INTEGER, fast_open INTEGER NOT NULL, deadline_ms INTEGER, meeting_issuer_hex TEXT, stream_used INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(ns, key_hex))",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_standby (ns TEXT NOT NULL, key_hex TEXT NOT NULL, reg_id INTEGER NOT NULL, standby_id INTEGER NOT NULL, holder_shard INTEGER NOT NULL, socket_id TEXT NOT NULL, deadline_ms INTEGER, PRIMARY KEY(standby_id))",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_pending (ns TEXT NOT NULL, conn_id_hex TEXT NOT NULL, target_key_hex TEXT NOT NULL, reg_id INTEGER NOT NULL, epoch INTEGER, dialer_shard INTEGER NOT NULL, dialer_socket_id TEXT NOT NULL, fast_open INTEGER NOT NULL, init_frame_b64 TEXT, expires_at_ms INTEGER NOT NULL, PRIMARY KEY(ns, conn_id_hex))",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_conn_index (ns TEXT NOT NULL, conn_id_hex TEXT NOT NULL, target_key_hex TEXT NOT NULL, reg_id INTEGER NOT NULL, epoch INTEGER, expires_at_ms INTEGER NOT NULL, PRIMARY KEY(ns, conn_id_hex))",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_active_streams (ns TEXT NOT NULL, key_hex TEXT NOT NULL, bridge_key TEXT NOT NULL, expires_at_ms INTEGER, PRIMARY KEY(bridge_key))",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_meeting_bindings (key_hex TEXT PRIMARY KEY, issuer_hex TEXT NOT NULL, deadline_ms INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_meeting_live (reg_id INTEGER PRIMARY KEY, issuer_hex TEXT NOT NULL, key_hex TEXT NOT NULL, holder_shard INTEGER NOT NULL, control_open INTEGER NOT NULL, stream_running INTEGER NOT NULL, deadline_ms INTEGER NOT NULL, stream_deadline_ms INTEGER)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS dir_meeting_windows (kind TEXT NOT NULL, issuer_hex TEXT NOT NULL, ts_ms INTEGER NOT NULL, id INTEGER NOT NULL, PRIMARY KEY(kind, issuer_hex, id))",
    );
  }

  _ensureLocalShard(idx) {
    if (this.localShard === null) {
      this.localShard = idx;
      this.sql.exec(
        "INSERT OR REPLACE INTO shard_meta (k, v) VALUES ('local_shard', ?)",
        String(idx),
      );
      return true;
    }
    return this.localShard === idx;
  }

  _allocSocketId() {
    const shard = this.localShard ?? 0;
    return `${shard}:${bytesToHex(this._randomBytes(12))}`;
  }

  _allocShardedCounter(name, scoped = true) {
    const rows = Array.from(
      this.sql.exec("SELECT val FROM shard_counters WHERE name = ?", name),
    );
    const next = (rows.length === 0 ? 0 : Number(rows[0].val)) + 1;
    this.sql.exec(
      "INSERT OR REPLACE INTO shard_counters (name, val) VALUES (?, ?)",
      name,
      next,
    );
    if (!scoped) {
      return next;
    }
    return next * MAX_RELAY_SHARDS + (this.localShard ?? 0);
  }

  async _withKeyLock(lockKey, fn) {
    const prev = this.keyLocks.get(lockKey) ?? Promise.resolve();
    let release;
    const gate = new Promise((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => gate);
    this.keyLocks.set(lockKey, chained);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.keyLocks.get(lockKey) === chained) {
        this.keyLocks.delete(lockKey);
      }
    }
  }

  _shardStub(shardIdx) {
    return this.env.RELAY.get(this.env.RELAY.idFromName(`shard-${shardIdx}`));
  }

  async _callShardJson(shardIdx, path, body) {
    if (shardIdx === this.localShard) {
      return await this._dispatchInternalJson(path, body);
    }
    const stub = this._shardStub(shardIdx);
    const headers = new Headers({
      "content-type": "application/json",
      "x-tendril-target-shard": String(shardIdx),
    });
    const res = await stub.fetch(
      new Request(`http://do.internal${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      }),
    );
    if (!res.ok) {
      throw new Error(`internal RPC ${path} to shard-${shardIdx} failed: ${res.status}`);
    }
    return await res.json();
  }

  async _callShardFrame(shardIdx, socketId, bytes) {
    if (shardIdx === this.localShard) {
      return await this._handleInternalPeerFrame(socketId, bytes);
    }
    const stub = this._shardStub(shardIdx);
    const body = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    const headers = new Headers({
      "content-type": "application/octet-stream",
      "x-tendril-target-shard": String(shardIdx),
      "x-tendril-socket-id": socketId,
    });
    const res = await stub.fetch(
      new Request("http://do.internal/internal/peer/frame", {
        method: "POST",
        headers,
        body,
      }),
    );
    if (!res.ok) {
      throw new Error(`internal frame RPC to shard-${shardIdx} failed: ${res.status}`);
    }
    return await res.json();
  }

  async _handleInternalFetch(request, url) {
    if (!this.isSharded) {
      return new Response("Not Found", { status: 404 });
    }
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }
    const targetHdr = request.headers.get("x-tendril-target-shard");
    if (targetHdr !== null) {
      const idx = parseShardIndexHeader(targetHdr, this.shardCount);
      if (idx === null || !this._ensureLocalShard(idx)) {
        return new Response("Shard index mismatch", { status: 400 });
      }
    }

    let result;
    if (url.pathname === "/internal/peer/frame") {
      const socketId = request.headers.get("x-tendril-socket-id") ?? "";
      const bytes = new Uint8Array(await request.arrayBuffer());
      result = await this._handleInternalPeerFrame(socketId, bytes);
    } else {
      let body;
      try {
        body = await request.json();
      } catch {
        return new Response("Bad Request", { status: 400 });
      }
      if (!isPlainObject(body)) {
        return new Response("Bad Request", { status: 400 });
      }
      result = await this._dispatchInternalJson(url.pathname, body);
    }
    await this._rescheduleAlarm();
    return new Response(JSON.stringify(result), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }

  async _dispatchInternalJson(path, body) {
    switch (path) {
      case "/internal/dir/register":
        return await this._dirRegister(body);
      case "/internal/dir/unregister":
        return await this._dirUnregister(body);
      case "/internal/dir/standby":
        return await this._dirStandby(body);
      case "/internal/dir/standby_remove":
        return this._dirStandbyRemove(body);
      case "/internal/dir/dial":
        return await this._dirDial(body);
      case "/internal/dir/dial_withdraw":
        return await this._dirDialWithdraw(body);
      case "/internal/dir/accept":
        return await this._dirAccept(body);
      case "/internal/dir/stream_close":
        return await this._dirStreamClose(body);
      case "/internal/dir/conn_put":
        return this._dirConnPut(body);
      case "/internal/dir/conn_lookup":
        return this._dirConnLookup(body);
      case "/internal/dir/conn_delete":
        return this._dirConnDelete(body);
      case "/internal/dir/meeting_admit":
        return this._dirMeetingAdmit(body);
      case "/internal/dir/meeting_control_closed":
        return this._dirMeetingControlClosed(body);
      case "/internal/dir/meeting_stream_claim":
        return this._dirMeetingStreamClaim(body);
      case "/internal/dir/meeting_stream_rollback":
        return this._dirMeetingStreamRollback(body);
      case "/internal/dir/meeting_stream_closed":
        return this._dirMeetingStreamClosed(body);
      case "/internal/peer/displace":
        return this._peerDisplace(body);
      case "/internal/peer/incoming":
        return this._peerIncoming(body);
      case "/internal/peer/standby_activate":
        return this._peerStandbyActivate(body);
      case "/internal/peer/dial_claim":
        return this._peerDialClaim(body);
      case "/internal/peer/dial_ready":
        return this._peerDialReady(body);
      case "/internal/peer/dial_fail":
        return this._peerDialFail(body);
      case "/internal/peer/close":
        return await this._peerClose(body);
      default:
        return { ok: false, error: "not_found" };
    }
  }

  _hydrateCrossShardBridge(ws, att, expiredBridges) {
    const meeting = att.meeting;
    if (
      meeting !== undefined &&
      (!isPlainObject(meeting) ||
        !Number.isFinite(meeting.deadlineMs) ||
        this._now() >= meeting.deadlineMs)
    ) {
      this._cleanedMark(ws);
      if (typeof att.socketId === "string") {
        this.socketsById.delete(att.socketId);
      }
      this._decrementIp(att.ip);
      this._setAttachment(ws, null);
      this._safeClose(ws, 1000, "meeting stream deadline");
      expiredBridges.push({
        peerShard: att.peerShard,
        peerSocketId: att.peerSocketId,
        ownerShard: att.ownerShard,
        bridgeKey: att.bridgeKey,
        meeting:
          isPlainObject(meeting) &&
          typeof meeting.issuerHex === "string" &&
          typeof meeting.regId === "number"
            ? { issuerHex: meeting.issuerHex, regId: meeting.regId }
            : null,
      });
      return;
    }
    const maps = this._getMaps(Boolean(att.isV2));
    this._incCount(maps.activeCounts, att.keyHex);
    const bridge = {
      bridgeId: att.bridgeId,
      bridgeKey: att.bridgeKey,
      isCrossShard: true,
      isV2: Boolean(att.isV2),
      keyHex: att.keyHex,
      localWs: ws,
      localAtt: att,
      peerShard: att.peerShard,
      peerSocketId: att.peerSocketId,
      ownerShard: att.ownerShard,
      lastActivityMs: att.lastActivityMs ?? 0,
      sentBytes: 0,
      deliveredBytes: 0,
      closing: false,
      sendQueue: Promise.resolve(),
    };
    if (meeting !== undefined) {
      const persistedSent = Number.isSafeInteger(meeting.sentBytes) ? meeting.sentBytes : 0;
      const persistedDelivered = Number.isSafeInteger(meeting.deliveredBytes)
        ? meeting.deliveredBytes
        : 0;
      meeting.sentBytes = persistedSent;
      meeting.deliveredBytes = persistedDelivered;
      bridge.meeting = {
        issuerHex: meeting.issuerHex,
        regId: meeting.regId,
        ownerI: meeting.ownerI,
      };
      bridge.meetingDeadlineMs = meeting.deadlineMs;
      const dirtySent = Boolean(meeting.dirtySent);
      const dirtyDelivered = Boolean(meeting.dirtyDelivered);
      bridge.sentBytes = persistedSent + (dirtySent ? MEETING_BYTES_PERSIST_STEP : 0);
      bridge.deliveredBytes =
        persistedDelivered + (dirtyDelivered ? MEETING_BYTES_PERSIST_STEP : 0);
      if (dirtySent || dirtyDelivered) {
        meeting.sentBytes = bridge.sentBytes;
        meeting.deliveredBytes = bridge.deliveredBytes;
        meeting.dirtySent = false;
        meeting.dirtyDelivered = false;
        this._setAttachment(ws, att);
      }
    }
    this.bridges.set(att.bridgeId, bridge);
  }

  _considerShardedDeadlines(consider) {
    const queries = [
      ["SELECT MIN(deadline_ms) AS m FROM dir_mailboxes WHERE deadline_ms IS NOT NULL", 0],
      ["SELECT MIN(deadline_ms) AS m FROM dir_standby WHERE deadline_ms IS NOT NULL", 0],
      ["SELECT MIN(expires_at_ms) AS m FROM dir_pending", 0],
      ["SELECT MIN(expires_at_ms) AS m FROM dir_conn_index", 0],
      ["SELECT MIN(deadline_ms) AS m FROM dir_meeting_bindings", 0],
      ["SELECT MIN(deadline_ms) AS m FROM dir_meeting_live", 0],
      ["SELECT MIN(stream_deadline_ms) AS m FROM dir_meeting_live WHERE stream_running = 1 AND stream_deadline_ms IS NOT NULL", 0],
      ["SELECT MIN(ts_ms) AS m FROM dir_meeting_windows WHERE kind = 'admit'", MEETING_ISSUER_WINDOW_MS],
      ["SELECT MIN(ts_ms) AS m FROM dir_meeting_windows WHERE kind = 'stream'", MEETING_STREAM_WINDOW_MS],
      ["SELECT MIN(expires_at_ms) AS m FROM dir_active_streams WHERE expires_at_ms IS NOT NULL", 0],
    ];
    for (const [sql, offset] of queries) {
      const rows = Array.from(this.sql.exec(sql));
      const val = rows.length > 0 ? rows[0].m : null;
      if (val !== null && val !== undefined) {
        consider(Number(val) + offset);
      }
    }
  }

  _enqueueBridgeSend(bridge, task) {
    const next = bridge.sendQueue.then(task, task);
    bridge.sendQueue = next.catch(() => {});
    return next;
  }

  _persistMeetingBytesIfNeeded(bridge, force = false) {
    if (!bridge.meeting) {
      return;
    }
    const m = bridge.localAtt.meeting;
    if (
      force ||
      bridge.sentBytes - m.sentBytes >= MEETING_BYTES_PERSIST_STEP ||
      bridge.deliveredBytes - m.deliveredBytes >= MEETING_BYTES_PERSIST_STEP
    ) {
      m.sentBytes = bridge.sentBytes;
      m.deliveredBytes = bridge.deliveredBytes;
      m.dirtySent = false;
      m.dirtyDelivered = false;
      this._setAttachment(bridge.localWs, bridge.localAtt);
    }
  }

  _markMeetingDirty(bridge, field) {
    if (!bridge.meeting) {
      return;
    }
    const m = bridge.localAtt.meeting;
    if (!m[field]) {
      m[field] = true;
      this._setAttachment(bridge.localWs, bridge.localAtt);
    }
  }

  async _safeCallBestEffort(shardIdx, path, body) {
    try {
      await this._callShardJson(shardIdx, path, body);
    } catch {
      // Peer or owner shard unavailable; expiry alarms reclaim remaining state.
    }
  }

  async _runDirCleanupEffects(effects) {
    for (const p of effects.pendings ?? []) {
      await this._safeCallBestEffort(
        ownerShardFromHex(p.conn_id_hex, this.shardCount, connDomain(p.ns)),
        "/internal/dir/conn_delete",
        { ns: p.ns, connIdHex: p.conn_id_hex },
      );
      await this._safeCallBestEffort(p.dialer_shard, "/internal/peer/dial_fail", {
        socketId: p.dialer_socket_id,
        code: effects.pendingErrorCode ?? "offline",
      });
    }
    for (const sb of effects.standbys ?? []) {
      await this._safeCallBestEffort(sb.holder_shard, "/internal/peer/close", {
        socketId: sb.socket_id,
        code: 1000,
        reason: effects.standbyReason ?? "listener closed",
      });
    }
    if (effects.meetingControlClosed) {
      const { issuerHex, regId } = effects.meetingControlClosed;
      await this._safeCallBestEffort(
        ownerShardFromHex(issuerHex, this.shardCount, HRW_DOMAINS.ISSUER_V1),
        "/internal/dir/meeting_control_closed",
        { regId },
      );
    }
    if (effects.displace) {
      await this._safeCallBestEffort(effects.displace.holderShard, "/internal/peer/displace", {
        socketId: effects.displace.socketId,
        regId: effects.displace.regId,
        notifyReplaced: effects.displace.notifyReplaced,
      });
    }
  }

  _collectAndDeleteDirMailboxState(ns, keyHex, regId) {
    const standbys = Array.from(
      this.sql.exec(
        "SELECT holder_shard, socket_id FROM dir_standby WHERE ns = ? AND key_hex = ? AND reg_id = ?",
        ns,
        keyHex,
        regId,
      ),
    );
    this.sql.exec(
      "DELETE FROM dir_standby WHERE ns = ? AND key_hex = ? AND reg_id = ?",
      ns,
      keyHex,
      regId,
    );
    const pendings = Array.from(
      this.sql.exec(
        "SELECT ns, conn_id_hex, dialer_shard, dialer_socket_id FROM dir_pending WHERE ns = ? AND target_key_hex = ? AND reg_id = ?",
        ns,
        keyHex,
        regId,
      ),
    );
    this.sql.exec(
      "DELETE FROM dir_pending WHERE ns = ? AND target_key_hex = ? AND reg_id = ?",
      ns,
      keyHex,
      regId,
    );
    return { standbys, pendings };
  }

  _pruneDirMeetingBindings(nowMs) {
    this.sql.exec("DELETE FROM dir_meeting_bindings WHERE deadline_ms <= ?", nowMs);
  }

  async _flushExpiredHydratedBridges() {
    if (this.pendingExpiredBridges.length === 0) {
      return;
    }
    const pending = this.pendingExpiredBridges.splice(0, this.pendingExpiredBridges.length);
    for (const exp of pending) {
      if (typeof exp.peerShard === "number" && typeof exp.peerSocketId === "string") {
        await this._safeCallBestEffort(exp.peerShard, "/internal/peer/close", {
          socketId: exp.peerSocketId,
          code: 1000,
          reason: "meeting stream deadline",
        });
      }
      if (typeof exp.ownerShard === "number" && typeof exp.bridgeKey === "string") {
        await this._safeCallBestEffort(exp.ownerShard, "/internal/dir/stream_close", {
          bridgeKey: exp.bridgeKey,
          meeting: exp.meeting,
        });
      }
    }
  }

  _getOrCreatePromotionWaiter(socketId) {
    let waiter = this.promotionWaiters.get(socketId);
    if (!waiter) {
      let resolve;
      const promise = new Promise((res) => {
        resolve = res;
      });
      waiter = { promise, resolve };
      this.promotionWaiters.set(socketId, waiter);
    }
    return waiter;
  }

  _resolvePromotionWaiter(socketId, promoted) {
    const waiter = this.promotionWaiters.get(socketId);
    if (waiter) {
      this.promotionWaiters.delete(socketId);
      waiter.resolve(Boolean(promoted));
    }
  }

  async _purgeExpiredMailboxesSharded() {
    for (const entry of [...this.v1Mailboxes.values(), ...this.v2Mailboxes.values()]) {
      if (this._isExpired(entry.att)) {
        await this._cleanupSocketSharded(entry.ws);
        this._safeClose(entry.ws, 1000, "expired");
      }
    }
  }

  _pruneDirMeetingOwner(nowMs) {
    this.sql.exec(
      "UPDATE dir_meeting_live SET stream_running = 0, stream_deadline_ms = NULL WHERE stream_deadline_ms IS NOT NULL AND stream_deadline_ms <= ?",
      nowMs,
    );
    this.sql.exec(
      "DELETE FROM dir_meeting_live WHERE deadline_ms <= ? OR (control_open = 0 AND stream_running = 0)",
      nowMs,
    );
    this.sql.exec(
      "DELETE FROM dir_meeting_windows WHERE kind = 'admit' AND ts_ms <= ?",
      nowMs - MEETING_ISSUER_WINDOW_MS,
    );
    this.sql.exec(
      "DELETE FROM dir_meeting_windows WHERE kind = 'stream' AND ts_ms <= ?",
      nowMs - MEETING_STREAM_WINDOW_MS,
    );
  }

  _dirCountActiveStreams(ns, keyHex, nowMs) {
    this.sql.exec(
      "DELETE FROM dir_active_streams WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?",
      nowMs,
    );
    const rows = Array.from(
      this.sql.exec(
        "SELECT COUNT(*) AS c FROM dir_active_streams WHERE ns = ? AND key_hex = ?",
        ns,
        keyHex,
      ),
    );
    return rows.length === 0 ? 0 : Number(rows[0].c);
  }

  _dirCountPending(ns, keyHex, nowMs) {
    const expired = Array.from(
      this.sql.exec(
        "SELECT ns, conn_id_hex, dialer_shard, dialer_socket_id FROM dir_pending WHERE ns = ? AND target_key_hex = ? AND expires_at_ms <= ?",
        ns,
        keyHex,
        nowMs,
      ),
    );
    if (expired.length > 0) {
      this.sql.exec(
        "DELETE FROM dir_pending WHERE ns = ? AND target_key_hex = ? AND expires_at_ms <= ?",
        ns,
        keyHex,
        nowMs,
      );
    }
    const rows = Array.from(
      this.sql.exec(
        "SELECT COUNT(*) AS c FROM dir_pending WHERE ns = ? AND target_key_hex = ?",
        ns,
        keyHex,
      ),
    );
    return { count: rows.length === 0 ? 0 : Number(rows[0].c), expired };
  }

  _dirGetMailbox(ns, keyHex) {
    const rows = Array.from(
      this.sql.exec("SELECT * FROM dir_mailboxes WHERE ns = ? AND key_hex = ?", ns, keyHex),
    );
    return rows.length === 0 ? null : rows[0];
  }

  _dirIsExpiredRow(deadlineMs, nowMs) {
    return deadlineMs !== null && deadlineMs !== undefined && nowMs >= Number(deadlineMs);
  }

  async _dirRegister(body) {
    const {
      ns,
      keyHex,
      holderShard,
      socketId,
      epoch,
      fastOpen,
      deadlineMs,
      delegated,
      atLocalCapacity,
    } = body;
    let effects = null;
    const response = await this._withKeyLock(`${ns}:${keyHex}`, async () => {
      const nowMs = this._now();
      const prev = this._dirGetMailbox(ns, keyHex);
      const prevExpired = prev !== null && this._dirIsExpiredRow(prev.deadline_ms, nowMs);
      const livePrev = prev && !prevExpired ? prev : null;

      let regId;
      if (ns === "v1" && this.config.meeting) {
        this._pruneDirMeetingBindings(nowMs);
        const bindRows = Array.from(
          this.sql.exec("SELECT issuer_hex FROM dir_meeting_bindings WHERE key_hex = ?", keyHex),
        );
        const boundIssuer = bindRows.length === 0 ? null : String(bindRows[0].issuer_hex);
        if (!delegated) {
          if (boundIssuer !== null) {
            return { ok: false, error: "unauthorized" };
          }
        } else {
          if (
            (boundIssuer !== null && boundIssuer !== delegated.issuerHex) ||
            (livePrev && livePrev.meeting_issuer_hex === null)
          ) {
            return { ok: false, error: "unauthorized" };
          }
          regId = this._allocShardedCounter("reg");
          const replaceRegId =
            livePrev && livePrev.meeting_issuer_hex === delegated.issuerHex
              ? Number(livePrev.reg_id)
              : null;
          const admitRes = await this._callShardJson(
            ownerShardFromHex(delegated.issuerHex, this.shardCount, HRW_DOMAINS.ISSUER_V1),
            "/internal/dir/meeting_admit",
            {
              issuerHex: delegated.issuerHex,
              keyHex,
              regId,
              holderShard,
              deadlineMs,
              replaceRegId,
              dryRun: Boolean(atLocalCapacity),
            },
          );
          if (!admitRes.ok) {
            return { ok: false, error: admitRes.error ?? "rate_limited" };
          }
        }
      }

      if (atLocalCapacity) {
        return { ok: false, error: "capacity_exceeded" };
      }

      if (regId === undefined) {
        regId = this._allocShardedCounter("reg");
      }

      if (prev) {
        const cleaned = this._collectAndDeleteDirMailboxState(ns, keyHex, Number(prev.reg_id));
        effects = {
          standbys: cleaned.standbys,
          pendings: cleaned.pendings,
          pendingErrorCode: "offline",
          standbyReason: prevExpired ? "expired" : "listener closed",
          meetingControlClosed:
            prev.meeting_issuer_hex !== null
              ? { issuerHex: String(prev.meeting_issuer_hex), regId: Number(prev.reg_id) }
              : null,
          displace: {
            holderShard: Number(prev.holder_shard),
            socketId: String(prev.socket_id),
            regId: Number(prev.reg_id),
            notifyReplaced: !prevExpired,
          },
        };
      }

      this.sql.exec(
        "INSERT OR REPLACE INTO dir_mailboxes (ns, key_hex, reg_id, holder_shard, socket_id, epoch, fast_open, deadline_ms, meeting_issuer_hex, stream_used) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
        ns,
        keyHex,
        regId,
        holderShard,
        socketId,
        epoch ?? null,
        fastOpen && !delegated ? 1 : 0,
        deadlineMs ?? null,
        delegated ? delegated.issuerHex : null,
      );
      if (delegated) {
        this.sql.exec(
          "INSERT OR REPLACE INTO dir_meeting_bindings (key_hex, issuer_hex, deadline_ms) VALUES (?, ?, ?)",
          keyHex,
          delegated.issuerHex,
          deadlineMs,
        );
      }
      return { ok: true, regId };
    });

    if (effects) {
      await this._runDirCleanupEffects(effects);
    }
    return response;
  }

  async _dirUnregister(body) {
    const { ns, keyHex, regId, socketId } = body;
    let effects = null;
    await this._withKeyLock(`${ns}:${keyHex}`, async () => {
      const cur = this._dirGetMailbox(ns, keyHex);
      if (
        !cur ||
        Number(cur.reg_id) !== regId ||
        (socketId !== undefined && String(cur.socket_id) !== socketId)
      ) {
        return;
      }
      this.sql.exec(
        "DELETE FROM dir_mailboxes WHERE ns = ? AND key_hex = ? AND reg_id = ?",
        ns,
        keyHex,
        regId,
      );
      const cleaned = this._collectAndDeleteDirMailboxState(ns, keyHex, regId);
      effects = {
        standbys: cleaned.standbys,
        pendings: cleaned.pendings,
        pendingErrorCode: "offline",
        standbyReason: "listener closed",
        meetingControlClosed:
          cur.meeting_issuer_hex !== null
            ? { issuerHex: String(cur.meeting_issuer_hex), regId }
            : null,
      };
    });
    if (effects) {
      await this._runDirCleanupEffects(effects);
    }
    return { ok: true };
  }

  async _dirStandby(body) {
    const { ns, keyHex, epoch, holderShard, socketId, deadlineMs } = body;
    let effects = null;
    const expiredStandbys = [];
    const response = await this._withKeyLock(`${ns}:${keyHex}`, async () => {
      const nowMs = this._now();
      const mb = this._dirGetMailbox(ns, keyHex);
      if (mb && this._dirIsExpiredRow(mb.deadline_ms, nowMs)) {
        this.sql.exec(
          "DELETE FROM dir_mailboxes WHERE ns = ? AND key_hex = ? AND reg_id = ?",
          ns,
          keyHex,
          Number(mb.reg_id),
        );
        const cleaned = this._collectAndDeleteDirMailboxState(ns, keyHex, Number(mb.reg_id));
        effects = {
          standbys: cleaned.standbys,
          pendings: cleaned.pendings,
          pendingErrorCode: "offline",
          standbyReason: "expired",
          meetingControlClosed:
            mb.meeting_issuer_hex !== null
              ? { issuerHex: String(mb.meeting_issuer_hex), regId: Number(mb.reg_id) }
              : null,
          displace: {
            holderShard: Number(mb.holder_shard),
            socketId: String(mb.socket_id),
            regId: Number(mb.reg_id),
            notifyReplaced: false,
          },
        };
        return { ok: false, error: "offline" };
      }
      if (!mb || (ns === "v2" && Number(mb.epoch) !== epoch)) {
        return { ok: false, error: "offline" };
      }
      if (mb.meeting_issuer_hex !== null) {
        return { ok: false, error: "unauthorized" };
      }
      const regId = Number(mb.reg_id);
      const rows = Array.from(
        this.sql.exec("SELECT * FROM dir_standby WHERE ns = ? AND key_hex = ?", ns, keyHex),
      );
      let liveCount = 0;
      for (const row of rows) {
        if (Number(row.reg_id) !== regId || this._dirIsExpiredRow(row.deadline_ms, nowMs)) {
          this.sql.exec("DELETE FROM dir_standby WHERE standby_id = ?", Number(row.standby_id));
          expiredStandbys.push({ holder_shard: Number(row.holder_shard), socket_id: String(row.socket_id) });
        } else {
          liveCount += 1;
        }
      }
      if (liveCount >= this.constants.max_standby_per_mailbox) {
        return { ok: false, error: "rate_limited" };
      }
      const standbyId = this._allocShardedCounter("standby");
      const effectiveDeadline = earliestMs(
        mb.deadline_ms === null ? null : Number(mb.deadline_ms),
        deadlineMs ?? null,
      );
      this.sql.exec(
        "INSERT INTO dir_standby (ns, key_hex, reg_id, standby_id, holder_shard, socket_id, deadline_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
        ns,
        keyHex,
        regId,
        standbyId,
        holderShard,
        socketId,
        effectiveDeadline ?? null,
      );
      return { ok: true, regId, standbyId, deadlineMs: effectiveDeadline };
    });

    if (effects) {
      await this._runDirCleanupEffects(effects);
    }
    for (const sb of expiredStandbys) {
      await this._safeCallBestEffort(sb.holder_shard, "/internal/peer/close", {
        socketId: sb.socket_id,
        code: 1000,
        reason: "expired",
      });
    }
    return response;
  }

  _dirStandbyRemove(body) {
    const { ns, keyHex, standbyId } = body;
    this.sql.exec(
      "DELETE FROM dir_standby WHERE ns = ? AND key_hex = ? AND standby_id = ?",
      ns,
      keyHex,
      standbyId,
    );
    return { ok: true };
  }

  async _dirDial(body) {
    const {
      ns,
      keyHex,
      targetB64,
      connIdHex,
      connIdB64,
      epoch,
      dialNonce,
      dialToken,
      initFrameB64,
      dialerShard,
      dialerSocketId,
    } = body;
    let effects = null;
    const expiredPendings = [];
    const expiredStandbys = [];
    const response = await this._withKeyLock(`${ns}:${keyHex}`, async () => {
      const nowMs = this._now();
      if (ns === "v1" && this.config.meeting) {
        this._pruneDirMeetingBindings(nowMs);
      }
      const mb = this._dirGetMailbox(ns, keyHex);
      if (mb && this._dirIsExpiredRow(mb.deadline_ms, nowMs)) {
        this.sql.exec(
          "DELETE FROM dir_mailboxes WHERE ns = ? AND key_hex = ? AND reg_id = ?",
          ns,
          keyHex,
          Number(mb.reg_id),
        );
        const cleaned = this._collectAndDeleteDirMailboxState(ns, keyHex, Number(mb.reg_id));
        effects = {
          standbys: cleaned.standbys,
          pendings: cleaned.pendings,
          pendingErrorCode: "offline",
          standbyReason: "expired",
          meetingControlClosed:
            mb.meeting_issuer_hex !== null
              ? { issuerHex: String(mb.meeting_issuer_hex), regId: Number(mb.reg_id) }
              : null,
          displace: {
            holderShard: Number(mb.holder_shard),
            socketId: String(mb.socket_id),
            regId: Number(mb.reg_id),
            notifyReplaced: false,
          },
        };
        return { ok: false, error: "offline" };
      }
      if (!mb || (ns === "v2" && Number(mb.epoch) !== epoch)) {
        return { ok: false, error: "offline" };
      }
      if (mb.meeting_issuer_hex !== null) {
        if (Number(mb.stream_used) === 1) {
          return { ok: false, error: "offline" };
        }
        if (initFrameB64 !== null && initFrameB64 !== undefined) {
          return { ok: false, error: "bad_request" };
        }
      }
      const activeCount = this._dirCountActiveStreams(ns, keyHex, nowMs);
      const pendingInfo = this._dirCountPending(ns, keyHex, nowMs);
      expiredPendings.push(...pendingInfo.expired);
      if (
        activeCount >= this.config.maxActivePerMailbox ||
        pendingInfo.count >= this.config.maxPendingPerMailbox
      ) {
        return { ok: false, error: "rate_limited" };
      }
      const dupRows = Array.from(
        this.sql.exec(
          "SELECT expires_at_ms FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        ),
      );
      if (dupRows.length > 0 && Number(dupRows[0].expires_at_ms) > nowMs) {
        return { ok: false, error: "invalid_request" };
      }

      const mbFastOpen = Number(mb.fast_open) === 1;
      const mbRegId = Number(mb.reg_id);
      const mbEpoch = mb.epoch === null ? null : Number(mb.epoch);
      const incomingMsg =
        ns === "v2"
          ? {
              op: "incoming",
              mailbox_id: targetB64,
              epoch: mbEpoch,
              conn_id: connIdB64,
              dial_nonce: dialNonce,
              dial_token: dialToken,
              ...(mbFastOpen && initFrameB64 ? { init_frame: initFrameB64 } : {}),
            }
          : {
              op: "incoming",
              conn_id: connIdB64,
              ...(mbFastOpen && initFrameB64 ? { init_frame: initFrameB64 } : {}),
            };

      const candidates = Array.from(
        this.sql.exec(
          "SELECT * FROM dir_standby WHERE ns = ? AND key_hex = ? AND reg_id = ? ORDER BY standby_id ASC",
          ns,
          keyHex,
          mbRegId,
        ),
      );
      for (const candidate of candidates) {
        this.sql.exec("DELETE FROM dir_standby WHERE standby_id = ?", Number(candidate.standby_id));
        if (this._dirIsExpiredRow(candidate.deadline_ms, nowMs)) {
          expiredStandbys.push({
            holder_shard: Number(candidate.holder_shard),
            socket_id: String(candidate.socket_id),
          });
          continue;
        }
        const bridgeKey = `${this.localShard}:${bytesToHex(this._randomBytes(12))}`;
        let activated = { ok: false };
        try {
          activated = await this._callShardJson(
            Number(candidate.holder_shard),
            "/internal/peer/standby_activate",
            {
              ns,
              keyHex,
              regId: mbRegId,
              standbyId: Number(candidate.standby_id),
              socketId: String(candidate.socket_id),
              incomingMsg,
              injectInitFrameB64: !mbFastOpen ? initFrameB64 ?? null : null,
              peerShard: dialerShard,
              peerSocketId: dialerSocketId,
              bridgeKey,
              connIdB64,
              ownerShard: this.localShard,
            },
          );
        } catch {
          activated = { ok: false };
        }
        if (activated.ok) {
          this.sql.exec(
            "INSERT OR REPLACE INTO dir_active_streams (ns, key_hex, bridge_key, expires_at_ms) VALUES (?, ?, ?, NULL)",
            ns,
            keyHex,
            bridgeKey,
          );
          return {
            ok: true,
            mode: "standby",
            bridgeKey,
            peerShard: Number(candidate.holder_shard),
            peerSocketId: String(candidate.socket_id),
            regId: mbRegId,
          };
        }
      }

      const expiresAtMs = nowMs + this.config.acceptTimeoutMs;
      this.sql.exec(
        "INSERT OR REPLACE INTO dir_pending (ns, conn_id_hex, target_key_hex, reg_id, epoch, dialer_shard, dialer_socket_id, fast_open, init_frame_b64, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ns,
        connIdHex,
        keyHex,
        mbRegId,
        mbEpoch,
        dialerShard,
        dialerSocketId,
        mbFastOpen ? 1 : 0,
        !mbFastOpen ? initFrameB64 ?? null : null,
        expiresAtMs,
      );
      const ownerCid = ownerShardFromHex(connIdHex, this.shardCount, connDomain(ns));
      let putRes;
      try {
        putRes = await this._callShardJson(ownerCid, "/internal/dir/conn_put", {
          ns,
          connIdHex,
          targetKeyHex: keyHex,
          regId: mbRegId,
          epoch: mbEpoch,
          expiresAtMs,
        });
      } catch {
        this.sql.exec(
          "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        );
        return { ok: false, error: "offline" };
      }
      if (!putRes.ok) {
        this.sql.exec(
          "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        );
        return { ok: false, error: putRes.error ?? "invalid_request" };
      }

      let delivered = { ok: false };
      try {
        delivered = await this._callShardJson(
          Number(mb.holder_shard),
          "/internal/peer/incoming",
          {
            socketId: String(mb.socket_id),
            regId: mbRegId,
            incomingMsg,
          },
        );
      } catch {
        delivered = { ok: false };
      }
      if (!delivered.ok) {
        this.sql.exec(
          "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        );
        await this._safeCallBestEffort(ownerCid, "/internal/dir/conn_delete", { ns, connIdHex });
        this.sql.exec(
          "DELETE FROM dir_mailboxes WHERE ns = ? AND key_hex = ? AND reg_id = ?",
          ns,
          keyHex,
          mbRegId,
        );
        const cleaned = this._collectAndDeleteDirMailboxState(ns, keyHex, mbRegId);
        effects = {
          standbys: cleaned.standbys,
          pendings: cleaned.pendings,
          pendingErrorCode: "offline",
          standbyReason: "listener closed",
          meetingControlClosed:
            mb.meeting_issuer_hex !== null
              ? { issuerHex: String(mb.meeting_issuer_hex), regId: mbRegId }
              : null,
        };
        return { ok: false, error: "offline" };
      }

      return {
        ok: true,
        mode: "pending",
        regId: mbRegId,
        epoch: mbEpoch,
        expiresAtMs,
        mailboxFastOpen: mbFastOpen,
      };
    });

    if (effects) {
      await this._runDirCleanupEffects(effects);
    }
    if (expiredPendings.length > 0) {
      await this._runDirCleanupEffects({ pendings: expiredPendings, pendingErrorCode: "timeout" });
    }
    for (const sb of expiredStandbys) {
      await this._safeCallBestEffort(sb.holder_shard, "/internal/peer/close", {
        socketId: sb.socket_id,
        code: 1000,
        reason: "expired",
      });
    }
    return response;
  }

  async _dirDialWithdraw(body) {
    const { ns, keyHex, connIdHex, dialerSocketId } = body;
    let deleted = false;
    await this._withKeyLock(`${ns}:${keyHex}`, async () => {
      const rows = Array.from(
        this.sql.exec(
          "SELECT dialer_socket_id FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        ),
      );
      if (rows.length > 0 && String(rows[0].dialer_socket_id) === dialerSocketId) {
        this.sql.exec(
          "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        );
        deleted = true;
      }
    });
    if (deleted) {
      await this._safeCallBestEffort(
        ownerShardFromHex(connIdHex, this.shardCount, connDomain(ns)),
        "/internal/dir/conn_delete",
        { ns, connIdHex },
      );
    }
    return { ok: true, deleted };
  }

  async _dirAccept(body) {
    const {
      ns,
      acceptorKeyHex,
      connIdHex,
      connIdB64,
      epoch,
      acceptorShard,
      acceptorSocketId,
      admission,
    } = body;
    let effects = null;
    const ownerCid = ownerShardFromHex(connIdHex, this.shardCount, connDomain(ns));

    const response = await this._withKeyLock(`${ns}:${acceptorKeyHex}`, async () => {
      const nowMs = this._now();
      const rows = Array.from(
        this.sql.exec(
          "SELECT * FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        ),
      );
      if (rows.length > 0 && Number(rows[0].expires_at_ms) <= nowMs) {
        const exp = rows[0];
        this.sql.exec(
          "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        );
        effects = {
          pendings: [
            {
              ns,
              conn_id_hex: connIdHex,
              dialer_shard: Number(exp.dialer_shard),
              dialer_socket_id: String(exp.dialer_socket_id),
            },
          ],
          pendingErrorCode: "timeout",
        };
        return { ok: false, error: "invalid_request" };
      }

      if (rows.length === 0) {
        const lookup = await this._callShardJson(ownerCid, "/internal/dir/conn_lookup", {
          ns,
          connIdHex,
        });
        return { ok: false, error: lookup.exists ? "unauthorized" : "invalid_request" };
      }

      const pending = rows[0];
      if (
        String(pending.target_key_hex) !== acceptorKeyHex ||
        (ns === "v2" && Number(pending.epoch) !== epoch)
      ) {
        return { ok: false, error: "unauthorized" };
      }

      const mb = this._dirGetMailbox(ns, acceptorKeyHex);
      if (
        !mb ||
        Number(mb.reg_id) !== Number(pending.reg_id) ||
        this._dirIsExpiredRow(mb.deadline_ms, nowMs)
      ) {
        if (mb && Number(mb.reg_id) === Number(pending.reg_id)) {
          this.sql.exec(
            "DELETE FROM dir_mailboxes WHERE ns = ? AND key_hex = ? AND reg_id = ?",
            ns,
            acceptorKeyHex,
            Number(mb.reg_id),
          );
          const cleaned = this._collectAndDeleteDirMailboxState(
            ns,
            acceptorKeyHex,
            Number(mb.reg_id),
          );
          effects = {
            standbys: cleaned.standbys,
            pendings: cleaned.pendings,
            pendingErrorCode: "offline",
            standbyReason: "expired",
            meetingControlClosed:
              mb.meeting_issuer_hex !== null
                ? { issuerHex: String(mb.meeting_issuer_hex), regId: Number(mb.reg_id) }
                : null,
            displace: {
              holderShard: Number(mb.holder_shard),
              socketId: String(mb.socket_id),
              regId: Number(mb.reg_id),
              notifyReplaced: false,
            },
          };
        } else {
          this.sql.exec(
            "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
            ns,
            connIdHex,
          );
          effects = {
            pendings: [
              {
                ns,
                conn_id_hex: connIdHex,
                dialer_shard: Number(pending.dialer_shard),
                dialer_socket_id: String(pending.dialer_socket_id),
              },
            ],
            pendingErrorCode: "offline",
          };
        }
        return { ok: false, error: "invalid_request" };
      }

      const isDelegatedMb = mb.meeting_issuer_hex !== null;
      if (isDelegatedMb) {
        if (
          admission.kind !== "delegated" ||
          admission.issuerHex !== String(mb.meeting_issuer_hex) ||
          Number(mb.stream_used) === 1
        ) {
          return { ok: false, error: "unauthorized" };
        }
      } else if (admission.kind === "delegated") {
        return { ok: false, error: "unauthorized" };
      }

      let meetingClaim = null;
      let meetingInfo = null;
      const mbRegId = Number(mb.reg_id);
      if (isDelegatedMb) {
        const issuerHex = String(mb.meeting_issuer_hex);
        const ownerI = ownerShardFromHex(issuerHex, this.shardCount, HRW_DOMAINS.ISSUER_V1);
        const regDeadlineMs = Number(mb.deadline_ms);
        meetingClaim = await this._callShardJson(ownerI, "/internal/dir/meeting_stream_claim", {
          issuerHex,
          keyHex: acceptorKeyHex,
          regId: mbRegId,
          holderShard: Number(mb.holder_shard),
          registrationDeadlineMs: regDeadlineMs,
        });
        if (!meetingClaim.ok) {
          return { ok: false, error: meetingClaim.error ?? "rate_limited" };
        }
        const deadlineMs = Math.min(meetingClaim.claimedMs + MEETING_STREAM_MAX_MS, regDeadlineMs);
        meetingInfo = { issuerHex, regId: mbRegId, ownerI, deadlineMs };
      }

      const activeCount = this._dirCountActiveStreams(ns, acceptorKeyHex, nowMs);
      if (activeCount >= this.config.maxActivePerMailbox) {
        if (meetingClaim) {
          await this._safeCallBestEffort(meetingInfo.ownerI, "/internal/dir/meeting_stream_rollback", {
            claimId: meetingClaim.claimId,
            issuerHex: meetingInfo.issuerHex,
            regId: mbRegId,
          });
        }
        return { ok: false, error: "rate_limited" };
      }

      const bridgeKey = `${this.localShard}:${bytesToHex(this._randomBytes(12))}`;
      let claimed = { ok: false };
      try {
        claimed = await this._callShardJson(
          Number(pending.dialer_shard),
          "/internal/peer/dial_claim",
          {
            socketId: String(pending.dialer_socket_id),
            bridgeKey,
            connIdB64,
            peerShard: acceptorShard,
            peerSocketId: acceptorSocketId,
            ownerShard: this.localShard,
            meeting: meetingInfo,
          },
        );
      } catch {
        claimed = { ok: false };
      }
      if (!claimed.ok) {
        this.sql.exec(
          "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
          ns,
          connIdHex,
        );
        await this._safeCallBestEffort(ownerCid, "/internal/dir/conn_delete", { ns, connIdHex });
        if (meetingClaim) {
          await this._safeCallBestEffort(meetingInfo.ownerI, "/internal/dir/meeting_stream_rollback", {
            claimId: meetingClaim.claimId,
            issuerHex: meetingInfo.issuerHex,
            regId: mbRegId,
          });
        }
        return { ok: false, error: "invalid_request" };
      }

      this.sql.exec(
        "DELETE FROM dir_pending WHERE ns = ? AND conn_id_hex = ?",
        ns,
        connIdHex,
      );
      await this._safeCallBestEffort(ownerCid, "/internal/dir/conn_delete", { ns, connIdHex });

      this.sql.exec(
        "INSERT OR REPLACE INTO dir_active_streams (ns, key_hex, bridge_key, expires_at_ms) VALUES (?, ?, ?, ?)",
        ns,
        acceptorKeyHex,
        bridgeKey,
        meetingInfo ? meetingInfo.deadlineMs : null,
      );

      if (isDelegatedMb) {
        this.sql.exec(
          "UPDATE dir_mailboxes SET stream_used = 1 WHERE ns = ? AND key_hex = ? AND reg_id = ?",
          ns,
          acceptorKeyHex,
          mbRegId,
        );
        const others = Array.from(
          this.sql.exec(
            "SELECT ns, conn_id_hex, dialer_shard, dialer_socket_id FROM dir_pending WHERE ns = ? AND target_key_hex = ? AND reg_id = ?",
            ns,
            acceptorKeyHex,
            mbRegId,
          ),
        );
        this.sql.exec(
          "DELETE FROM dir_pending WHERE ns = ? AND target_key_hex = ? AND reg_id = ?",
          ns,
          acceptorKeyHex,
          mbRegId,
        );
        if (others.length > 0) {
          effects = { pendings: others, pendingErrorCode: "offline" };
        }
      }

      return {
        ok: true,
        bridgeKey,
        dialerShard: Number(pending.dialer_shard),
        dialerSocketId: String(pending.dialer_socket_id),
        injectInitFrameB64: Number(pending.fast_open) === 1 ? null : pending.init_frame_b64 ?? null,
        meeting: meetingInfo,
      };
    });

    if (effects) {
      await this._runDirCleanupEffects(effects);
    }
    return response;
  }

  async _dirStreamClose(body) {
    const { bridgeKey, meeting } = body;
    this.sql.exec("DELETE FROM dir_active_streams WHERE bridge_key = ?", bridgeKey);
    if (meeting && typeof meeting.issuerHex === "string" && typeof meeting.regId === "number") {
      await this._safeCallBestEffort(
        ownerShardFromHex(meeting.issuerHex, this.shardCount, HRW_DOMAINS.ISSUER_V1),
        "/internal/dir/meeting_stream_closed",
        { regId: meeting.regId },
      );
    }
    return { ok: true };
  }

  _dirConnPut(body) {
    const { ns, connIdHex, targetKeyHex, regId, epoch, expiresAtMs } = body;
    const nowMs = this._now();
    this.sql.exec("DELETE FROM dir_conn_index WHERE expires_at_ms <= ?", nowMs);
    const rows = Array.from(
      this.sql.exec(
        "SELECT expires_at_ms FROM dir_conn_index WHERE ns = ? AND conn_id_hex = ?",
        ns,
        connIdHex,
      ),
    );
    if (rows.length > 0 && Number(rows[0].expires_at_ms) > nowMs) {
      return { ok: false, error: "invalid_request" };
    }
    this.sql.exec(
      "INSERT OR REPLACE INTO dir_conn_index (ns, conn_id_hex, target_key_hex, reg_id, epoch, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
      ns,
      connIdHex,
      targetKeyHex,
      regId,
      epoch ?? null,
      expiresAtMs,
    );
    return { ok: true };
  }

  _dirConnLookup(body) {
    const { ns, connIdHex } = body;
    const nowMs = this._now();
    this.sql.exec("DELETE FROM dir_conn_index WHERE expires_at_ms <= ?", nowMs);
    const rows = Array.from(
      this.sql.exec(
        "SELECT expires_at_ms FROM dir_conn_index WHERE ns = ? AND conn_id_hex = ?",
        ns,
        connIdHex,
      ),
    );
    return { ok: true, exists: rows.length > 0 && Number(rows[0].expires_at_ms) > nowMs };
  }

  _dirConnDelete(body) {
    const { ns, connIdHex } = body;
    this.sql.exec(
      "DELETE FROM dir_conn_index WHERE ns = ? AND conn_id_hex = ?",
      ns,
      connIdHex,
    );
    return { ok: true };
  }

  _dirMeetingAdmit(body) {
    const { issuerHex, keyHex, regId, holderShard, deadlineMs, replaceRegId, dryRun } = body;
    const nowMs = this._now();
    this._pruneDirMeetingOwner(nowMs);
    const liveRows = Array.from(
      this.sql.exec(
        "SELECT reg_id, stream_running FROM dir_meeting_live WHERE issuer_hex = ? AND deadline_ms > ? AND (control_open = 1 OR stream_running = 1)",
        issuerHex,
        nowMs,
      ),
    );
    let liveCount = 0;
    for (const row of liveRows) {
      if (
        replaceRegId !== null &&
        replaceRegId !== undefined &&
        Number(row.reg_id) === replaceRegId &&
        Number(row.stream_running) === 0
      ) {
        continue;
      }
      liveCount += 1;
    }
    const winRows = Array.from(
      this.sql.exec(
        "SELECT COUNT(*) AS c FROM dir_meeting_windows WHERE kind = 'admit' AND issuer_hex = ? AND ts_ms > ?",
        issuerHex,
        nowMs - MEETING_ISSUER_WINDOW_MS,
      ),
    );
    const windowCount = winRows.length === 0 ? 0 : Number(winRows[0].c);
    if (
      liveCount >= this.config.meeting.issuerLiveQuota ||
      windowCount >= this.config.meeting.issuerWindowAdmits
    ) {
      return { ok: false, error: "rate_limited" };
    }
    if (dryRun) {
      return { ok: true };
    }
    this.sql.exec(
      "INSERT OR REPLACE INTO dir_meeting_live (reg_id, issuer_hex, key_hex, holder_shard, control_open, stream_running, deadline_ms, stream_deadline_ms) VALUES (?, ?, ?, ?, 1, 0, ?, NULL)",
      regId,
      issuerHex,
      keyHex,
      holderShard,
      deadlineMs,
    );
    const id = this._allocShardedCounter("win", false);
    this.sql.exec(
      "INSERT INTO dir_meeting_windows (kind, issuer_hex, ts_ms, id) VALUES ('admit', ?, ?, ?)",
      issuerHex,
      nowMs,
      id,
    );
    return { ok: true };
  }

  _dirMeetingControlClosed(body) {
    const { regId } = body;
    const nowMs = this._now();
    this.sql.exec("UPDATE dir_meeting_live SET control_open = 0 WHERE reg_id = ?", regId);
    this._pruneDirMeetingOwner(nowMs);
    return { ok: true };
  }

  _dirMeetingStreamClaim(body) {
    const { issuerHex, keyHex, regId, holderShard, registrationDeadlineMs } = body;
    const nowMs = this._now();
    this._pruneDirMeetingOwner(nowMs);
    const winRows = Array.from(
      this.sql.exec(
        "SELECT COUNT(*) AS c FROM dir_meeting_windows WHERE kind = 'stream' AND issuer_hex = ? AND ts_ms > ?",
        issuerHex,
        nowMs - MEETING_STREAM_WINDOW_MS,
      ),
    );
    const streamCount = winRows.length === 0 ? 0 : Number(winRows[0].c);
    if (streamCount >= this.config.meeting.issuerWindowAdmits) {
      return { ok: false, error: "rate_limited" };
    }
    const claimId = this._allocShardedCounter("win", false);
    this.sql.exec(
      "INSERT INTO dir_meeting_windows (kind, issuer_hex, ts_ms, id) VALUES ('stream', ?, ?, ?)",
      issuerHex,
      nowMs,
      claimId,
    );
    const streamDeadlineMs = Math.min(nowMs + MEETING_STREAM_MAX_MS, registrationDeadlineMs);
    const liveRows = Array.from(
      this.sql.exec("SELECT reg_id FROM dir_meeting_live WHERE reg_id = ?", regId),
    );
    if (liveRows.length > 0) {
      this.sql.exec(
        "UPDATE dir_meeting_live SET stream_running = 1, stream_deadline_ms = ? WHERE reg_id = ?",
        streamDeadlineMs,
        regId,
      );
    } else {
      this.sql.exec(
        "INSERT INTO dir_meeting_live (reg_id, issuer_hex, key_hex, holder_shard, control_open, stream_running, deadline_ms, stream_deadline_ms) VALUES (?, ?, ?, ?, 0, 1, ?, ?)",
        regId,
        issuerHex,
        keyHex,
        holderShard,
        registrationDeadlineMs,
        streamDeadlineMs,
      );
    }
    return { ok: true, claimId, claimedMs: nowMs };
  }

  _dirMeetingStreamRollback(body) {
    const { claimId, issuerHex, regId } = body;
    this.sql.exec(
      "DELETE FROM dir_meeting_windows WHERE kind = 'stream' AND issuer_hex = ? AND id = ?",
      issuerHex,
      claimId,
    );
    this.sql.exec(
      "UPDATE dir_meeting_live SET stream_running = 0, stream_deadline_ms = NULL WHERE reg_id = ?",
      regId,
    );
    this._pruneDirMeetingOwner(this._now());
    return { ok: true };
  }

  _dirMeetingStreamClosed(body) {
    const { regId } = body;
    this.sql.exec(
      "UPDATE dir_meeting_live SET stream_running = 0, stream_deadline_ms = NULL WHERE reg_id = ?",
      regId,
    );
    this._pruneDirMeetingOwner(this._now());
    return { ok: true };
  }

  _peerDisplace(body) {
    const { socketId, regId, notifyReplaced } = body;
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: true };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (!isPlainObject(att)) {
      return { ok: true };
    }
    if (att.state === "registering_rpc") {
      this.displacedSockets.set(socketId, { notifyReplaced: Boolean(notifyReplaced) });
      return { ok: true };
    }
    if (att.state !== "listener" || (regId !== undefined && att.regId !== regId)) {
      return { ok: true };
    }
    const maps = this._getMaps(Boolean(att.isV2));
    const cur = maps.mailboxes.get(att.keyHex);
    if (cur && cur.ws === ws) {
      maps.mailboxes.delete(att.keyHex);
    }
    this._cleanedMark(ws);
    this.socketsById.delete(socketId);
    this._decrementIp(att.ip);
    this._setAttachment(ws, null);
    if (notifyReplaced) {
      this._sendJson(ws, { op: "error", code: "replaced" });
      this._safeClose(ws, 1000, "replaced");
    } else {
      this._safeClose(ws, 1000, "expired");
    }
    return { ok: true };
  }

  _peerIncoming(body) {
    const { socketId, regId, incomingMsg } = body;
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: false };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (!isPlainObject(att) || att.state !== "listener" || att.regId !== regId) {
      return { ok: false };
    }
    if (this._isExpired(att)) {
      this._cleanedMark(ws);
      this.socketsById.delete(socketId);
      const maps = this._getMaps(Boolean(att.isV2));
      if (maps.mailboxes.get(att.keyHex)?.ws === ws) {
        maps.mailboxes.delete(att.keyHex);
      }
      this._decrementIp(att.ip);
      this._setAttachment(ws, null);
      this._safeClose(ws, 1000, "expired");
      return { ok: false };
    }
    if (!this._sendJson(ws, incomingMsg)) {
      this._cleanedMark(ws);
      this.socketsById.delete(socketId);
      const maps = this._getMaps(Boolean(att.isV2));
      if (maps.mailboxes.get(att.keyHex)?.ws === ws) {
        maps.mailboxes.delete(att.keyHex);
      }
      this._decrementIp(att.ip);
      this._setAttachment(ws, null);
      this._safeClose(ws, 1001, "listener write failed");
      return { ok: false };
    }
    return { ok: true };
  }

  _peerStandbyActivate(body) {
    const {
      ns,
      keyHex,
      regId,
      standbyId,
      socketId,
      incomingMsg,
      injectInitFrameB64,
      peerShard,
      peerSocketId,
      bridgeKey,
      ownerShard: ownerK,
    } = body;
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: false };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (
      !isPlainObject(att) ||
      (att.state !== "standby" && att.state !== "standby_pending") ||
      (att.state === "standby" && (att.regId !== regId || att.standbyId !== standbyId))
    ) {
      return { ok: false };
    }
    if (this._isExpired(att)) {
      this._cleanedMark(ws);
      this.socketsById.delete(socketId);
      this._removeLocalStandby(Boolean(att.isV2), keyHex, ws);
      this._decrementIp(att.ip);
      this._setAttachment(ws, null);
      this._safeClose(ws, 1000, "expired");
      return { ok: false };
    }
    const isV2 = ns === "v2";
    if (att.state === "standby_pending") {
      const readyFrame = isV2
        ? { op: "standby_ready", mailbox_id: att.keyB64, epoch: att.epoch }
        : { op: "standby_ready" };
      if (!this._sendJson(ws, readyFrame)) {
        this._cleanedMark(ws);
        this.socketsById.delete(socketId);
        this._decrementIp(att.ip);
        this._setAttachment(ws, null);
        this._safeClose(ws, 1001, "standby write failed");
        return { ok: false };
      }
    }
    if (!this._sendJson(ws, incomingMsg)) {
      this._cleanedMark(ws);
      this.socketsById.delete(socketId);
      this._removeLocalStandby(isV2, keyHex, ws);
      this._decrementIp(att.ip);
      this._setAttachment(ws, null);
      this._safeClose(ws, 1001, "standby write failed");
      return { ok: false };
    }

    this._removeLocalStandby(isV2, keyHex, ws);
    this._promoteCrossShardBridge(
      ws,
      isV2,
      keyHex,
      att.ip,
      socketId,
      bridgeKey,
      "acceptor",
      peerShard,
      peerSocketId,
      ownerK,
      null,
    );

    if (injectInitFrameB64 !== null && injectInitFrameB64 !== undefined) {
      const bridgeId = ws.deserializeAttachment()?.bridgeId ?? 0;
      try {
        const bytes = decodeRelayInitFrameB64(injectInitFrameB64);
        ws.send(bytes);
      } catch {
        const bridge = this.bridges.get(bridgeId);
        if (bridge) {
          this.bridges.delete(bridgeId);
          this._decCount(this._getMaps(isV2).activeCounts, keyHex);
        }
        this._cleanedMark(ws);
        this.socketsById.delete(socketId);
        this._releaseSlot(bridgeId, ws, att.ip);
        this._setAttachment(ws, null);
        this._safeClose(ws, 1001, "init_frame inject failed");
        return { ok: false };
      }
    }
    return { ok: true };
  }

  _peerDialClaim(body) {
    const { socketId, bridgeKey, peerShard, peerSocketId, ownerShard: ownerK, meeting } = body;
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: false };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (!isPlainObject(att) || (att.state !== "dialer_waiting" && att.state !== "dialing_rpc")) {
      return { ok: false };
    }
    const maps = this._getMaps(Boolean(att.isV2));
    if (att.connIdHex && maps.pending.get(att.connIdHex)?.ws === ws) {
      maps.pending.delete(att.connIdHex);
      this._decCount(maps.pendingCounts, att.keyHex);
    }
    this._setAttachment(ws, {
      state: "dialer_claimed",
      isV2: Boolean(att.isV2),
      host: att.host,
      ip: att.ip,
      keyHex: att.keyHex,
      connIdHex: att.connIdHex,
      socketId,
      bridgeKey,
      peerShard,
      peerSocketId,
      ownerShard: ownerK,
      meeting: meeting ?? null,
    });
    return { ok: true };
  }

  _peerDialReady(body) {
    const { socketId, bridgeKey, connIdB64, peerShard, peerSocketId, ownerShard: ownerK, meeting } =
      body;
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: false };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (!isPlainObject(att) || att.state !== "dialer_claimed" || att.bridgeKey !== bridgeKey) {
      return { ok: false };
    }
    const isV2 = Boolean(att.isV2);
    this._promoteCrossShardBridge(
      ws,
      isV2,
      att.keyHex,
      att.ip,
      socketId,
      bridgeKey,
      "dialer",
      peerShard,
      peerSocketId,
      ownerK,
      meeting ?? null,
    );
    if (!this._sendJson(ws, { op: "ready", conn_id: connIdB64 })) {
      const bAtt = ws.deserializeAttachment();
      if (bAtt && this.bridges.has(bAtt.bridgeId)) {
        this.bridges.delete(bAtt.bridgeId);
        this._decCount(this._getMaps(isV2).activeCounts, att.keyHex);
      }
      this._cleanedMark(ws);
      this.socketsById.delete(socketId);
      this._resolvePromotionWaiter(socketId, false);
      this._releaseSlot(bAtt?.bridgeId ?? 0, ws, att.ip);
      this._setAttachment(ws, null);
      this._safeClose(ws, 1001, "ready delivery failed");
      return { ok: false };
    }
    this._resolvePromotionWaiter(socketId, true);
    return { ok: true };
  }

  _peerDialFail(body) {
    const { socketId, code } = body;
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: true };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (
      !isPlainObject(att) ||
      (att.state !== "dialer_waiting" &&
        att.state !== "dialing_rpc" &&
        att.state !== "dialer_claimed")
    ) {
      return { ok: true };
    }
    const maps = this._getMaps(Boolean(att.isV2));
    if (att.connIdHex && maps.pending.get(att.connIdHex)?.ws === ws) {
      maps.pending.delete(att.connIdHex);
      this._decCount(maps.pendingCounts, att.keyHex);
    }
    this._cleanedMark(ws);
    this.socketsById.delete(socketId);
    this._resolvePromotionWaiter(socketId, false);
    this._decrementIp(att.ip);
    this._setAttachment(ws, null);
    this._sendJson(ws, { op: "error", code: code ?? "offline" });
    this._safeClose(ws, 1000, code ?? "offline");
    return { ok: true };
  }

  async _peerClose(body) {
    const { socketId, code, reason } = body;
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: true };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (isPlainObject(att) && att.state === "bridged") {
      const bridge = this.bridges.get(att.bridgeId);
      if (bridge) {
        bridge.closing = true;
      }
    }
    await this._cleanupSocketSharded(ws, code ?? 1000, reason ?? "peer closed", {
      notifyPeer: false,
      notifyOwnerOnClose: false,
    });
    this._safeClose(ws, code ?? 1000, reason ?? "peer closed");
    return { ok: true };
  }

  async _handleInternalPeerFrame(socketId, buf) {
    const ws = this.socketsById.get(socketId);
    if (!ws || this.cleanedSockets.has(ws)) {
      return { ok: false, bufferedAmount: 0, closed: true, code: 1001, reason: "peer closed" };
    }
    if (buf.byteLength === 0 || buf.byteLength > this.constants.max_relay_frame_len) {
      const closeCode = buf.byteLength === 0 ? 1008 : 1009;
      await this._cleanupSocketSharded(ws, closeCode, "invalid binary frame length", {
        notifyPeer: false,
      });
      this._safeClose(ws, closeCode, "invalid binary frame length");
      return {
        ok: false,
        bufferedAmount: ws.bufferedAmount ?? 0,
        closed: true,
        code: closeCode,
        reason: "invalid binary frame length",
      };
    }
    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (
      isPlainObject(att) &&
      (att.state === "dialing_rpc" || att.state === "dialer_claimed")
    ) {
      const promoted = await this._getOrCreatePromotionWaiter(socketId).promise;
      if (!promoted || this.cleanedSockets.has(ws)) {
        return { ok: false, bufferedAmount: 0, closed: true, code: 1001, reason: "peer closed" };
      }
      try {
        att = ws.deserializeAttachment();
      } catch {
        att = null;
      }
    }
    if (!isPlainObject(att) || att.state !== "bridged") {
      return { ok: false, bufferedAmount: 0, closed: true, code: 1001, reason: "peer closed" };
    }
    const bridge = this.bridges.get(att.bridgeId);
    if (!bridge || bridge.closing) {
      return {
        ok: false,
        bufferedAmount: ws.bufferedAmount ?? 0,
        closed: true,
        code: 1001,
        reason: "bridge missing",
      };
    }

    const nowMs = this._now();
    if (bridge.meeting) {
      const overdue = nowMs >= bridge.meetingDeadlineMs;
      const overBudget = bridge.sentBytes + bridge.deliveredBytes + buf.byteLength > MEETING_STREAM_MAX_BYTES;
      if (overdue || overBudget) {
        const reason = overdue ? "meeting stream deadline" : "meeting stream byte cap";
        bridge.closing = true;
        await this._cleanupSocketSharded(ws, 1000, reason, { notifyPeer: false });
        this._safeClose(ws, 1000, reason);
        return {
          ok: false,
          bufferedAmount: ws.bufferedAmount ?? 0,
          closed: true,
          code: 1000,
          reason,
        };
      }
      bridge.deliveredBytes += buf.byteLength;
      this._markMeetingDirty(bridge, "dirtyDelivered");
      this._persistMeetingBytesIfNeeded(bridge);
    }

    try {
      ws.send(buf);
    } catch {
      bridge.closing = true;
      await this._cleanupSocketSharded(ws, 1001, "peer send failed", { notifyPeer: false });
      this._safeClose(ws, 1001, "peer send failed");
      return {
        ok: false,
        bufferedAmount: ws.bufferedAmount ?? 0,
        closed: true,
        code: 1001,
        reason: "peer send failed",
      };
    }

    const cut = this._readerToCut(bridge.bridgeId, ws);
    if (cut !== null) {
      if (cut === ws) {
        bridge.closing = true;
        await this._cleanupSocketSharded(ws, 1001, "slow reader", { notifyPeer: false });
        this._safeClose(ws, 1001, "slow reader");
        return {
          ok: false,
          bufferedAmount: ws.bufferedAmount ?? 0,
          closed: true,
          code: 1001,
          reason: "slow reader",
        };
      }
      await this._cleanupSocketSharded(cut, 1001, "slow reader");
      this._safeClose(cut, 1001, "slow reader");
    }

    bridge.lastActivityMs = nowMs;
    bridge.localAtt.lastActivityMs = nowMs;
    if (nowMs - (bridge.localAtt.persistedActivityMs ?? 0) >= ACTIVITY_PERSIST_INTERVAL_MS) {
      if (!this.cleanedSockets.has(ws) && this.bridges.has(bridge.bridgeId)) {
        bridge.localAtt.persistedActivityMs = nowMs;
        this._setAttachment(ws, bridge.localAtt);
      }
    }
    return {
      ok: true,
      bufferedAmount: ws.bufferedAmount ?? 0,
      closed: false,
    };
  }

  _removeLocalStandby(isV2, keyHex, ws) {
    const maps = this._getMaps(isV2);
    const pool = maps.standby.get(keyHex);
    if (!pool) {
      return;
    }
    const next = pool.filter((slot) => slot.ws !== ws);
    if (next.length === 0) {
      maps.standby.delete(keyHex);
    } else {
      maps.standby.set(keyHex, next);
    }
  }

  _promoteCrossShardBridge(
    ws,
    isV2,
    keyHex,
    ip,
    socketId,
    bridgeKey,
    role,
    peerShard,
    peerSocketId,
    ownerK,
    meeting,
  ) {
    const bridgeId = this._allocId();
    const nowMs = this._now();
    this.awaitingCmd.delete(ws);
    const att = {
      state: "bridged",
      isV2,
      ip,
      keyHex,
      socketId,
      bridgeId,
      bridgeKey,
      role,
      peerShard,
      peerSocketId,
      ownerShard: ownerK,
      lastActivityMs: nowMs,
      persistedActivityMs: nowMs,
    };
    const bridge = {
      bridgeId,
      bridgeKey,
      isCrossShard: true,
      isV2,
      keyHex,
      localWs: ws,
      localAtt: att,
      peerShard,
      peerSocketId,
      ownerShard: ownerK,
      lastActivityMs: nowMs,
      sentBytes: 0,
      deliveredBytes: 0,
      closing: false,
      sendQueue: Promise.resolve(),
    };
    if (meeting) {
      att.meeting = {
        issuerHex: meeting.issuerHex,
        regId: meeting.regId,
        ownerI: meeting.ownerI,
        deadlineMs: meeting.deadlineMs,
        sentBytes: 0,
        deliveredBytes: 0,
        dirtySent: false,
        dirtyDelivered: false,
      };
      bridge.meeting = {
        issuerHex: meeting.issuerHex,
        regId: meeting.regId,
        ownerI: meeting.ownerI,
      };
      bridge.meetingDeadlineMs = meeting.deadlineMs;
    }
    this._setAttachment(ws, att);
    this._incCount(this._getMaps(isV2).activeCounts, keyHex);
    this.bridges.set(bridgeId, bridge);
    return bridge;
  }

  async _forwardBridgedFrameSharded(ws, att, message) {
    const bridge = this.bridges.get(att.bridgeId);
    const bin = toUint8Array(message);
    if (bin === null) {
      if (bridge) {
        bridge.closing = true;
      }
      await this._cleanupSocketSharded(ws, 1008, "text frame rejected on bridged stream");
      this._safeClose(ws, 1008, "text frame rejected on bridged stream");
      await this._rescheduleAlarm();
      return;
    }
    if (bin.byteLength === 0 || bin.byteLength > this.constants.max_relay_frame_len) {
      const closeCode = bin.byteLength === 0 ? 1008 : 1009;
      if (bridge) {
        bridge.closing = true;
      }
      await this._cleanupSocketSharded(ws, closeCode, "invalid binary frame length");
      this._safeClose(ws, closeCode, "invalid binary frame length");
      await this._rescheduleAlarm();
      return;
    }
    if (!bridge || bridge.closing) {
      await this._cleanupSocketSharded(ws, 1001, "bridge missing");
      this._safeClose(ws, 1001, "bridge missing");
      await this._rescheduleAlarm();
      return;
    }
    const nowMs = this._now();
    if (bridge.meeting) {
      const overdue = nowMs >= bridge.meetingDeadlineMs;
      const overBudget = bridge.sentBytes + bridge.deliveredBytes + bin.byteLength > MEETING_STREAM_MAX_BYTES;
      if (overdue || overBudget) {
        const reason = overdue ? "meeting stream deadline" : "meeting stream byte cap";
        bridge.closing = true;
        await this._cleanupSocketSharded(ws, 1000, reason);
        this._safeClose(ws, 1000, reason);
        await this._rescheduleAlarm();
        return;
      }
      bridge.sentBytes += bin.byteLength;
      this._markMeetingDirty(bridge, "dirtySent");
      this._persistMeetingBytesIfNeeded(bridge);
    }

    const frameCopy = new Uint8Array(bin);
    const res = await this._enqueueBridgeSend(bridge, async () => {
      if (this.cleanedSockets.has(ws) || !this.bridges.has(bridge.bridgeId)) {
        return { ok: false, closed: true, code: 1001, reason: "peer closed" };
      }
      try {
        return await this._callShardFrame(bridge.peerShard, bridge.peerSocketId, frameCopy);
      } catch {
        return { ok: false, closed: true, code: 1001, reason: "peer send failed" };
      }
    });

    if (!res.ok) {
      if (!this.cleanedSockets.has(ws)) {
        bridge.closing = true;
        await this._cleanupSocketSharded(ws, res.code ?? 1001, res.reason ?? "peer closed", {
          notifyPeer: false,
        });
        this._safeClose(ws, res.code ?? 1001, res.reason ?? "peer closed");
      }
      await this._rescheduleAlarm();
      return;
    }

    if (this.cleanedSockets.has(ws) || !this.bridges.has(bridge.bridgeId)) {
      return;
    }
    const postMs = this._now();
    bridge.lastActivityMs = postMs;
    bridge.localAtt.lastActivityMs = postMs;
    if (postMs - (bridge.localAtt.persistedActivityMs ?? 0) >= ACTIVITY_PERSIST_INTERVAL_MS) {
      bridge.localAtt.persistedActivityMs = postMs;
      this._setAttachment(ws, bridge.localAtt);
      await this._rescheduleAlarm();
    }
  }

  async _cleanupSocketSharded(ws, peerCloseCode = 1000, peerReason = "peer closed", opts = {}) {
    if (this.cleanedSockets.has(ws)) {
      return;
    }
    this.cleanedSockets.add(ws);
    const notifyPeer = opts.notifyPeer !== false;
    const notifyOwnerOnClose = opts.notifyOwnerOnClose !== false;

    let att = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    this._setAttachment(ws, null);
    if (!isPlainObject(att) || typeof att.state !== "string" || att.state === "closed") {
      return;
    }
    if (typeof att.socketId === "string") {
      this.socketsById.delete(att.socketId);
      this.displacedSockets.delete(att.socketId);
      this._resolvePromotionWaiter(att.socketId, false);
    }

    const ip = typeof att.ip === "string" ? att.ip : "local";
    if (att.state !== "bridged") {
      this._decrementIp(ip);
    }

    switch (att.state) {
      case "awaiting_cmd": {
        this.awaitingCmd.delete(ws);
        break;
      }
      case "registering_rpc":
      case "standby_pending":
      case "dialing_rpc": {
        break;
      }
      case "listener": {
        const maps = this._getMaps(Boolean(att.isV2));
        const cur = maps.mailboxes.get(att.keyHex);
        if (cur && cur.ws === ws) {
          maps.mailboxes.delete(att.keyHex);
        }
        await this._safeCallBestEffort(att.ownerShard, "/internal/dir/unregister", {
          ns: nsOf(Boolean(att.isV2)),
          keyHex: att.keyHex,
          regId: att.regId,
          socketId: att.socketId,
        });
        break;
      }
      case "standby": {
        this._removeLocalStandby(Boolean(att.isV2), att.keyHex, ws);
        await this._safeCallBestEffort(att.ownerShard, "/internal/dir/standby_remove", {
          ns: nsOf(Boolean(att.isV2)),
          keyHex: att.keyHex,
          standbyId: att.standbyId,
        });
        break;
      }
      case "dialer_waiting":
      case "dialer_claimed": {
        const maps = this._getMaps(Boolean(att.isV2));
        if (att.connIdHex && maps.pending.get(att.connIdHex)?.ws === ws) {
          maps.pending.delete(att.connIdHex);
          this._decCount(maps.pendingCounts, att.keyHex);
        }
        if (att.state === "dialer_waiting" && typeof att.ownerShard === "number") {
          await this._safeCallBestEffort(att.ownerShard, "/internal/dir/dial_withdraw", {
            ns: nsOf(Boolean(att.isV2)),
            keyHex: att.keyHex,
            connIdHex: att.connIdHex,
            dialerSocketId: att.socketId,
          });
        } else if (att.state === "dialer_claimed" && typeof att.peerShard === "number") {
          await this._safeCallBestEffort(att.peerShard, "/internal/peer/close", {
            socketId: att.peerSocketId,
            code: peerCloseCode,
            reason: peerReason,
          });
          await this._safeCallBestEffort(att.ownerShard, "/internal/dir/stream_close", {
            bridgeKey: att.bridgeKey,
            meeting: att.meeting
              ? { issuerHex: att.meeting.issuerHex, regId: att.meeting.regId }
              : null,
          });
        }
        break;
      }
      case "bridged": {
        const bridge = this.bridges.get(att.bridgeId);
        if (bridge && opts.waitSendQueue) {
          bridge.closing = true;
          await bridge.sendQueue;
        }
        this._releaseSlot(att.bridgeId, ws, ip);
        if (bridge) {
          bridge.closing = true;
          this.bridges.delete(att.bridgeId);
          this._decCount(this._getMaps(bridge.isV2).activeCounts, bridge.keyHex);
          if (notifyPeer) {
            await this._safeCallBestEffort(bridge.peerShard, "/internal/peer/close", {
              socketId: bridge.peerSocketId,
              code: peerCloseCode,
              reason: peerReason,
            });
          }
          if (notifyOwnerOnClose) {
            await this._safeCallBestEffort(bridge.ownerShard, "/internal/dir/stream_close", {
              bridgeKey: bridge.bridgeKey,
              meeting: bridge.meeting
                ? { issuerHex: bridge.meeting.issuerHex, regId: bridge.meeting.regId }
                : null,
            });
          }
          this._backlog();
        }
        break;
      }
      default:
        break;
    }
  }

  async _handleRegisterSharded(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    const fastOpen = msg.fast_open === true;
    if (msg.fast_open !== undefined && typeof msg.fast_open !== "boolean") {
      this._closeWithError(ws, "invalid_request");
      return;
    }

    let keyBytes;
    let keyB64;
    let epoch = null;
    if (isV2) {
      if (
        typeof msg.mailbox_id !== "string" ||
        typeof msg.sig !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        decodeB64UrlExact(msg.mailbox_id, 32);
        decodeB64UrlExact(msg.sig, 64);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        if (!v2EpochWithinSkew(att.serverEpoch, msg.epoch)) {
          this._closeWithError(ws, "unauthorized");
          return;
        }
        keyBytes = verifyV2RelayRegisterB64(
          msg.mailbox_id,
          msg.epoch,
          att.host,
          nonceBytes,
          msg.sig,
        );
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.mailbox_id;
      epoch = msg.epoch;
    } else {
      if (typeof msg.pub !== "string" || typeof msg.sig !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        keyBytes = verifyRelayRegisterV1(msg.pub, msg.sig, att.host, nonceBytes);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.pub;
    }

    const admission = this._admitRegisterOrAccept(
      "register",
      att.host,
      nonceBytes,
      keyBytes,
      auth,
      !isV2,
    );
    if (admission === null) {
      this._closeWithError(ws, "unauthorized");
      return;
    }
    const delegated = admission.kind === "delegated" ? admission : null;
    const keyHex = bytesToHex(keyBytes);
    const maps = this._getMaps(isV2);
    const totalMailboxes = () => this.v1Mailboxes.size + this.v2Mailboxes.size;
    if (!maps.mailboxes.has(keyHex) && totalMailboxes() >= this.config.maxMailboxes) {
      await this._purgeExpiredMailboxesSharded();
    }
    const atLocalCapacity =
      !maps.mailboxes.has(keyHex) && totalMailboxes() >= this.config.maxMailboxes;

    const expiryMs = earliestMs(
      isV2 ? (epoch + 2) * this.constants.v2_epoch_secs * 1000 : null,
      this._admissionExpiryMs(keyBytes, auth),
    );
    const ownerK = ownerShard(keyBytes, this.shardCount, mailboxDomain(isV2));
    const socketId = this._allocSocketId();
    this.socketsById.set(socketId, ws);
    this._setAttachment(ws, {
      state: "registering_rpc",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      socketId,
      ownerShard: ownerK,
    });

    const res = await this._callShardJson(ownerK, "/internal/dir/register", {
      ns: nsOf(isV2),
      keyHex,
      holderShard: this.localShard,
      socketId,
      epoch,
      fastOpen: fastOpen && delegated === null,
      deadlineMs: expiryMs,
      delegated: delegated ? { issuerHex: delegated.issuerHex } : null,
      atLocalCapacity,
    });

    if (!res.ok) {
      this.socketsById.delete(socketId);
      this.displacedSockets.delete(socketId);
      if (!this.cleanedSockets.has(ws)) {
        this._closeWithError(ws, res.error ?? "unauthorized");
      }
      return;
    }

    if (this.cleanedSockets.has(ws)) {
      await this._safeCallBestEffort(ownerK, "/internal/dir/unregister", {
        ns: nsOf(isV2),
        keyHex,
        regId: res.regId,
        socketId,
      });
      return;
    }

    const displaced = this.displacedSockets.get(socketId);
    if (displaced) {
      this.displacedSockets.delete(socketId);
      this.socketsById.delete(socketId);
      this._cleanedMark(ws);
      this._decrementIp(att.ip);
      this._setAttachment(ws, null);
      if (displaced.notifyReplaced) {
        this._sendJson(ws, { op: "error", code: "replaced" });
        this._safeClose(ws, 1000, "replaced");
      } else {
        this._safeClose(ws, 1000, "expired");
      }
      return;
    }

    const nextAtt = {
      state: "listener",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      keyB64,
      regId: res.regId,
      epoch,
      fastOpen: fastOpen && delegated === null,
      expiryMs,
      socketId,
      ownerShard: ownerK,
    };
    if (delegated !== null) {
      nextAtt.meeting = {
        issuerHex: delegated.issuerHex,
        regId: res.regId,
        ownerI: ownerShardFromHex(delegated.issuerHex, this.shardCount, HRW_DOMAINS.ISSUER_V1),
        deadlineMs: expiryMs,
        streamUsed: false,
      };
    }
    this._setAttachment(ws, nextAtt);
    maps.mailboxes.set(keyHex, { ws, att: nextAtt, regId: res.regId });

    if (isV2) {
      this._sendJson(ws, { op: "registered", mailbox_id: keyB64, epoch });
    } else {
      this._sendJson(ws, { op: "registered", pub: keyB64 });
    }
  }

  async _handleStandbySharded(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    let keyBytes;
    let keyB64;
    let epoch = null;
    if (isV2) {
      if (
        typeof msg.mailbox_id !== "string" ||
        typeof msg.sig !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        decodeB64UrlExact(msg.mailbox_id, 32);
        decodeB64UrlExact(msg.sig, 64);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        if (!v2EpochWithinSkew(att.serverEpoch, msg.epoch)) {
          this._closeWithError(ws, "unauthorized");
          return;
        }
        keyBytes = verifyV2RelayRegisterB64(
          msg.mailbox_id,
          msg.epoch,
          att.host,
          nonceBytes,
          msg.sig,
        );
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.mailbox_id;
      epoch = msg.epoch;
    } else {
      if (typeof msg.pub !== "string" || typeof msg.sig !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        keyBytes = verifyRelayRegisterV1(msg.pub, msg.sig, att.host, nonceBytes);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      keyB64 = msg.pub;
    }

    if (this._admitRegisterOrAccept("register", att.host, nonceBytes, keyBytes, auth, false) === null) {
      this._closeWithError(ws, "unauthorized");
      return;
    }

    const keyHex = bytesToHex(keyBytes);
    const ownerK = ownerShard(keyBytes, this.shardCount, mailboxDomain(isV2));
    const socketId = this._allocSocketId();
    const standbyExpiry = this._admissionExpiryMs(keyBytes, auth);
    this.socketsById.set(socketId, ws);
    this._setAttachment(ws, {
      state: "standby_pending",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      keyB64,
      epoch,
      expiryMs: standbyExpiry,
      socketId,
      ownerShard: ownerK,
    });

    const res = await this._callShardJson(ownerK, "/internal/dir/standby", {
      ns: nsOf(isV2),
      keyHex,
      epoch,
      holderShard: this.localShard,
      socketId,
      deadlineMs: standbyExpiry,
    });

    if (!res.ok) {
      this.socketsById.delete(socketId);
      if (!this.cleanedSockets.has(ws)) {
        this._closeWithError(ws, res.error ?? "offline");
      }
      return;
    }

    if (this.cleanedSockets.has(ws)) {
      await this._safeCallBestEffort(ownerK, "/internal/dir/standby_remove", {
        ns: nsOf(isV2),
        keyHex,
        standbyId: res.standbyId,
      });
      return;
    }

    let curAtt = null;
    try {
      curAtt = ws.deserializeAttachment();
    } catch {
      curAtt = null;
    }
    if (curAtt && curAtt.state === "bridged") {
      return;
    }

    const nextAtt = {
      state: "standby",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      regId: res.regId,
      standbyId: res.standbyId,
      epoch,
      expiryMs: res.deadlineMs ?? null,
      socketId,
      ownerShard: ownerK,
    };
    this._setAttachment(ws, nextAtt);
    const maps = this._getMaps(isV2);
    const pool = maps.standby.get(keyHex) ?? [];
    pool.push({ ws, att: nextAtt, regId: res.regId, standbyId: res.standbyId });
    maps.standby.set(keyHex, pool);

    if (isV2) {
      this._sendJson(ws, { op: "standby_ready", mailbox_id: keyB64, epoch });
    } else {
      this._sendJson(ws, { op: "standby_ready" });
    }
  }

  async _handleDialSharded(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    let targetBytes;
    let connIdBytes;
    let targetB64;
    let epoch = null;
    let dialTokenB64 = null;

    if (isV2) {
      if (
        typeof msg.target_mailbox_id !== "string" ||
        typeof msg.conn_id !== "string" ||
        typeof msg.dial_token !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        targetBytes = decodeB64UrlExact(msg.target_mailbox_id, 32);
        connIdBytes = decodeB64UrlExact(msg.conn_id, 16);
        decodeB64UrlExact(msg.dial_token, 32);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      targetB64 = msg.target_mailbox_id;
      epoch = msg.epoch;
      dialTokenB64 = msg.dial_token;
    } else {
      if (typeof msg.target_pub !== "string" || typeof msg.conn_id !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        targetBytes = decodeB64UrlExact(msg.target_pub, 32);
        connIdBytes = decodeB64UrlExact(msg.conn_id, 16);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      targetB64 = msg.target_pub;
    }

    // Edge-first Option 1A check before init_frame decode, epoch skew, or any cross-shard RPC.
    if (!this._verifyAdmission("dial", "dial", att.host, nonceBytes, targetBytes, auth)) {
      this._closeWithError(ws, "unauthorized");
      return;
    }

    let initFrameB64 = null;
    if (msg.init_frame !== undefined && msg.init_frame !== null) {
      if (typeof msg.init_frame !== "string") {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      initFrameB64 = msg.init_frame;
      try {
        decodeRelayInitFrameB64(initFrameB64);
      } catch (err) {
        const code = err?.code === "frame_too_large" ? "frame_too_large" : "bad_request";
        this._closeWithError(ws, code);
        return;
      }
    }

    if (isV2 && !v2EpochWithinSkew(att.serverEpoch, epoch)) {
      this._closeWithError(ws, "offline");
      return;
    }

    const keyHex = bytesToHex(targetBytes);
    const connIdHex = bytesToHex(connIdBytes);
    const connIdB64 = msg.conn_id;
    const ownerK = ownerShard(targetBytes, this.shardCount, mailboxDomain(isV2));
    const ownerCid = ownerShard(connIdBytes, this.shardCount, connDomain(isV2));
    const socketId = this._allocSocketId();
    this.socketsById.set(socketId, ws);
    this._setAttachment(ws, {
      state: "dialing_rpc",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      connIdHex,
      connIdB64,
      socketId,
      ownerShard: ownerK,
      connOwnerShard: ownerCid,
    });

    const res = await this._callShardJson(ownerK, "/internal/dir/dial", {
      ns: nsOf(isV2),
      keyHex,
      targetB64,
      connIdHex,
      connIdB64,
      epoch,
      dialNonce: att.nonceB64,
      dialToken: dialTokenB64,
      initFrameB64,
      dialerShard: this.localShard,
      dialerSocketId: socketId,
    });

    if (!res.ok) {
      this.socketsById.delete(socketId);
      this._resolvePromotionWaiter(socketId, false);
      if (!this.cleanedSockets.has(ws)) {
        this._closeWithError(ws, res.error ?? "offline");
      }
      return;
    }

    if (res.mode === "standby") {
      if (this.cleanedSockets.has(ws)) {
        this._resolvePromotionWaiter(socketId, false);
        await this._safeCallBestEffort(res.peerShard, "/internal/peer/close", {
          socketId: res.peerSocketId,
          code: 1000,
          reason: "peer closed",
        });
        await this._safeCallBestEffort(ownerK, "/internal/dir/stream_close", {
          bridgeKey: res.bridgeKey,
          meeting: null,
        });
        return;
      }
      this._promoteCrossShardBridge(
        ws,
        isV2,
        keyHex,
        att.ip,
        socketId,
        res.bridgeKey,
        "dialer",
        res.peerShard,
        res.peerSocketId,
        ownerK,
        null,
      );
      if (!this._sendJson(ws, { op: "ready", conn_id: connIdB64 })) {
        await this._cleanupSocketSharded(ws, 1001, "ready delivery failed");
        this._safeClose(ws, 1001, "ready delivery failed");
        return;
      }
      this._resolvePromotionWaiter(socketId, true);
      return;
    }

    if (this.cleanedSockets.has(ws)) {
      this._resolvePromotionWaiter(socketId, false);
      await this._safeCallBestEffort(ownerK, "/internal/dir/dial_withdraw", {
        ns: nsOf(isV2),
        keyHex,
        connIdHex,
        dialerSocketId: socketId,
      });
      return;
    }

    let curAtt = null;
    try {
      curAtt = ws.deserializeAttachment();
    } catch {
      curAtt = null;
    }
    if (curAtt && (curAtt.state === "dialer_claimed" || curAtt.state === "bridged")) {
      return;
    }

    const dialerAtt = {
      state: "dialer_waiting",
      isV2,
      host: att.host,
      ip: att.ip,
      keyHex,
      connIdHex,
      connIdB64,
      regId: res.regId,
      epoch: res.epoch,
      deadlineMs: res.expiresAtMs,
      socketId,
      ownerShard: ownerK,
      connOwnerShard: ownerCid,
      sharded: true,
    };
    this._setAttachment(ws, dialerAtt);
    const maps = this._getMaps(isV2);
    maps.pending.set(connIdHex, { ws, att: dialerAtt });
    this._incCount(maps.pendingCounts, keyHex);
  }

  async _handleAcceptSharded(ws, att, msg, nonceBytes, auth) {
    const isV2 = Boolean(att.isV2);
    let acceptorBytes;
    let connIdBytes;
    let epoch = null;

    if (isV2) {
      if (
        typeof msg.mailbox_id !== "string" ||
        typeof msg.conn_id !== "string" ||
        typeof msg.sig !== "string" ||
        !Number.isSafeInteger(msg.epoch) ||
        msg.epoch < 0
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        decodeB64UrlExact(msg.mailbox_id, 32);
        decodeB64UrlExact(msg.conn_id, 16);
        decodeB64UrlExact(msg.sig, 64);
      } catch {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        if (!v2EpochWithinSkew(att.serverEpoch, msg.epoch)) {
          this._closeWithError(ws, "unauthorized");
          return;
        }
        const verified = verifyV2RelayAcceptB64(
          msg.mailbox_id,
          msg.epoch,
          att.host,
          nonceBytes,
          msg.conn_id,
          msg.sig,
        );
        acceptorBytes = verified.subarray(0, 32);
        connIdBytes = verified.subarray(32, 48);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
      epoch = msg.epoch;
    } else {
      if (
        typeof msg.pub !== "string" ||
        typeof msg.conn_id !== "string" ||
        typeof msg.sig !== "string"
      ) {
        this._closeWithError(ws, "invalid_request");
        return;
      }
      try {
        const verified = verifyRelayAcceptV1(
          msg.pub,
          msg.conn_id,
          msg.sig,
          att.host,
          nonceBytes,
        );
        acceptorBytes = verified.subarray(0, 32);
        connIdBytes = verified.subarray(32, 48);
      } catch {
        this._closeWithError(ws, "unauthorized");
        return;
      }
    }

    const admission = this._admitRegisterOrAccept(
      "accept",
      att.host,
      nonceBytes,
      acceptorBytes,
      auth,
      !isV2,
    );
    if (admission === null) {
      this._closeWithError(ws, "unauthorized");
      return;
    }

    const acceptorKeyHex = bytesToHex(acceptorBytes);
    const connIdHex = bytesToHex(connIdBytes);
    const ownerKa = ownerShard(acceptorBytes, this.shardCount, mailboxDomain(isV2));
    const socketId = this._allocSocketId();
    this.socketsById.set(socketId, ws);

    let res;
    try {
      res = await this._callShardJson(ownerKa, "/internal/dir/accept", {
        ns: nsOf(isV2),
        acceptorKeyHex,
        connIdHex,
        connIdB64: msg.conn_id,
        epoch,
        acceptorShard: this.localShard,
        acceptorSocketId: socketId,
        admission,
      });
    } catch (err) {
      this.socketsById.delete(socketId);
      throw err;
    }

    if (!res.ok) {
      this.socketsById.delete(socketId);
      if (!this.cleanedSockets.has(ws)) {
        this._closeWithError(ws, res.error ?? "invalid_request");
      }
      return;
    }

    if (this.cleanedSockets.has(ws) || !this._sendJson(ws, { op: "ready", conn_id: msg.conn_id })) {
      this.socketsById.delete(socketId);
      await this._safeCallBestEffort(res.dialerShard, "/internal/peer/dial_fail", {
        socketId: res.dialerSocketId,
        code: "offline",
      });
      await this._safeCallBestEffort(ownerKa, "/internal/dir/stream_close", {
        bridgeKey: res.bridgeKey,
        meeting: res.meeting
          ? { issuerHex: res.meeting.issuerHex, regId: res.meeting.regId }
          : null,
      });
      if (!this.cleanedSockets.has(ws)) {
        this._cleanedMark(ws);
        this._decrementIp(att.ip);
        this._setAttachment(ws, null);
        this._safeClose(ws, 1001, "ready delivery failed");
      }
      return;
    }

    if (res.injectInitFrameB64 !== null && res.injectInitFrameB64 !== undefined) {
      try {
        const bytes = decodeRelayInitFrameB64(res.injectInitFrameB64);
        ws.send(bytes);
      } catch {
        this.socketsById.delete(socketId);
        await this._safeCallBestEffort(res.dialerShard, "/internal/peer/dial_fail", {
          socketId: res.dialerSocketId,
          code: "offline",
        });
        await this._safeCallBestEffort(ownerKa, "/internal/dir/stream_close", {
          bridgeKey: res.bridgeKey,
          meeting: res.meeting
            ? { issuerHex: res.meeting.issuerHex, regId: res.meeting.regId }
            : null,
        });
        if (!this.cleanedSockets.has(ws)) {
          this._cleanedMark(ws);
          this._decrementIp(att.ip);
          this._setAttachment(ws, null);
          this._safeClose(ws, 1001, "init_frame inject failed");
        }
        return;
      }
    }

    const bridge = this._promoteCrossShardBridge(
      ws,
      isV2,
      acceptorKeyHex,
      att.ip,
      socketId,
      res.bridgeKey,
      "acceptor",
      res.dialerShard,
      res.dialerSocketId,
      ownerKa,
      res.meeting ?? null,
    );

    const dialReadyPromise = this._callShardJson(res.dialerShard, "/internal/peer/dial_ready", {
      socketId: res.dialerSocketId,
      bridgeKey: res.bridgeKey,
      connIdB64: msg.conn_id,
      peerShard: this.localShard,
      peerSocketId: socketId,
      ownerShard: ownerKa,
      meeting: res.meeting ?? null,
    }).catch(() => ({ ok: false }));
    // Gate outbound frames from acceptor until the dialer shard promotes its socket.
    bridge.sendQueue = dialReadyPromise.then((r) => {
      if (!r.ok) {
        bridge.closing = true;
      }
    });
    const dialReady = await dialReadyPromise;
    if (!dialReady.ok) {
      bridge.closing = true;
      await this._cleanupSocketSharded(ws, 1001, "peer closed", { notifyPeer: false });
      this._safeClose(ws, 1001, "peer closed");
    }
  }

  async _alarmSharded() {
    await this._flushExpiredHydratedBridges();
    this.scheduledAlarmMs = null;
    const nowMs = this._now();

    for (const [ws, deadlineMs] of Array.from(this.awaitingCmd.entries())) {
      if (deadlineMs !== undefined && nowMs >= deadlineMs) {
        await this._cleanupSocketSharded(ws);
        this._sendJson(ws, { op: "error", code: "timeout" });
        this._safeClose(ws, 1008, "timeout");
      }
    }

    for (const entry of [...this.v1Pending.values(), ...this.v2Pending.values()]) {
      if (nowMs >= entry.att.deadlineMs) {
        await this._cleanupSocketSharded(entry.ws);
        this._sendJson(entry.ws, { op: "error", code: "timeout" });
        this._safeClose(entry.ws, 1008, "timeout");
      }
    }

    for (const entry of [...this.v1Mailboxes.values(), ...this.v2Mailboxes.values()]) {
      if (typeof entry.att.expiryMs === "number" && nowMs >= entry.att.expiryMs) {
        await this._cleanupSocketSharded(entry.ws);
        this._safeClose(entry.ws, 1000, "expired");
      }
    }

    for (const pool of [...this.v1Standby.values(), ...this.v2Standby.values()]) {
      for (const slot of Array.from(pool)) {
        if (typeof slot.att.expiryMs === "number" && nowMs >= slot.att.expiryMs) {
          await this._cleanupSocketSharded(slot.ws);
          this._safeClose(slot.ws, 1000, "expired");
        }
      }
    }

    for (const bridge of Array.from(this.bridges.values())) {
      const targetWs = bridge.isCrossShard ? bridge.localWs : bridge.dialerWs;
      if (bridge.meetingDeadlineMs !== undefined && nowMs >= bridge.meetingDeadlineMs) {
        await this._cleanupSocketSharded(targetWs, 1000, "meeting stream deadline");
        this._safeClose(targetWs, 1000, "meeting stream deadline");
      } else if (nowMs - bridge.lastActivityMs >= this.config.idleTimeoutMs) {
        await this._cleanupSocketSharded(targetWs, 1000, "idle timeout");
        this._safeClose(targetWs, 1000, "idle timeout");
      }
    }

    const expiredPending = Array.from(
      this.sql.exec(
        "SELECT ns, conn_id_hex, dialer_shard, dialer_socket_id FROM dir_pending WHERE expires_at_ms <= ?",
        nowMs,
      ),
    );
    if (expiredPending.length > 0) {
      this.sql.exec("DELETE FROM dir_pending WHERE expires_at_ms <= ?", nowMs);
      await this._runDirCleanupEffects({ pendings: expiredPending, pendingErrorCode: "timeout" });
    }

    this.sql.exec("DELETE FROM dir_conn_index WHERE expires_at_ms <= ?", nowMs);

    const expiredStandby = Array.from(
      this.sql.exec(
        "SELECT holder_shard, socket_id, standby_id FROM dir_standby WHERE deadline_ms IS NOT NULL AND deadline_ms <= ?",
        nowMs,
      ),
    );
    for (const sb of expiredStandby) {
      this.sql.exec("DELETE FROM dir_standby WHERE standby_id = ?", Number(sb.standby_id));
      await this._safeCallBestEffort(Number(sb.holder_shard), "/internal/peer/close", {
        socketId: String(sb.socket_id),
        code: 1000,
        reason: "expired",
      });
    }

    const expiredMailboxes = Array.from(
      this.sql.exec(
        "SELECT * FROM dir_mailboxes WHERE deadline_ms IS NOT NULL AND deadline_ms <= ?",
        nowMs,
      ),
    );
    for (const mb of expiredMailboxes) {
      this.sql.exec(
        "DELETE FROM dir_mailboxes WHERE ns = ? AND key_hex = ? AND reg_id = ?",
        String(mb.ns),
        String(mb.key_hex),
        Number(mb.reg_id),
      );
      const cleaned = this._collectAndDeleteDirMailboxState(
        String(mb.ns),
        String(mb.key_hex),
        Number(mb.reg_id),
      );
      await this._runDirCleanupEffects({
        standbys: cleaned.standbys,
        pendings: cleaned.pendings,
        pendingErrorCode: "offline",
        standbyReason: "expired",
        meetingControlClosed:
          mb.meeting_issuer_hex !== null
            ? { issuerHex: String(mb.meeting_issuer_hex), regId: Number(mb.reg_id) }
            : null,
        displace: {
          holderShard: Number(mb.holder_shard),
          socketId: String(mb.socket_id),
          regId: Number(mb.reg_id),
          notifyReplaced: false,
        },
      });
    }

    this.sql.exec(
      "DELETE FROM dir_active_streams WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?",
      nowMs,
    );
    this._pruneDirMeetingBindings(nowMs);
    this._pruneDirMeetingOwner(nowMs);
    if (this.config.meeting) {
      this._pruneMeeting(nowMs);
    }
    await this._rescheduleAlarm();
  }
}
