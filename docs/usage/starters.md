---
type: Guide
title: Starter templates
description: Two copy-paste 50-line starter templates for MCP or local-agent tool approval over QR and zero-account CRDT browser sync with an expiring grant.
status: stable
tags: [usage, pairing, grants, starters]
---

# Starter templates

Two minimal, dependency-free templates you can copy straight into an app:

- **MCP / local-agent phone approval (`examples/starters/mcp-approval/`)**: a local agent prints a pairing QR URI, grants `tool.approve` only to the paired phone, sends one tool-call approval request, and re-checks the grant on the host before accepting the reply.
- **CRDT browser sync with an expiring grant (`examples/starters/crdt-sync/`)**: a Node host serves a relay and grants a short-lived `doc.sync` capability to a zero-account browser client; after the TTL expires, the host refuses updates without mutating local state.

Both pairs run under `make examples/starters`. For the full multi-language quick starts, see [Quick starts](quick-start.md). For chunking and capability design above `DATA` frames, see [Layering CRDT, sync, and group engines](layering-sync-engines.md).

## MCP / local-agent phone approval over QR

```bash
npm install @tendril-sdk/node
```

Run the agent in one terminal, then pass its printed `URI:` to the phone in another:

```bash
node examples/starters/mcp-approval/agent.mjs
node examples/starters/mcp-approval/phone.mjs "<pairing-uri>"
```

### Agent half (`examples/starters/mcp-approval/agent.mjs`)

<!-- include: examples/starters/mcp-approval/agent.mjs -->

```javascript
// Agent half: pair a phone over QR, grant tool.approve, ask for one approval.
import { randomUUID } from "node:crypto";
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000;

async function nextData(session) {
  for (;;) {
    const event = JSON.parse(await session.pollEvent(WAIT_MS));
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url");
  }
}

const host = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./agent-state", "mcp-agent");
await host.serveDirect(process.env.TENDRIL_LISTEN ?? "0.0.0.0:7000");
if (process.env.TENDRIL_RELAY) await host.serveRelay(process.env.TENDRIL_RELAY);
console.log("URI:", JSON.parse(await host.issuePairingUri()).uri);

const request = JSON.parse(await host.pairAccept(WAIT_MS));
console.log("SAS:", request.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal
  .question("Does the phone show the same check string? [y/N] ")
  .finally(() => terminal.close());
if (answer !== "y") throw new Error("not confirmed");
host.confirmPeer(request.device_id, request.sas);
console.log("CONFIRMED");

const session = await host.acceptSession(WAIT_MS);
let approved = false;
try {
  if (session.peerId !== request.device_id) throw new Error("unexpected peer");
  const ttl = Number(process.env.TENDRIL_GRANT_TTL || 3600);
  if (!session.authorize("tool.approve")) await session.grant(["tool.approve"], ttl);
  const req = { id: randomUUID(), tool: "git.push", args: { remote: "origin", branch: "main" } };
  await session.sendData(Buffer.from(JSON.stringify(req)));
  const raw = await nextData(session);
  let reply = null;
  try {
    if (raw) reply = JSON.parse(raw.toString("utf8"));
  } catch {
    reply = null;
  }
  approved = session.authorize("tool.approve") && reply?.id === req.id && reply?.approved === true;
} finally {
  await session.close().catch(() => {});
}
console.log(approved ? "APPROVED" : "DENIED");
process.exit(approved ? 0 : 1);
```

### Phone half (`examples/starters/mcp-approval/phone.mjs`)

<!-- include: examples/starters/mcp-approval/phone.mjs -->

```javascript
// Phone half: pair from a QR URI, verify SAS, approve or deny one tool call.
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000;

async function nextData(session) {
  for (;;) {
    const event = JSON.parse(await session.pollEvent(WAIT_MS));
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url");
  }
}

const uri = process.argv[2];
if (!uri) throw new Error("usage: phone.mjs <pairing-uri>");

const client = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./phone-state", "phone");
const paired = JSON.parse(await client.pairUri(uri));
console.log("SAS:", paired.sas);

const terminal = createInterface({ input: process.stdin, output: process.stdout });
let session;
try {
  const confirmed = await terminal.question("Agent confirmed, and both check strings match? [y/N] ");
  if (confirmed !== "y") throw new Error("not confirmed");

  session = await client.connect(null, paired.host_id);
  const raw = await nextData(session);
  if (!raw) throw new Error("agent closed before sending request");
  const req = JSON.parse(raw.toString("utf8"));
  if (!req || typeof req.id !== "string" || !req.id || typeof req.tool !== "string" || !req.tool) {
    throw new Error("invalid approval request");
  }
  const answer = await terminal.question(
    `Approve ${req.tool}(${JSON.stringify(req.args ?? {})})? [y/N] `,
  );
  await session.sendData(Buffer.from(JSON.stringify({ id: req.id, approved: answer === "y" })));
} finally {
  terminal.close();
  if (session) await session.close().catch(() => {});
}
process.exit(0);
```

## CRDT browser sync with an expiring grant

A browser cannot listen or dial TCP, so the host needs a relay (`TENDRIL_RELAY`). Set `TENDRIL_GRANT_TTL` (seconds, default `300`) to cap how long the browser may sync before the host fails closed.

```bash
npm install @tendril-sdk/node @tendril-sdk/web
```

The starter uses a tiny `Map`-backed placeholder adapter so it runs with zero external dependencies. Replace `doc.merge` and `doc.encode` with your CRDT engine:

- **Yjs**: `Y.applyUpdate(yDoc, payload)` and `Buffer.from(Y.encodeStateAsUpdate(yDoc))`
- **Automerge**: `Automerge.receiveSyncMessage(...)` and `const [, msg] = Automerge.generateSyncMessage(...)`, sending `Buffer.from(msg)` when non-null

### Host half (`examples/starters/crdt-sync/host.mjs`)

<!-- include: examples/starters/crdt-sync/host.mjs -->

```javascript
// Host half: pair one browser, grant doc.sync with a short TTL, and merge updates.
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000, MAX_SYNC_FRAME = 65_499, entries = new Map();
// Swap merge/encode for Y.applyUpdate/Y.encodeStateAsUpdate or Automerge.receiveSyncMessage.
const doc = {
  merge(raw) {
    const op = JSON.parse(raw.toString("utf8"));
    if (!op || typeof op !== "object" || Array.isArray(op)) throw new Error("bad op");
    if (typeof op.key !== "string" || !("value" in op)) throw new Error("bad op");
    entries.set(op.key, op.value);
  },
  encode: () => Buffer.from(JSON.stringify(Object.fromEntries(entries))),
};
const sendJson = (s, body) => s.sendData(Buffer.from(JSON.stringify(body)));
const reject = async (s, code, error) => { await sendJson(s, { error }); await s.close(code, error); };
async function nextData(session) {
  for (;;) {
    const ev = JSON.parse(await session.pollEvent(WAIT_MS));
    if (ev.status === "eof" || ev.event === "closed") return null;
    if (ev.status === "would_block") throw new Error("timeout waiting for data");
    if (ev.event === "data") return Buffer.from(ev.data_b64, "base64url");
  }
}

const host = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./host-state", "doc-host");
await host.serveDirect(process.env.TENDRIL_LISTEN ?? "0.0.0.0:7000");
if (process.env.TENDRIL_RELAY) await host.serveRelay(process.env.TENDRIL_RELAY);
console.log("URI:", JSON.parse(await host.issuePairingUri()).uri);
const req = JSON.parse(await host.pairAccept(WAIT_MS));
console.log("SAS:", req.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal.question("Does the client show the same check string? [y/N] ");
terminal.close();
if (answer !== "y") throw new Error("not confirmed");
host.confirmPeer(req.device_id, req.sas);
console.log("CONFIRMED");
const session = await host.acceptSession(WAIT_MS);
if (session.peerId !== req.device_id) throw new Error("unexpected peer");
if (!session.authorize("doc.sync")) await session.grant(["doc.sync"], Number(process.env.TENDRIL_GRANT_TTL ?? 300));
for (let payload; (payload = await nextData(session)); ) {
  if (!session.authorize("doc.sync")) {
    console.log("GRANT_EXPIRED");
    await reject(session, 4002, "grant_expired");
    break;
  }
  if (payload.length > MAX_SYNC_FRAME) { await reject(session, 1008, "frame_too_large"); break; }
  try { doc.merge(payload); } catch { await sendJson(session, { error: "invalid_update" }); continue; }
  console.log("MERGED:", doc.encode().toString("utf8"));
  await session.sendData(doc.encode());
}
host.close();
process.exit(0);
```

### Browser half (`examples/starters/crdt-sync/browser.js`)

<!-- include: examples/starters/crdt-sync/browser.js -->

```javascript
// Browser half: pair from a host URI, sync CRDT updates under the host's grant.
import { TendrilWebClient, b64urlDecode } from "@tendril-sdk/web";

const MAX_SYNC_FRAME = 65_499;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Pairs from `pairingUri`, connects over relay, and returns sync helpers. */
export async function syncDoc(pairingUri, confirm, log = () => {}) {
  // In memory; use `openTendrilVault` to persist identity and roster across reloads.
  const client = await TendrilWebClient.create({ hostId: "browser" });
  const paired = await client.pair({ pairingUri });
  log(`SAS: ${paired.sas}`);
  if (!(await confirm("Host confirmed, and both check strings match?"))) return null;
  const session = await client.connect({ targetHostId: paired.host_id });

  const sendUpdate = async (update) => {
    const bytes = typeof update === "string" ? encoder.encode(update) : update;
    if (bytes.byteLength > MAX_SYNC_FRAME) throw new Error("sync frame exceeds limit");
    await session.sendData(bytes);
  };

  const nextFrame = async (timeoutMs = 30_000) => {
    for (;;) {
      const event = await session.pollEvent(timeoutMs);
      if (event.status === "eof" || event.event === "closed") return null;
      if (event.status === "would_block") throw new Error("timeout waiting for frame");
      if (event.event === "grant_updated") { log("GRANT_UPDATED"); continue; }
      if (event.event === "grant_rejected") { log("GRANT_REJECTED"); continue; }
      if (event.event === "data") return decoder.decode(b64urlDecode(event.data_b64));
    }
  };

  return { session, sendUpdate, nextFrame };
}
```

Both templates keep one `DATA` frame at or below `65,499` bytes so the same framing works on wire v1 and wire v2. Chunk larger snapshots using the envelope in [Layering CRDT, sync, and group engines](layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).
