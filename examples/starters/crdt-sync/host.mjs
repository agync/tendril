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
