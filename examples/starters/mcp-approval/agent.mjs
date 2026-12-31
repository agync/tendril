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
