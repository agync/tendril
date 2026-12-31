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
