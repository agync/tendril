// Client half: `client.mjs URI`, or `client.mjs ADDRESS CODE` for a typed code.
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000;

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = JSON.parse(await session.pollEvent(WAIT_MS));
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url");
  }
}

const client = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./client-state", "phone");
const args = process.argv.slice(2);

// A URI pins the host and stores its routes, so no address is needed. After a
// typed code, the address comes from the host and both sides confirm.
const address = args.length === 1 ? null : args[0];
const paired = JSON.parse(
  address ? await client.pairInitiate(address, args[1]) : await client.pairUri(args[0]),
);
console.log("SAS:", paired.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal.question("Host confirmed, and both check strings match? [y/N] ");
terminal.close();
if (answer !== "y") throw new Error("not confirmed");
const hostId = paired.host_id;
if (address) client.confirmPeer(hostId, paired.sas); // host_id, not device_id

// grant hand-over: begin
// Name no grant: the host grants on the session, and the client keeps the grant.
const session = await client.connect(address, hostId);
// grant hand-over: end
await session.sendData(Buffer.from("hello from the client"));
console.log("received:", (await nextData(session)).toString());
await session.close();
process.exit(0);
