// Host half: show a pairing URI, confirm the client, grant, then talk.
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

const host = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./host-state", "laptop");
const address = await host.serveDirect(process.env.TENDRIL_LISTEN ?? "0.0.0.0:7000");
// A browser cannot dial TCP: it reaches this host through a relay.
if (process.env.TENDRIL_RELAY) await host.serveRelay(process.env.TENDRIL_RELAY);
// Show the URI as a QR code. The client scans or pastes it.
console.log("URI:", JSON.parse(await host.issuePairingUri()).uri);
// Or the client types the code and this host's address.
console.log("ADDRESS:", address);
console.log("CODE:", host.issueCode("lan"));

const request = JSON.parse(await host.pairAccept(WAIT_MS));
console.log("SAS:", request.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal.question("Does the client show the same check string? [y/N] ");
terminal.close();
if (answer !== "y") throw new Error("not confirmed");
host.confirmPeer(request.device_id, request.sas);
console.log("CONFIRMED");

// grant hand-over: begin
// Minting a grant does not send it. Send it over a first session, which holds no
// capability. The client keeps it and reconnects presenting it.
const grant = host.mintGrant(request.device_id, ["notes.sync"], 3600);
const first = await host.acceptSession(WAIT_MS);
if (first.peerId !== request.device_id) {
  throw new Error("another device connected before the one just paired");
}
await first.sendData(Buffer.from(grant));
await nextData(first); // resolves null when the client closes
// grant hand-over: end

const session = await host.acceptSession(WAIT_MS);
if (!(await session.authorize("notes.sync"))) throw new Error("no valid grant presented");
console.log("authorize(notes.sync): true");
console.log("received:", (await nextData(session)).toString());
await session.sendData(Buffer.from("hello from the host"));
await nextData(session);
process.exit(0);
