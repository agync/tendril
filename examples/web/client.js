// Client half for the browser. A browser is always the client and needs a relay: run it
// against the Node sample host, which serves one when TENDRIL_RELAY is set.
import { TendrilWebClient } from "@tendril-sdk/web";

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = await session.pollEvent(300_000);
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") {
      const text = atob(event.data_b64.replaceAll("-", "+").replaceAll("_", "/"));
      return new TextDecoder().decode(Uint8Array.from(text, (c) => c.charCodeAt(0)));
    }
  }
}

/** Pairs from the host's URI, then talks. `confirm` asks the user and resolves a boolean. */
export async function quickstart(pairingUri, confirm, log) {
  // In memory. `openTendrilVault` keeps the identity and roster across reloads.
  const client = await TendrilWebClient.create({ hostId: "browser" });
  const paired = await client.pair({ pairingUri });
  log(`SAS: ${paired.sas}`);
  if (!(await confirm("Host confirmed, and both check strings match?"))) return;
  const targetHostId = paired.host_id;

  // grant hand-over: begin
  const first = await client.connect({ targetHostId });
  const grantJson = await nextData(first);
  await first.close();
  // grant hand-over: end

  const session = await client.connect({ targetHostId, grantJson });
  await session.sendData("hello from the client");
  log(`received: ${await nextData(session)}`);
  await session.close();
}
