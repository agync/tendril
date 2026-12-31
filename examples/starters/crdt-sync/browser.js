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
