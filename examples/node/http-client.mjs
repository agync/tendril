// HTTP/2 to a host that serves its app over a paired session (examples/go/http/host).
// `http-client.mjs URI [PATH]` pairs with the host and gets one path of its app.
import http2 from "node:http2";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";
import tendril from "@tendril-sdk/node";

/**
 * One HTTP/2 connection to a paired host. Every request on it shares one session and its stream.
 * Without an address it dials the stored routes. Nothing listens on this device.
 */
export async function connectHttp(client, hostId, address) {
  const options = { stream: true, ...(address && { endpoint: address }) };
  const session = await client.connectWithOptions(hostId, JSON.stringify(options));
  let stream;
  try {
    // The PING finds a path that died without a word.
    stream = await session.openStream({ keepaliveMs: 30_000 });
  } catch (error) {
    await session.close().catch(() => {});
    throw error;
  }
  const http = http2.connect("http://app", { createConnection: () => stream });
  http.on("error", () => {}); // each request reports it
  stream.once("close", () => session.close().catch(() => {}));
  return http;
}

/** Sends one request. It resolves only with a whole response: a cut one rejects. */
export function request(http, headers, body, { signal } = {}) {
  return new Promise((resolve, reject) => {
    // An app may refuse a body that comes without its length.
    const length = body === undefined ? {} : { "content-length": Buffer.byteLength(body) };
    const call = http.request({ ...length, ...headers }, { signal, endStream: body === undefined });
    const chunks = [];
    let response;
    let failure;
    call.on("response", (received) => (response = received));
    call.on("data", (chunk) => chunks.push(chunk));
    call.on("error", (error) => (failure = error));
    // `end` also comes for a stream that was cut: the reset code tells.
    call.on("close", () => {
      if (failure || !response || call.rstCode !== http2.constants.NGHTTP2_NO_ERROR) {
        reject(failure ?? new Error(`the response was cut (code ${call.rstCode})`));
        return;
      }
      resolve({ status: response[":status"], headers: response, body: Buffer.concat(chunks) });
    });
    if (body !== undefined) call.end(body);
  });
}

async function main(uri, path = "/") {
  const client = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./client-state", "phone");
  const paired = JSON.parse(await client.pairUri(uri));
  console.log("SAS:", paired.sas);
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  const answer = await terminal.question("Host confirmed, and both check strings match? [y/N] ");
  terminal.close();
  if (answer !== "y") throw new Error("not confirmed");

  const http = await connectHttp(client, paired.host_id);
  const response = await request(http, { ":path": path });
  console.log(response.status);
  process.stdout.write(response.body);
  http.close(() => process.exit(0));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await main(...process.argv.slice(2));
