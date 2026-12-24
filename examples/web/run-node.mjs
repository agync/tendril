// Runs client.js under Node 22 or later, which has WebSocket. CI uses this.
import { readFile } from "node:fs/promises";
import { createInterface } from "node:readline/promises";
import { initTendril } from "@tendril-sdk/web";

import { quickstart } from "./client.js";

const wasm = new URL("../pkg/tendril_wasm_bg.wasm", import.meta.resolve("@tendril-sdk/web"));
await initTendril({ module_or_path: await readFile(wasm) });
await quickstart(
  process.argv[2],
  async (question) => {
    const terminal = createInterface({ input: process.stdin, output: process.stdout });
    const answer = await terminal.question(`${question} [y/N] `);
    terminal.close();
    return answer === "y";
  },
  (line) => console.log(line),
);
process.exit(0);
