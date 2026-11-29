import init, {
  compute_code_mac,
  compute_code_mac_bytes,
  meeting_mailbox_pub_for_host_bytes,
  meeting_mailbox_pub_for_url_bytes,
} from "../pkg/tendril_wasm.js";

let readyPromise = null;

function ensureReady() {
  if (!readyPromise) {
    readyPromise = init();
  }
  return readyPromise;
}

self.addEventListener("message", async (ev) => {
  const { id, op, code, codeBytes, handshakeHash } = ev.data || {};
  try {
    await ensureReady();
    if (op === "compute_code_mac") {
      let mac;
      if (codeBytes instanceof Uint8Array) {
        try {
          mac = compute_code_mac_bytes(codeBytes, handshakeHash);
        } finally {
          codeBytes.fill(0);
        }
      } else {
        mac = compute_code_mac(code, handshakeHash);
      }
      self.postMessage({ id, ok: true, mac }, [mac.buffer]);
      return;
    }
    if (op === "meeting_mailbox_pub") {
      const { kind, target, epoch } = ev.data;
      let code;
      try {
        code = new TextDecoder().decode(codeBytes);
      } finally {
        if (codeBytes instanceof Uint8Array) {
          codeBytes.fill(0);
        }
      }
      const pub =
        kind === "url"
          ? meeting_mailbox_pub_for_url_bytes(code, target, epoch)
          : meeting_mailbox_pub_for_host_bytes(code, target, epoch);
      self.postMessage({ id, ok: true, mac: pub }, [pub.buffer]);
      return;
    }
    self.postMessage({ id, ok: false, error: `unsupported worker op: ${op}` });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: op === "meeting_mailbox_pub" && err instanceof Error ? err.message : String(err),
      errorCode: err && typeof err.code === "string" ? err.code : null,
    });
  }
});
