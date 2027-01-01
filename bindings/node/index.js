"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { Duplex } = require("node:stream");

// One prebuilt package per platform. npm/platforms.json lists the same set.
const PACKAGES = {
  "linux-x64": "@tendril-sdk/node-linux-x64-gnu",
  "linux-arm64": "@tendril-sdk/node-linux-arm64-gnu",
  "darwin-arm64": "@tendril-sdk/node-darwin-arm64",
  "win32-x64": "@tendril-sdk/node-win32-x64-msvc",
};

function loadNative() {
  // A source checkout and the release tarball carry the addon next to this file.
  if (fs.existsSync(path.join(__dirname, "index.node"))) {
    return require("./index.node");
  }
  const key = `${process.platform}-${process.arch}`;
  const name = PACKAGES[key];
  let cause;
  if (name) {
    try {
      return require(name);
    } catch (err) {
      cause = err;
    }
  }
  const musl =
    process.platform === "linux" && !process.report.getReport().header.glibcVersionRuntime;
  let reason;
  if (!name || musl) {
    reason = "there is no prebuilt package for this platform";
  } else if (cause.code === "MODULE_NOT_FOUND" && cause.message.includes(`'${name}'`)) {
    reason = `the package ${name} is not installed; reinstall without --omit=optional`;
  } else {
    reason = `the package ${name} failed to load: ${cause.message.split("\n")[0]}`;
  }
  throw new Error(
    `@tendril-sdk/node: no native addon for ${key}${musl ? " (musl)" : ""}: ${reason}. ` +
      `Supported: ${Object.keys(PACKAGES).join(", ")} (Linux needs glibc 2.34 or later). ` +
      "musl and Intel Mac are not supported.",
    { cause },
  );
}

const native = loadNative();

// A refused session fails with `code` `refused_revoked`, `refused_pending` or `refused` and the
// wire `closeCode`. An async N-API method can reject only with a napi status code, so the
// native layer prefixes the message with `[tendril:CODE:CLOSE] ` and this layer moves the two
// fields onto the error.
const REFUSAL_TAG = /^\[tendril:(refused(?:_revoked|_pending)?):(\d+)\] /;

// Meeting, pairing and confirm calls fail with `[tendril-code:CODE] ` ahead of the message for the
// same reason.
const CODE_TAG = /^\[tendril-code:([a-z0-9_]+)\] /;

function typed(err) {
  if (err instanceof Error && typeof err.message === "string") {
    const c = CODE_TAG.exec(err.message);
    if (c) {
      err.message = err.message.slice(c[0].length);
      err.code = c[1];
      return err;
    }
    const m = REFUSAL_TAG.exec(err.message);
    if (m) {
      err.message = err.message.slice(m[0].length);
      err.code = m[1];
      err.closeCode = Number(m[2]);
    }
  }
  return err;
}

function wrap(proto, names) {
  for (const name of names) {
    const original = proto[name];
    const wrapped = {
      async [name](...args) {
        try {
          return await original.apply(this, args);
        } catch (err) {
          throw typed(err);
        }
      },
    }[name];
    Object.defineProperty(proto, name, {
      value: wrapped,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  }
}

wrap(native.Endpoint.prototype, [
  "connect",
  "connectV2",
  "connectWithOptions",
  "awaitHostConfirmation",
  "pairInitiate",
  "pairAccept",
  "pairV2Initiate",
  "pairV2Accept",
  "pairUri",
  "pairV2Uri",
  "issueShareUri",
  "listShares",
  "withdrawShare",
  "kickShareDevice",
  "connectShare",
  "enrollInitiate",
  "groupV2InitSingle",
  "groupV2RemoveMember",
  "groupV2ValidateProposal",
  "groupV2PrepareAndSignManifest",
  "groupV2SignGrant",
  "groupV2SignCrl",
  "groupV2RegisterPinnedGenesis",
  "groupV2IngestManifest",
  "groupV2IngestEpochBatch",
  "groupV2IngestCrl",
  "groupV2IngestLocalGrant",
  "groupV2Forget",
  "groupV2ListJson",
  "groupV2Open",
]);
wrap(native.Endpoint.prototype, ["acceptSession", "acceptV2"]);
wrap(native.Session.prototype, ["grant", "sendData", "pollEvent", "rekey", "close"]);
wrap(native.GroupV2.prototype, [
  "sync",
  "sendTo",
  "broadcast",
  "pushQuorumGrant",
  "pollEvent",
]);
wrapSync(native.Endpoint.prototype, ["confirmPeer", "forgetHost"]);
wrapSync(native.GroupV2.prototype, [
  "setMeshRoutesEdges",
  "verifiedMemberPinsJson",
  "authorizePeer",
]);
for (const name of [
  "parseShareUri",
  "groupV2DeriveGenesis",
  "groupV2AssembleManifest",
  "groupV2AssembleGrant",
  "groupV2AssembleCrl",
]) {
  const original = native[name];
  native[name] = {
    [name](...args) {
      try {
        return original(...args);
      } catch (err) {
        throw typed(err);
      }
    },
  }[name];
}

function wrapSync(proto, names) {
  for (const name of names) {
    const original = proto[name];
    Object.defineProperty(proto, name, {
      value: {
        [name](...args) {
          try {
            return original.apply(this, args);
          } catch (err) {
            throw typed(err);
          }
        },
      }[name],
      writable: true,
      configurable: true,
      enumerable: false,
    });
  }
}

function abortReason(signal) {
  const reason = signal.reason;
  if (reason instanceof Error) {
    return reason;
  }
  const err = new Error(reason === undefined ? "The operation was aborted" : String(reason));
  err.name = "AbortError";
  return err;
}

// Runs `run(cancelId)` so that aborting `signal` drops the native future: the switch is
// registered before the call starts, so an abort that lands first still cancels it.
async function cancellable(signal, run) {
  if (signal?.aborted) {
    throw abortReason(signal);
  }
  const id = native.registerCancel();
  const onAbort = () => native.cancelCall(id);
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    return await run(id);
  } catch (err) {
    if (signal?.aborted) {
      throw abortReason(signal);
    }
    throw typed(err);
  } finally {
    signal?.removeEventListener("abort", onAbort);
    native.releaseCancel(id);
  }
}

const proto = native.Endpoint.prototype;
const nativeOpenMeeting = proto.openMeeting;
const nativeWaitMeeting = proto.waitMeeting;
const nativePairMeeting = proto.pairMeeting;

function define(target, name, fn) {
  Object.defineProperty(target, name, {
    value: fn,
    writable: true,
    configurable: true,
    enumerable: false,
  });
}

define(proto, "openMeeting", {
  async openMeeting(relayUrl, options) {
    const { signal, ...rest } = options ?? {};
    return cancellable(signal, (id) => nativeOpenMeeting.call(this, relayUrl, rest, id));
  },
}.openMeeting);
define(proto, "waitMeeting", {
  async waitMeeting(meetingId, timeoutMs, options) {
    const { signal } = options ?? {};
    return cancellable(signal, (id) => nativeWaitMeeting.call(this, meetingId, timeoutMs, id));
  },
}.waitMeeting);
define(proto, "pairMeeting", {
  async pairMeeting(relayUrl, code, options) {
    const { signal, ...rest } = options ?? {};
    return cancellable(signal, (id) => nativePairMeeting.call(this, relayUrl, code, rest, id));
  },
}.pairMeeting);
wrap(proto, ["closeMeeting"]);

for (const name of ["meetingMailboxPub", "meetingMailboxPubForUrl"]) {
  const original = native[name];
  native[name] = {
    async [name](...args) {
      try {
        return await original(...args);
      } catch (err) {
        throw typed(err);
      }
    },
  }[name];
}

// Byte streams. The native object is the runtime stream; this class gives it the Duplex rules.
// It holds none of the peer's bytes beyond what a reader asked for, so a revoke leaves nothing
// behind.

const LINGER_MS = 10_000;
// The longest linger, and the limit of the wait after both sides ended.
const MAX_LINGER_MS = 120_000;
const STREAM_OPTIONS = ["window", "maxSendWindow", "requiredCap", "keepaliveMs", "timeoutMs"];

function streamError(code, message) {
  return Object.assign(new Error(message), { code });
}

function ignore() {}

class TendrilStream extends Duplex {
  #native;
  #reading = false;
  // `closeStream` was called: input is dropped from then on.
  #closing = null;
  // The peer has read or discarded everything that was written.
  #delivered = false;
  // Set while `_destroy` waits for the peer after both sides ended.
  #lingering = null;

  constructor(native) {
    super({ allowHalfOpen: true, readableHighWaterMark: 0 });
    this.#native = native;
    // Tells of a revoke or a lost peer also while nobody reads or writes.
    native.ended().catch((err) => this.#broke(typed(err)));
  }

  /** The authenticated peer: its device id, or its host id on the side that dialed. */
  get peerId() {
    return this.#native.peerId;
  }

  #broke(err) {
    if (this.destroyed || this.#closing) return;
    try {
      this.#native.check();
    } catch (cause) {
      this.destroy(typed(cause));
      return;
    }
    // The peer ended its side before the connection broke: that input is still to be read.
    if (this.readableEnded) this.destroy(err);
    else this.once("end", () => this.destroy(err));
  }

  // Throws the cause when the input must not be read any more.
  #readable() {
    try {
      this.#native.check();
      return true;
    } catch (err) {
      this.destroy(typed(err));
      return false;
    }
  }

  // Bytes that wait in the Duplex go through here too, so a revoke reaches them.
  read(size) {
    if (this.#closing) return null;
    if (this.destroyed ? this.errored : !this.#readable()) return null;
    return super.read(size);
  }

  _read() {
    this.#pull();
  }

  #pull() {
    if (this.#reading) return;
    this.#reading = true;
    this.#native.read().then(
      (chunk) => {
        this.#reading = false;
        if (this.destroyed) return;
        if (this.#closing) {
          if (chunk !== null) this.#pull();
          return;
        }
        // A revoke can land between the read and this turn.
        if (this.#readable()) this.push(chunk);
      },
      (err) => {
        this.#reading = false;
        if (!this.destroyed && !this.#closing) this.destroy(typed(err));
      },
    );
  }

  _write(chunk, encoding, callback) {
    this.#native.write(chunk).then(
      () => callback(),
      (err) => callback(typed(err)),
    );
  }

  _final(callback) {
    try {
      this.#native.shutdownWrite();
    } catch (err) {
      callback(typed(err));
      return;
    }
    callback();
  }

  _destroy(err, callback) {
    if (err === null && this.readableEnded && this.writableFinished) {
      // Both sides ended: `close` waits until the peer has read or discarded everything.
      let late = null;
      const timer = setTimeout(() => {
        late = streamError("stream_timeout", "the peer did not read everything in time");
        this.#native.abort();
      }, MAX_LINGER_MS);
      this.#lingering = this.#deliver().then(
        () => {
          clearTimeout(timer);
          callback(null);
        },
        (cause) => {
          clearTimeout(timer);
          callback(late ?? typed(cause));
        },
      );
      return;
    }
    if (!this.#delivered) this.#native.abort();
    this.#native.release();
    callback(err);
  }

  async #deliver() {
    try {
      await this.#native.ended();
      // The last frames for the peer are written.
      await this.#native.close(LINGER_MS);
      this.#delivered = true;
    } finally {
      this.#native.release();
    }
  }

  destroy(err, callback) {
    // A second destroy ends the wait for a peer that does not read.
    if (this.destroyed && this.#lingering) this.#native.abort();
    return super.destroy(err, callback);
  }

  /**
   * Ends the write side, drops unread input and resolves when the peer has read or discarded
   * everything and has ended its side too, `lingerMs` (0 to 120000) at most. Rejects otherwise,
   * and the stream is destroyed; a `lingerMs` out of bounds leaves it open. Success does not
   * prove that the peer read the bytes.
   */
  closeStream(lingerMs = LINGER_MS) {
    if (!(Number.isFinite(lingerMs) && lingerMs >= 0 && lingerMs <= MAX_LINGER_MS)) {
      const message = "lingerMs must be a number from 0 to 120000";
      return Promise.reject(streamError("stream_invalid_config", message));
    }
    this.#closing ??= this.#close(lingerMs);
    return this.#closing;
  }

  async #close(lingerMs) {
    // The result is reported by the promise: an `error` event alone must not end the process.
    this.on("error", ignore);
    // Not before `#closing` is set.
    await null;
    const deadline = performance.now() + lingerMs;
    const left = () => Math.max(0, Math.round(deadline - performance.now()));
    if (!this.destroyed) {
      this.#pull();
      if (!this.writableFinished) await this.#flushed(lingerMs);
    }
    if (!this.destroyed) {
      try {
        await this.#native.close(left());
      } catch (err) {
        const cause = typed(err);
        this.destroy(cause);
        throw cause;
      }
      this.#delivered = true;
      this.destroy();
      return;
    }
    // Both sides had ended, so the Duplex destroyed itself and waits for the peer. The runtime
    // ends that wait after the linger.
    if (this.#lingering) {
      await Promise.all([this.#native.close(left()).catch(ignore), this.#lingering]);
    }
    if (this.errored || !this.#delivered) {
      throw this.errored ?? streamError("stream_closed", "the stream is closed");
    }
  }

  // Waits until the queued writes have left the Duplex, `ms` at most.
  #flushed(ms) {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.off("finish", done);
        this.off("close", done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.once("finish", done);
      this.once("close", done);
      if (!this.writableEnded) this.end();
    });
  }
}

const nativeOpenStream = native.Session.prototype.openStream;
define(native.Session.prototype, "openStream", {
  async openStream(options) {
    // A misspelled option must not open a stream without it.
    for (const name of Object.keys(options ?? {})) {
      if (!STREAM_OPTIONS.includes(name)) {
        throw streamError("stream_invalid_config", `unknown stream option: ${name}`);
      }
    }
    try {
      return new TendrilStream(await nativeOpenStream.call(this, options));
    } catch (err) {
      throw typed(err);
    }
  },
}.openStream);

/** `true` for the error of a refused session: `code` is `refused_*` and `closeCode` is set. */
function isRefusedError(err) {
  return (
    err instanceof Error &&
    typeof err.code === "string" &&
    err.code.startsWith("refused") &&
    typeof err.closeCode === "number"
  );
}

module.exports = native;
module.exports.isRefusedError = isRefusedError;
// Node's ESM loader finds named exports by reading this file without running it, so each one
// is spelled out. A test keeps the list in step with the addon and index.d.ts.
module.exports.deviceId = native.deviceId;
module.exports.fingerprintHost = native.fingerprintHost;
module.exports.fingerprintDevice = native.fingerprintDevice;
module.exports.pairingSas = native.pairingSas;
module.exports.computeCodeMac = native.computeCodeMac;
module.exports.verifyRotationChainJson = native.verifyRotationChainJson;
module.exports.verifyGrantJson = native.verifyGrantJson;
module.exports.verifyWakeTag = native.verifyWakeTag;
module.exports.verifyRouteSet = native.verifyRouteSet;
module.exports.parseShareUri = native.parseShareUri;
module.exports.meetingMailboxPub = native.meetingMailboxPub;
module.exports.meetingMailboxPubForUrl = native.meetingMailboxPubForUrl;
module.exports.groupV2DeriveGenesis = native.groupV2DeriveGenesis;
module.exports.groupV2AssembleManifest = native.groupV2AssembleManifest;
module.exports.groupV2AssembleGrant = native.groupV2AssembleGrant;
module.exports.groupV2AssembleCrl = native.groupV2AssembleCrl;
module.exports.Endpoint = native.Endpoint;
module.exports.Session = native.Session;
module.exports.Group = native.Group;
module.exports.GroupV2 = native.GroupV2;
