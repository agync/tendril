"use strict";

const native = require("./index.node");

// A refused session fails with `code` `refused_revoked`, `refused_pending` or `refused` and the
// wire `closeCode`. An async N-API method can reject only with a napi status code, so the
// native layer prefixes the message with `[tendril:CODE:CLOSE] ` and this layer moves the two
// fields onto the error.
const REFUSAL_TAG = /^\[tendril:(refused(?:_revoked|_pending)?):(\d+)\] /;

// Meeting calls reject with `[tendril-code:CODE] ` ahead of the message for the same reason.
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
  "groupV2InitSingle",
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
wrap(native.Session.prototype, ["sendData", "pollEvent", "rekey", "close"]);
wrap(native.GroupV2.prototype, [
  "sync",
  "sendTo",
  "broadcast",
  "pushQuorumGrant",
  "pollEvent",
]);
for (const name of ["setMeshRoutesEdges", "verifiedMemberPinsJson", "authorizePeer"]) {
  const original = native.GroupV2.prototype[name];
  Object.defineProperty(native.GroupV2.prototype, name, {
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
for (const name of [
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
