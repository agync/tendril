"use strict";

const fs = require("node:fs");
const path = require("node:path");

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
  "pairInitiate",
  "pairAccept",
  "pairV2Initiate",
  "pairV2Accept",
  "pairUri",
  "pairV2Uri",
  "enrollInitiate",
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
wrap(native.Session.prototype, ["grant", "sendData", "pollEvent", "rekey", "close"]);
wrap(native.GroupV2.prototype, [
  "sync",
  "sendTo",
  "broadcast",
  "pushQuorumGrant",
  "pollEvent",
]);
wrapSync(native.Endpoint.prototype, ["confirmPeer"]);
wrapSync(native.GroupV2.prototype, [
  "setMeshRoutesEdges",
  "verifiedMemberPinsJson",
  "authorizePeer",
]);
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
