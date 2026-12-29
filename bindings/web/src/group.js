const GROUP_TOKEN = Symbol("TendrilWebGroup");
const OBSERVER_TOKEN = Symbol("TendrilWebGroupV2Observer");
const encoder = new TextEncoder();

/** Largest application payload one group frame can carry (mirrors the core frame limit). */
export const MAX_GROUP_PAYLOAD_LEN = 65499;
/** Default number of concurrent per-peer sends in one broadcast. */
export const DEFAULT_GROUP_SEND_CONCURRENCY = 8;
/** Default per-peer send timeout in milliseconds. */
export const DEFAULT_GROUP_SEND_TIMEOUT_MS = 1000;

const EVENT_QUEUE_CAP = 1024;
const CONTROL_EVENT_RESERVE = 64;
const DEFAULT_PUMP_POLL_MS = 250;
/** Distinct queued audit entries one sender may hold; further distinct entries are dropped from the queue (listeners still see them). */
const MAX_AUDIT_ENTRIES_PER_SENDER = 8;

function copyAudit(audit) {
  return audit !== null && typeof audit === "object" && !Array.isArray(audit) ? { ...audit } : audit;
}

function errText(err) {
  return err && err.message ? err.message : String(err);
}

function withTimeout(promise, ms, label) {
  let timer = null;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(label)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** Matches `bundle_outcomes` and `edge_outcomes` to pending v2 frame events by `frame_seq`. */
export function matchGroupV2FrameOutcomes(bundleEvents, edgeEvents, result) {
  const applyList = (events, outcomes) => {
    const bySeq = new Map();
    for (const entry of outcomes ?? []) {
      if (typeof entry?.frame_seq === "number") {
        bySeq.set(entry.frame_seq, entry);
      }
    }
    for (const ev of events) {
      const entry = typeof ev.frame_seq === "number" ? bySeq.get(ev.frame_seq) : null;
      ev.applied = entry?.status === "applied";
      if (entry?.status === "rejected") {
        ev.error = entry.error;
      } else if (!entry) {
        ev.error = "evicted from pending buffer before apply";
      }
    }
  };
  applyList(bundleEvents, result?.bundle_outcomes);
  applyList(edgeEvents, result?.edge_outcomes);
}

/**
 * Group fan-out and inbound delivery over the app's per-peer sessions.
 *
 * This class only moves bytes. Every membership, capability, revocation, and recipient decision is
 * answered by the WASM group book through `backend`; nothing here interprets a manifest.
 */
export class TendrilWebGroup {
  #groupId;
  #backend;
  #sessionFor;
  #concurrency;
  #sendTimeoutMs;
  #pumpPollMs;
  #sessions = new Map();
  #pumps = new Map();
  #queue = [];
  #waiters = [];
  #auditQueued = new Map();
  #auditKeys = new WeakMap();
  #auditPerSender = new Map();
  #revokedAudited = new Set();
  #listeners = new Map();
  #closed = false;
  #localRevoked = false;
  #onClose;

  constructor(token, groupId, backend, options = {}, onClose = null) {
    if (token !== GROUP_TOKEN) {
      throw new Error("Use TendrilWebClient.openGroup()");
    }
    const {
      sessionFor = null,
      concurrency = DEFAULT_GROUP_SEND_CONCURRENCY,
      sendTimeoutMs = DEFAULT_GROUP_SEND_TIMEOUT_MS,
      pumpPollMs = DEFAULT_PUMP_POLL_MS,
    } = options;
    if (!Number.isInteger(concurrency) || concurrency < 1) {
      throw new RangeError("concurrency must be a positive integer");
    }
    if (!Number.isFinite(sendTimeoutMs) || sendTimeoutMs <= 0) {
      throw new RangeError("sendTimeoutMs must be positive");
    }
    if (sessionFor !== null && typeof sessionFor !== "function") {
      throw new TypeError("sessionFor must be a function");
    }
    this.#groupId = groupId;
    this.#backend = backend;
    this.#sessionFor = sessionFor;
    this.#concurrency = concurrency;
    this.#sendTimeoutMs = sendTimeoutMs;
    this.#pumpPollMs = pumpPollMs;
    this.#onClose = onClose;
  }

  static _create(groupId, backend, options, onClose) {
    return new TendrilWebGroup(GROUP_TOKEN, groupId, backend, options, onClose);
  }

  get groupId() {
    return this.#groupId;
  }

  isClosed() {
    return this.#closed;
  }

  #ensureOpen() {
    if (this.#closed) {
      throw new Error("TendrilWebGroup is closed");
    }
  }

  /** Active members of the stored manifest, as answered by the WASM group book. */
  members() {
    this.#ensureOpen();
    return this.#backend.members();
  }

  /** Resolves `true` when `peerId` holds `cap` now; rejects with the core error otherwise. */
  authorizePeer(peerId, cap) {
    this.#ensureOpen();
    this.#backend.authorize(peerId, cap);
    return true;
  }

  /**
   * Registers an established session for its authenticated peer and starts delivering its inbound
   * group data. The group owns polling of attached sessions until they are detached.
   */
  attach(session) {
    this.#ensureOpen();
    const peerId = session?.peerDeviceId;
    if (typeof peerId !== "string" || peerId.length === 0) {
      throw new Error("session has no authenticated peer");
    }
    const prev = this.#sessions.get(peerId);
    if (prev === session) {
      return peerId;
    }
    this.detach(peerId);
    this.#sessions.set(peerId, session);
    if (typeof session.pollEvent === "function") {
      this.#pumps.set(peerId, this.#pump(peerId, session));
    }
    return peerId;
  }

  /** Stops using the session for `peerId`. The session itself stays open for the app. */
  detach(peerId) {
    this.#sessions.delete(peerId);
    this.#pumps.delete(peerId);
  }

  /**
   * Asks the WASM group book whether the local device is still an active, unrevoked member. When
   * it is not, detaches every session once, emits `member_revoked` for the local device, and
   * refuses all further inbound data and broadcast.
   */
  #enforceLocalMembership() {
    if (this.#localRevoked) {
      return false;
    }
    try {
      this.#backend.checkLocal();
      return true;
    } catch {
      this.#localRevoked = true;
      for (const peerId of [...this.#sessions.keys()]) {
        this.detach(peerId);
      }
      this.#emit({ event: "member_revoked", device_id: this.#backend.localDeviceId() });
      return false;
    }
  }

  async #pump(peerId, session) {
    try {
      while (!this.#closed && this.#sessions.get(peerId) === session) {
        let polled;
        try {
          polled = await session.pollEvent(this.#pumpPollMs);
        } catch {
          break;
        }
        if (this.#closed || this.#sessions.get(peerId) !== session) {
          break;
        }
        if (!this.#enforceLocalMembership()) {
          break;
        }
        if (polled.status === "eof") {
          break;
        }
        if (polled.status === "event") {
          await this.handleSessionEvent(session, polled);
        }
      }
    } finally {
      if (this.#sessions.get(peerId) === session) {
        this.detach(peerId);
      }
    }
  }

  /**
   * Routes one event polled from `session` (for apps that poll their own sessions).
   *
   * Data is surfaced only after the WASM group book confirms the local device is still an active
   * unrevoked member and the sender holds `group.send:<group_id>`; manifests are verified by the group book before any state changes.
   */
  async handleSessionEvent(session, event) {
    if (this.#closed || !event || !this.#enforceLocalMembership()) {
      return;
    }
    const sender = session?.peerDeviceId;
    switch (event.event) {
      case "data": {
        const cap = `group.send:${this.#groupId}`;
        try {
          this.#backend.authorizeInbound(sender, cap);
        } catch (err) {
          this.#emitAudit(sender, this.#audit(sender, cap, errText(err)));
          return;
        }
        this.#emitData(sender, event.data_b64);
        return;
      }
      case "group_manifest_unverified": {
        if (event.group_id !== this.#groupId) {
          return;
        }
        try {
          await this.#backend.ingestManifest(session, event);
        } catch (err) {
          this.#emitAudit(sender, this.#audit(sender, "group.manifest", errText(err)));
        }
        return;
      }
      case "group_rendezvous_unverified": {
        if (event.group_id === this.#groupId && event.applied === false) {
          this.#emitAudit(
            sender,
            this.#audit(sender, `group.admin:${this.#groupId}`, event.error ?? "rendezvous refused")
          );
        }
        return;
      }
      case "audit": {
        this.#emitAudit(sender, event.audit);
        return;
      }
      default:
    }
  }

  /** Applies the outcome of a verified manifest ingest to this group's event stream. */
  _onManifestOutcome(outcome) {
    if (this.#closed || outcome.group_id !== this.#groupId || outcome.status !== "updated") {
      return;
    }
    this.#emit({ event: "manifest_updated", seq: outcome.seq });
    for (const id of outcome.newly_joined) {
      this.#emit({ event: "member_joined", device_id: id });
    }
    const localId = this.#backend.localDeviceId();
    for (const id of outcome.newly_revoked) {
      if (id === localId) {
        continue;
      }
      this.detach(id);
      this.#emit({ event: "member_revoked", device_id: id });
    }
    this.#enforceLocalMembership();
  }

  /**
   * Sends `data` to every active peer the WASM group book selects.
   *
   * @returns {Promise<{delivered: string[], offline: string[], failed: [string, string][]}>}
   */
  async broadcast(data, cap = null) {
    this.#ensureOpen();
    if (!this.#enforceLocalMembership()) {
      throw new Error("local device is no longer an active member of the group");
    }
    const bytes = typeof data === "string" ? encoder.encode(data) : data;
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("data must be a Uint8Array or string");
    }
    if (bytes.length > MAX_GROUP_PAYLOAD_LEN) {
      throw new RangeError(`payload of ${bytes.length} bytes exceeds ${MAX_GROUP_PAYLOAD_LEN}`);
    }
    const targets = this.#backend.targets(cap);
    const report = { delivered: [], offline: [], failed: [] };
    const outcomes = new Array(targets.length);
    let next = 0;
    const worker = async () => {
      while (next < targets.length) {
        const index = next;
        next += 1;
        outcomes[index] = await this.#deliver(targets[index], bytes, cap);
      }
    };
    const workers = Math.min(this.#concurrency, targets.length);
    await Promise.all(Array.from({ length: workers }, worker));
    targets.forEach((peerId, index) => {
      const outcome = outcomes[index];
      if (outcome.kind === "delivered") {
        report.delivered.push(peerId);
      } else if (outcome.kind === "offline") {
        report.offline.push(peerId);
      } else {
        report.failed.push([peerId, outcome.error]);
      }
    });
    return report;
  }

  async #resolveSession(peerId) {
    const known = this.#sessions.get(peerId);
    if (known && !known.isClosed()) {
      return known;
    }
    if (known) {
      this.detach(peerId);
    }
    if (!this.#sessionFor) {
      return null;
    }
    const session = await this.#sessionFor(peerId);
    if (!session || session.isClosed()) {
      return null;
    }
    if (session.peerDeviceId !== peerId) {
      throw new Error("provided session is not authenticated as the requested peer");
    }
    this.attach(session);
    return session;
  }

  async #deliver(peerId, bytes, cap) {
    let session;
    try {
      session = await this.#resolveSession(peerId);
    } catch (err) {
      return { kind: "failed", error: errText(err) };
    }
    if (!session) {
      return { kind: "offline" };
    }
    try {
      if (this.#closed) {
        throw new Error("TendrilWebGroup is closed");
      }
      if (this.#localRevoked) {
        throw new Error("local device is no longer an active member of the group");
      }
      this.#backend.canSend(peerId, cap);
      await withTimeout(session.sendData(bytes), this.#sendTimeoutMs, "send timed out");
      return { kind: "delivered" };
    } catch (err) {
      if (session.isClosed() || errText(err) === "send timed out") {
        this.detach(peerId);
      }
      return { kind: "failed", error: errText(err) };
    }
  }

  #audit(subject, cap, reason) {
    return {
      ts: Math.floor(Date.now() / 1000),
      subject: subject ?? "unknown",
      cap,
      grant_nonce: null,
      allow: false,
      reason,
    };
  }

  #emitData(sender, payloadB64) {
    if (this.#queue.length >= EVENT_QUEUE_CAP - CONTROL_EVENT_RESERVE) {
      this.#emitAudit(
        sender,
        this.#audit(sender, `group.send:${this.#groupId}`, "event queue full; app data dropped")
      );
      return;
    }
    this.#emit(
      {
        event: "app_data",
        sender_device_id: sender,
        payload_b64: payloadB64,
      },
      EVENT_QUEUE_CAP - CONTROL_EVENT_RESERVE
    );
  }

  #notify(name, make) {
    for (const key of [name, "*"]) {
      for (const fn of this.#listeners.get(key) ?? []) {
        try {
          fn(make());
        } catch {}
      }
    }
  }

  #revokedRefusal(sender) {
    const check = this.#backend.checkPeerRoster;
    if (typeof check !== "function") {
      return null;
    }
    try {
      check(sender);
      return null;
    } catch (err) {
      return err && err.code === "group_member_revoked" ? errText(err) : null;
    }
  }

  #dropRevoked(sender, reason) {
    if (this.#revokedAudited.has(sender)) {
      return;
    }
    this.#revokedAudited.add(sender);
    this.#emitAudit(sender, this.#audit(sender, `group.send:${this.#groupId}`, reason));
  }

  /**
   * Delivers a non-audit event. Listeners run first; admission is decided afterwards against the
   * live queue length: control events may fill the whole queue, `app_data` stops at `limit`.
   */
  #emit(event, limit = EVENT_QUEUE_CAP) {
    if (this.#closed) {
      return;
    }
    if (event.event === "app_data") {
      const refusal = this.#revokedRefusal(event.sender_device_id);
      if (refusal !== null) {
        this.#dropRevoked(event.sender_device_id, refusal);
        return;
      }
      this.#revokedAudited.delete(event.sender_device_id);
    }
    this.#notify(event.event, () => event);
    if (this.#closed) {
      return;
    }
    if (this.#waiters.length > 0) {
      this.#waiters.shift()(event);
      return;
    }
    if (this.#queue.length < limit) {
      this.#queue.push(event);
    }
  }

  #takeNextQueued() {
    while (this.#queue.length > 0) {
      const event = this.#queue.shift();
      const key = this.#auditKeys.get(event);
      if (key !== undefined && this.#auditQueued.get(key) === event) {
        this.#auditQueued.delete(key);
        const sender = JSON.parse(key)[0];
        const left = (this.#auditPerSender.get(sender) ?? 1) - 1;
        if (left > 0) {
          this.#auditPerSender.set(sender, left);
        } else {
          this.#auditPerSender.delete(sender);
        }
      }
      if (event.event === "app_data") {
        const refusal = this.#revokedRefusal(event.sender_device_id);
        if (refusal !== null) {
          this.#dropRevoked(event.sender_device_id, refusal);
          continue;
        }
        this.#revokedAudited.delete(event.sender_device_id);
      }
      return event;
    }
    return null;
  }

  /**
   * Delivers a peer-triggered audit. Audits never use the control-event reserve and are coalesced
   * per authenticated sender: one queued entry holds the latest audit in full plus a count. A new
   * distinct entry is queued only below the app-data threshold and while the sender holds fewer than
   * `MAX_AUDIT_ENTRIES_PER_SENDER` entries; otherwise it is dropped from the queue (never merged into
   * another cap). Listeners always see every audit, and already queued keys keep counting.
   */
  #emitAudit(sender, audit) {
    if (this.#closed) {
      return;
    }
    const latest = copyAudit(audit);
    this.#notify("audit", () => ({ event: "audit", audit: copyAudit(latest), count: 1 }));
    if (this.#closed) {
      return;
    }
    if (this.#waiters.length > 0) {
      this.#waiters.shift()({ event: "audit", audit: copyAudit(latest), count: 1 });
      return;
    }
    const owner = sender ?? "unknown";
    const key = this.#auditKey(owner, latest);
    const queued = this.#auditQueued.get(key);
    if (queued) {
      queued.audit = copyAudit(latest);
      queued.count += 1;
      return;
    }
    if (
      this.#queue.length < EVENT_QUEUE_CAP - CONTROL_EVENT_RESERVE &&
      (this.#auditPerSender.get(owner) ?? 0) < MAX_AUDIT_ENTRIES_PER_SENDER
    ) {
      const entry = { event: "audit", audit: copyAudit(latest), count: 1 };
      this.#queue.push(entry);
      this.#auditQueued.set(key, entry);
      this.#auditKeys.set(entry, key);
      this.#auditPerSender.set(owner, (this.#auditPerSender.get(owner) ?? 0) + 1);
    }
  }

  /**
   * Coalescing key: (sender, allow or deny outcome, cap). A deny is never merged into an allow and
   * caps stay separate, so a later audit cannot mask an earlier refusal. Keys are never shared
   * between distinct caps; the volume per sender is bounded by `MAX_AUDIT_ENTRIES_PER_SENDER`
   * in `#emitAudit`, which drops new distinct entries once the sender holds that many.
   */
  #auditKey(sender, audit) {
    const outcome = audit !== null && typeof audit === "object" && audit.allow === true ? "allow" : "deny";
    const cap = audit !== null && typeof audit === "object" && typeof audit.cap === "string" ? audit.cap : "";
    return JSON.stringify([sender, outcome, cap]);
  }

  /** Subscribes `fn` to `app_data`, `manifest_updated`, `member_joined`, `member_revoked`, `audit`, or `"*"`. */
  on(name, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("listener must be a function");
    }
    const set = this.#listeners.get(name) ?? new Set();
    set.add(fn);
    this.#listeners.set(name, set);
    return () => set.delete(fn);
  }

  /**
   * Waits up to `timeoutMs` for the next event. Resolves the event object, or `null` on timeout or
   * once the group is closed.
   */
  pollEvent(timeoutMs = 5000) {
    if (this.#queue.length > 0) {
      const event = this.#takeNextQueued();
      if (event !== null) {
        return Promise.resolve(event);
      }
    }
    if (this.#closed) {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      const waiter = (value) => {
        clearTimeout(timer);
        resolve(value);
      };
      const timer = setTimeout(() => {
        const i = this.#waiters.indexOf(waiter);
        if (i >= 0) {
          this.#waiters.splice(i, 1);
        }
        resolve(null);
      }, timeoutMs);
      this.#waiters.push(waiter);
    });
  }

  /** Idempotently stops delivery. Attached sessions stay open and owned by the app. */
  close() {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#sessions.clear();
    this.#pumps.clear();
    this.#queue.length = 0;
    this.#auditQueued.clear();
    this.#auditPerSender.clear();
    this.#revokedAudited.clear();
    for (const waiter of this.#waiters.splice(0)) {
      waiter(null);
    }
    this.#listeners.clear();
    if (typeof this.#onClose === "function") {
      const cb = this.#onClose;
      this.#onClose = null;
      cb(this);
    }
  }
}

/**
 * Strictly observer-only groups-v2 inbound handle over the app's per-peer sessions.
 *
 * Exposes read-only metadata, peer authorization, and inbound delivery only. No broadcast, send,
 * signing, listener, or admin operations exist on this class.
 */
export class TendrilWebGroupV2Observer {
  #groupId;
  #backend;
  #pumpPollMs;
  #sessions = new Map();
  #pumps = new Map();
  #queue = [];
  #waiters = [];
  #auditQueued = new Map();
  #auditKeys = new WeakMap();
  #auditPerSender = new Map();
  #revokedAudited = new Set();
  #listeners = new Map();
  #closed = false;
  #localRevoked = false;
  #onClose;

  constructor(token, groupId, backend, options = {}, onClose = null) {
    if (token !== OBSERVER_TOKEN) {
      throw new Error("Use TendrilWebClient.openGroupV2Observer()");
    }
    const { pumpPollMs = DEFAULT_PUMP_POLL_MS } = options;
    this.#groupId = groupId;
    this.#backend = backend;
    this.#pumpPollMs = pumpPollMs;
    this.#onClose = onClose;
  }

  static _create(groupId, backend, options, onClose) {
    return new TendrilWebGroupV2Observer(OBSERVER_TOKEN, groupId, backend, options, onClose);
  }

  get groupId() {
    return this.#groupId;
  }

  isClosed() {
    return this.#closed;
  }

  #ensureOpen() {
    if (this.#closed) {
      throw new Error("TendrilWebGroupV2Observer is closed");
    }
  }

  /** Public metadata for the stored v2 group, as answered by the WASM group book. */
  info() {
    this.#ensureOpen();
    return this.#backend.info();
  }

  /** Active verified member pins for the stored v2 group after verifying local observer mode. */
  verifiedMemberPins() {
    this.#ensureOpen();
    if (!this.#enforceLocalObserver()) {
      throw new Error("local device is no longer an active observer of the group");
    }
    return this.#backend.verifiedMemberPins();
  }

  /** Returns `true` when `peerId` holds `cap` now and local observer status is valid; throws otherwise. */
  authorizePeer(peerId, cap) {
    this.#ensureOpen();
    if (!this.#enforceLocalObserver()) {
      throw new Error("local device is no longer an active observer of the group");
    }
    this.#backend.authorize(peerId, cap);
    return true;
  }

  /** Registers an established session and starts delivering its inbound group data. */
  attach(session) {
    this.#ensureOpen();
    const peerId = session?.peerDeviceId;
    if (typeof peerId !== "string" || peerId.length === 0) {
      throw new Error("session has no authenticated peer");
    }
    const prev = this.#sessions.get(peerId);
    if (prev === session) {
      return peerId;
    }
    this.detach(peerId);
    this.#sessions.set(peerId, session);
    if (typeof session.pollEvent === "function") {
      this.#pumps.set(peerId, this.#pump(peerId, session));
    }
    return peerId;
  }

  /** Stops using the session for `peerId`. The session itself stays open for the app. */
  detach(peerId) {
    this.#sessions.delete(peerId);
    this.#pumps.delete(peerId);
  }

  #emitLocalRevoked() {
    if (this.#localRevoked) {
      return;
    }
    this.#localRevoked = true;
    for (const peerId of [...this.#sessions.keys()]) {
      this.detach(peerId);
    }
    this.#emit({ event: "member_revoked", device_id: this.#backend.localDeviceId() });
  }

  #enforceLocalObserver() {
    if (this.#localRevoked) {
      return false;
    }
    try {
      this.#backend.checkLocalObserver();
      return true;
    } catch {
      this.#emitLocalRevoked();
      return false;
    }
  }

  async #pump(peerId, session) {
    try {
      while (!this.#closed && this.#sessions.get(peerId) === session) {
        let polled;
        try {
          polled = await session.pollEvent(this.#pumpPollMs);
        } catch {
          break;
        }
        if (this.#closed || this.#sessions.get(peerId) !== session) {
          break;
        }
        if (!this.#enforceLocalObserver()) {
          break;
        }
        if (polled.status === "eof") {
          break;
        }
        if (polled.status === "event") {
          await this.handleSessionEvent(session, polled);
        }
      }
    } finally {
      if (this.#sessions.get(peerId) === session) {
        this.detach(peerId);
      }
    }
  }

  /**
   * Routes one event polled from `session`. Inbound data is delivered only when the WASM group
   * book confirms local observer mode is still live and the sender holds `group.send:<group_id>`.
   */
  async handleSessionEvent(session, event) {
    if (this.#closed || !event || !this.#enforceLocalObserver()) {
      return;
    }
    const sender = session?.peerDeviceId;
    switch (event.event) {
      case "data": {
        const cap = `group.send:${this.#groupId}`;
        try {
          this.#backend.authorizeInbound(sender, cap);
        } catch (err) {
          this.#emitAudit(sender, this.#audit(sender, cap, errText(err)));
          return;
        }
        this.#emitData(sender, event.data_b64);
        return;
      }
      case "group_v2_bundle_unverified": {
        if (event.group_id === this.#groupId && event.applied === false) {
          this.#emitAudit(
            sender,
            this.#audit(sender, "group.v2.bundle", event.error ?? "group v2 bundle refused")
          );
        }
        return;
      }
      case "group_v2_edge_bootstrap_unverified": {
        if (event.group_id === this.#groupId && event.applied === false) {
          this.#emitAudit(
            sender,
            this.#audit(
              sender,
              "group.v2.edge_bootstrap",
              event.error ?? "edge bootstrap refused"
            )
          );
        }
        return;
      }
      case "audit": {
        this.#emitAudit(sender, event.audit);
        return;
      }
      default:
    }
  }

  /** Applies the outcome of a verified groups-v2 state update to this observer's event stream. */
  _onV2Update(summary) {
    if (this.#closed || !summary || summary.group_id !== this.#groupId) {
      return;
    }
    const localId = this.#backend.localDeviceId();
    switch (summary.kind) {
      case "manifest_v2":
      case "epoch_batch": {
        const outcome = summary.outcome;
        if (!outcome) {
          return;
        }
        if (outcome.status === "updated") {
          this.#emit({
            event: "manifest_updated",
            root_epoch: outcome.root_epoch,
            seq: outcome.seq,
            rv_seq: outcome.rv_seq,
          });
          if (outcome.grant_updated === true) {
            this.#emit({ event: "grant_updated", mode: this.#backend.info()?.local_mode ?? null });
          }
          for (const id of outcome.newly_joined ?? []) {
            this.#emit({ event: "member_joined", device_id: id });
          }
          for (const id of outcome.newly_revoked ?? []) {
            if (id === localId) {
              continue;
            }
            this.detach(id);
            this.#emit({ event: "member_revoked", device_id: id });
          }
          this.#enforceLocalObserver();
        } else if (outcome.status === "unchanged" && outcome.grant_updated === true) {
          this.#emit({ event: "grant_updated", mode: this.#backend.info()?.local_mode ?? null });
          this.#enforceLocalObserver();
        } else if (outcome.status === "created") {
          this.#enforceLocalObserver();
        }
        return;
      }
      case "quorum_crl": {
        const outcome = summary.outcome;
        if (!outcome || outcome.idempotent_replay) {
          return;
        }
        this.#emit({
          event: "crl_updated",
          root_epoch: outcome.root_epoch,
          seq: outcome.seq,
        });
        for (const id of outcome.revoked_devices ?? []) {
          if (id === localId) {
            continue;
          }
          this.detach(id);
          this.#emit({ event: "member_revoked", device_id: id });
        }
        this.#enforceLocalObserver();
        return;
      }
      case "quorum_grant": {
        const outcome = summary.outcome;
        if (outcome?.action === "replace") {
          this.#emit({ event: "grant_updated", mode: outcome.mode });
        }
        this.#enforceLocalObserver();
        return;
      }
      case "edge_bootstrap": {
        this.#emit({ event: "edge_bootstrap_updated", rv_seq: summary.rv_seq });
        this.#enforceLocalObserver();
        return;
      }
      case "forgotten": {
        this.#emitLocalRevoked();
        return;
      }
      default:
    }
  }

  #audit(subject, cap, reason) {
    return {
      ts: Math.floor(Date.now() / 1000),
      subject: subject ?? "unknown",
      cap,
      grant_nonce: null,
      allow: false,
      reason,
    };
  }

  #emitData(sender, payloadB64) {
    if (this.#queue.length >= EVENT_QUEUE_CAP - CONTROL_EVENT_RESERVE) {
      this.#emitAudit(
        sender,
        this.#audit(sender, `group.send:${this.#groupId}`, "event queue full; app data dropped")
      );
      return;
    }
    this.#emit(
      {
        event: "app_data",
        sender_device_id: sender,
        payload_b64: payloadB64,
      },
      EVENT_QUEUE_CAP - CONTROL_EVENT_RESERVE
    );
  }

  #notify(name, make) {
    for (const key of [name, "*"]) {
      for (const fn of this.#listeners.get(key) ?? []) {
        try {
          fn(make());
        } catch {}
      }
    }
  }

  #revokedRefusal(sender) {
    const check = this.#backend.checkPeerRoster;
    if (typeof check !== "function") {
      return null;
    }
    try {
      check(sender);
      return null;
    } catch (err) {
      return err && err.code === "group_member_revoked" ? errText(err) : null;
    }
  }

  #dropRevoked(sender, reason) {
    if (this.#revokedAudited.has(sender)) {
      return;
    }
    this.#revokedAudited.add(sender);
    this.#emitAudit(sender, this.#audit(sender, `group.send:${this.#groupId}`, reason));
  }

  #emit(event, limit = EVENT_QUEUE_CAP) {
    if (this.#closed) {
      return;
    }
    if (event.event === "app_data") {
      const refusal = this.#revokedRefusal(event.sender_device_id);
      if (refusal !== null) {
        this.#dropRevoked(event.sender_device_id, refusal);
        return;
      }
      this.#revokedAudited.delete(event.sender_device_id);
    }
    this.#notify(event.event, () => event);
    if (this.#closed) {
      return;
    }
    if (this.#waiters.length > 0) {
      this.#waiters.shift()(event);
      return;
    }
    if (this.#queue.length < limit) {
      this.#queue.push(event);
    }
  }

  #takeNextQueued() {
    while (this.#queue.length > 0) {
      const event = this.#queue.shift();
      const key = this.#auditKeys.get(event);
      if (key !== undefined && this.#auditQueued.get(key) === event) {
        this.#auditQueued.delete(key);
        const sender = JSON.parse(key)[0];
        const left = (this.#auditPerSender.get(sender) ?? 1) - 1;
        if (left > 0) {
          this.#auditPerSender.set(sender, left);
        } else {
          this.#auditPerSender.delete(sender);
        }
      }
      if (event.event === "app_data") {
        const refusal = this.#revokedRefusal(event.sender_device_id);
        if (refusal !== null) {
          this.#dropRevoked(event.sender_device_id, refusal);
          continue;
        }
        this.#revokedAudited.delete(event.sender_device_id);
      }
      return event;
    }
    return null;
  }

  #emitAudit(sender, audit) {
    if (this.#closed) {
      return;
    }
    const latest = copyAudit(audit);
    this.#notify("audit", () => ({ event: "audit", audit: copyAudit(latest), count: 1 }));
    if (this.#closed) {
      return;
    }
    if (this.#waiters.length > 0) {
      this.#waiters.shift()({ event: "audit", audit: copyAudit(latest), count: 1 });
      return;
    }
    const owner = sender ?? "unknown";
    const key = this.#auditKey(owner, latest);
    const queued = this.#auditQueued.get(key);
    if (queued) {
      queued.audit = copyAudit(latest);
      queued.count += 1;
      return;
    }
    if (
      this.#queue.length < EVENT_QUEUE_CAP - CONTROL_EVENT_RESERVE &&
      (this.#auditPerSender.get(owner) ?? 0) < MAX_AUDIT_ENTRIES_PER_SENDER
    ) {
      const entry = { event: "audit", audit: copyAudit(latest), count: 1 };
      this.#queue.push(entry);
      this.#auditQueued.set(key, entry);
      this.#auditKeys.set(entry, key);
      this.#auditPerSender.set(owner, (this.#auditPerSender.get(owner) ?? 0) + 1);
    }
  }

  #auditKey(sender, audit) {
    const outcome =
      audit !== null && typeof audit === "object" && audit.allow === true ? "allow" : "deny";
    const cap =
      audit !== null && typeof audit === "object" && typeof audit.cap === "string" ? audit.cap : "";
    return JSON.stringify([sender, outcome, cap]);
  }

  /**
   * Subscribes `fn` to `app_data`, `manifest_updated`, `crl_updated`, `grant_updated`,
   * `edge_bootstrap_updated`, `member_joined`, `member_revoked`, `audit`, or `"*"`.
   */
  on(name, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("listener must be a function");
    }
    const set = this.#listeners.get(name) ?? new Set();
    set.add(fn);
    this.#listeners.set(name, set);
    return () => set.delete(fn);
  }

  /** Waits up to `timeoutMs` for the next event, or resolves `null` on timeout or close. */
  pollEvent(timeoutMs = 5000) {
    if (this.#queue.length > 0) {
      const event = this.#takeNextQueued();
      if (event !== null) {
        return Promise.resolve(event);
      }
    }
    if (this.#closed) {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      const waiter = (value) => {
        clearTimeout(timer);
        resolve(value);
      };
      const timer = setTimeout(() => {
        const i = this.#waiters.indexOf(waiter);
        if (i >= 0) {
          this.#waiters.splice(i, 1);
        }
        resolve(null);
      }, timeoutMs);
      this.#waiters.push(waiter);
    });
  }

  /** Idempotently stops delivery. Attached sessions stay open and owned by the app. */
  close() {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#sessions.clear();
    this.#pumps.clear();
    this.#queue.length = 0;
    this.#auditQueued.clear();
    this.#auditPerSender.clear();
    this.#revokedAudited.clear();
    for (const waiter of this.#waiters.splice(0)) {
      waiter(null);
    }
    this.#listeners.clear();
    if (typeof this.#onClose === "function") {
      const cb = this.#onClose;
      this.#onClose = null;
      cb(this);
    }
  }
}
