export interface BenchmarkResult {
  runs: number;
  durationsMs: number[];
  minMs: number;
  medianMs: number;
  maxMs: number;
}

export type ShareAudienceName = "any" | "claim" | "device" | "anchor";

export interface ShareUriInfo {
  v: number;
  host: string;
  sid: string;
  k: string;
  sh: string;
  id: string | null;
  seq: number | null;
  aud: ShareAudienceName;
  sub: string | null;
  rp: string | null;
  ep: string[];
  exp: number | null;
  rq: number;
  rs: string;
}

export interface ConnectShareOptions {
  endpoint?: string | null;
  name?: string | null;
  stream?: boolean;
  anchorSigningPubB64?: string | null;
  anchorGrantJson?: string | null;
  ephemeralIdentity?: boolean;
  useClientIdentity?: boolean;
  idleTimeoutMs?: number | null;
  relayAuthTicket?: string | Record<string, unknown> | null;
  relayAuthSecret?: string | Uint8Array | null;
  relayAuthOrigins?: string[] | null;
  allowInsecureWs?: boolean;
  p2pRelayUrls?: string[] | null;
  p2pRelayAuthToken?: string | Uint8Array | null;
  p2pApiSecret?: never | null;
  timeoutMs?: number;
  signal?: AbortSignal | null;
}

export interface ParsedPairingUri {
  host_name: string;
  code: string;
  host_static_pub_b64: string;
  host_signing_pub_hash_b64: string;
  endpoints: string[];
  /** Provider of each endpoint, in `endpoints` order. */
  providers: ProviderName[];
  host_id?: string | null;
  rotation_seq?: number | null;
  /** `rp`: the host relay key selecting its `/v1/relay` mailbox (checked after `msg2`). */
  relay_pub_b64?: string | null;
  /** `rq`: the route sequence of a signed URI. */
  route_seq?: number | null;
  /** Whether the URI carries a route statement (`rs`); verified only against the host key. */
  route_signed: boolean;
  /** `exp`: advisory pairing code expiry time in Unix seconds, if present. */
  expires_at?: number | null;
}

export type ProviderName = "local" | "direct" | "overlay" | "p2p" | "relay" | "broker";

/** Client route policy; `allSigned` is the default. */
export type RoutePolicy = "allSigned" | "committedOnly" | "none";

export type RouteSource = "operator" | "signed" | "committed";

export interface StoredRoute {
  hint: string;
  source: RouteSource;
}

export interface RouteMeta {
  seq: number;
  issued_at?: number | null;
  origin: string;
}

export interface SkippedHint {
  hint: string;
  /** Snake-case reason, for example `browser_unsupported`, `ipc_from_uri`, `insecure_ws`, `superseded_by_v2_route`. */
  reason: string;
}

export interface CandidateFailure {
  hint: string;
  provider: ProviderName;
  error: string;
}

export interface WebCandidate {
  /** Original URI or stored hint (null for an explicit endpoint). */
  hint: string | null;
  /** What is dialed: prefixes stripped, `iroh://` without `relay=` parameters. */
  endpoint: string;
  provider: ProviderName;
}

/**
 * Stable code of a host's authenticated refusal, the `code` of a `TendrilAttemptError` and of the
 * error of a refused session.
 *
 * - `refused_revoked`: the host blocks this device key permanently. Re-pairing needs a new device
 *   identity, so offer to forget the host.
 * - `refused_pending`: the host has not confirmed this device yet. Retry with backoff.
 * - `refused`: a reserved admission refusal (close codes 4400 to 4499).
 *
 * A host sends at most one notice per peer in a short window, so a rapid retry can fail with
 * another code.
 */
export type RefusalCode = "refused_revoked" | "refused_pending" | "refused";

/** What a `closed` session event reports in `refusal`: `null` when the close was no refusal. */
export type RefusalReason = "revoked" | "pending" | "other";

/**
 * Error thrown by multi-route `pair`, `pairV2`, `connect` and `connectV2`. `committed` is true
 * once a `msg3` byte may have been written: the code may be spent and no other route was tried.
 * `code` is the stable error code (for example `refused_revoked`, `refused_pending`,
 * `host_key_unverified`, `peer_revoked`, `invalid_pairing_uri`) when the failure has one; errors
 * are ranked by it, never by message. A [`RefusalCode`](#refusalcode) ranks between `peer_revoked`
 * and `version_downgrade`. A Wire v1 host refuses after `connect` resolved: the session then
 * delivers a `closed` event whose `refusal` is set.
 */
export interface TendrilAttemptError extends Error {
  code?: string;
  committed?: boolean;
  skipped?: SkippedHint[];
  failures?: CandidateFailure[];
}

/** One roster entry, as listed by `TendrilWebClient.peers`. */
export interface Peer {
  /** The key to pass to `connect`, `confirmPeer` and `revokePeer`. */
  peer_id: string;
  device_id: string;
  /** Chosen by the peer: untrusted display text. */
  name: string;
  /** Chosen by the peer: untrusted display text. */
  kind: string;
  /**
   * `"host"` when `kind === "host"`, `"device"` otherwise (reflects stored `kind`, not an
   * authenticated host-pin check; an inbound peer can supply `kind: "host"`). Always emitted by
   * `peers()`.
   */
  direction?: "host" | "device";
  state: "pending" | "active" | "revoked";
  fingerprint: string;
  min_wire_version: number;
  has_routes: boolean;
  /**
   * `true` when another non-manifest-pinned roster entry shares a signing key with this entry
   * while holding a different static key. Always emitted by `peers()`. This is a hint, not proof
   * that they are one device; revoking either entry still revokes the other.
   */
  unlinked_key_hint?: boolean;
  /**
   * Other non-manifest-pinned `peer_id`s in this roster (sorted) that share a signing key with
   * this entry while holding a different static key. Always emitted by `peers()`.
   */
  shared_signing_key_peers?: string[];
}

/** One unconfirmed host claim, as listed by `TendrilWebClient.pendingHosts`. */
export interface PendingHostClaim {
  host_id: string;
  device_id: string;
  name: string;
  static_pub: string;
  signing_pub_hash: string | null;
  rotation_seq: number;
  min_wire_version: number;
  pairing_sas: string | null;
}

export interface PeerRoutes {
  peer_id: string;
  routes: StoredRoute[];
  route_meta: RouteMeta | null;
  /** Hints saved by older pairings; never dialed automatically. */
  legacy_relay_hints: string[];
}

export interface RouteApplyResult {
  peer_id: string;
  applied: boolean;
  /** Why nothing changed: `stale_route_seq`, `route_policy`, or `invalid_routes`. */
  reason: string | null;
  routes?: StoredRoute[];
  route_meta?: RouteMeta | null;
  error?: string;
}

/**
 * A host route set (`0x0C`). `ignored` with `persist_failed` means the set applied but its
 * persist failed, so the routes were rolled back; the session and the client stay usable.
 */
export type RouteSetStatus =
  | { outcome: "applied"; added: string[]; removed: string[] }
  | { outcome: "ignored"; reason: string };

export interface ParsedP2pEndpoint {
  endpoint_id: string;
  addrs: string[];
  relays: string[];
}

export type WebStreamRecvResult =
  | { status: "data"; bytes: Uint8Array }
  | { status: "would_block" }
  | { status: "eof" };

export interface TendrilStream {
  readonly fastOpenSent?: boolean;
  maxFrame(): number;
  send(bytes: Uint8Array): Promise<void> | void;
  recv(timeoutMs?: number): Promise<WebStreamRecvResult>;
  close(): Promise<void> | void;
}

export interface EndpointInfo {
  host_id: string;
  device_id: string;
  static_pub: string;
  signing_pub: string;
  signing_pub_hash: string;
  relay_pub: string;
}

export interface PairResult {
  device_id: string;
  host_id: string;
  sas: string;
  host_confirmed: boolean;
  /** `verified`, `unsigned`, `route_key_rotated` (an `invalid` statement aborts before commit). */
  route_check?: string;
  /** Routes this pairing stored, with their source. */
  routes_persisted?: StoredRoute[];
  /** Why fewer routes were stored, for example `unsigned_uri` or `stale_route_seq`. */
  routes_reason?: string | null;
  /** The candidate that carried the commit. */
  route?: WebCandidate;
  skipped?: SkippedHint[];
  failures?: CandidateFailure[];
}

export interface EnrollResult {
  device_id: string;
  host_id: string;
  status: "active";
  host_rotation_seq: number;
  token_nonce: string;
}

export interface PeerV2Summary {
  min_wire_version: number;
  has_v2_secrets: boolean;
}

export interface V2RelayDialDerived {
  mailbox_id: string;
  epoch: number;
  dial_token: string;
}

export interface V2RelayDialContext {
  relayHost: string;
  nonceBytes: Uint8Array;
  connIdBytes: Uint8Array;
  connId: string;
  serverEpoch: number;
}

export interface V2PinnedHostInput {
  host_id?: string | null;
  static_pub_b64: string;
  signing_pub_b64: string;
  /** When omitted, `pair` and `pairV2` take it from their `pairingUri`. */
  rotation_seq?: number | null;
  min_wire_version?: number | null;
}

export interface SessionRoute {
  provider: ProviderName;
  path_class: "lan" | "remote";
  upgraded: boolean;
}

export interface PollEvent {
  status: "event" | "would_block" | "eof";
  event?: string;
  data_b64?: string;
  direction?: string;
  grant?: unknown;
  issuer?: string;
  seq?: number;
  cookie?: number;
  audit?: unknown;
  route?: SessionRoute;
  code?: number;
  reason?: string;
  /**
   * On a `closed` event: why the host refused the session (a `RefusalReason`), or `null` for any
   * other close. Absent on other events.
   */
  refusal?: RefusalReason | null;
  peer_device_id?: string;
  upgrade?: PathUpgradeMessage;
  /** `group_manifest_unverified`, `group_rendezvous_unverified`, and `group_v2_*_unverified` events. */
  group_id?: string;
  /** Monotonic per-session sequence on `group_v2_*_unverified` events. */
  frame_seq?: number;
  /** Artifact kind on `group_v2_bundle_unverified` events. */
  kind?: string;
  /** Rendezvous sequence on `group_v2_edge_bootstrap_unverified` events. */
  rv_seq?: number;
  /** Strict wire JSON of an unverified manifest; never trusted until the group book verifies it. */
  manifest_json?: string;
  /** Set on unverified group frame events once the group book applied or refused the frame. */
  applied?: boolean;
  error?: string;
}

export interface IndexedDbVaultOptions {
  dbName?: string;
  storeName?: string;
  wrappingKeyId?: string;
  aadPrefix?: string;
  isSecureContext?: boolean;
  cryptoSubtle?: SubtleCrypto;
  getRandomValues?: <T extends ArrayBufferView>(array: T) => T;
  indexedDB?: IDBFactory;
}

export interface TendrilIndexedDbVault {
  readString(entryId: string): Promise<string | null>;
  writeString(entryId: string, value: string): Promise<void>;
  readBytes(entryId: string): Promise<Uint8Array | null>;
  writeBytes(entryId: string, bytes: Uint8Array): Promise<void>;
  delete(entryId: string): Promise<void>;
  clear(): Promise<void>;
  close(): Promise<void>;
}

export function createIndexedDbVault(options?: IndexedDbVaultOptions): TendrilIndexedDbVault;
export const openTendrilVault: typeof createIndexedDbVault;

export type WasmInitInput =
  | string
  | URL
  | RequestInfo
  | BufferSource
  | WebAssembly.Module
  | { module_or_path: string | URL | RequestInfo | BufferSource | WebAssembly.Module };

export function initTendril(wasmUrl?: WasmInitInput): Promise<void>;
export function initTendrilP2p(wasmUrl?: WasmInitInput): Promise<void>;
export function parseP2pEndpoint(endpoint: string): Promise<ParsedP2pEndpoint>;
/** Resolves true when the opt-in `pkg-p2p` module loads, so `iroh://` hints are dialable. */
export function hasP2pSupport(): Promise<boolean>;
/**
 * Splits pairing URI hints into browser-dialable candidates (provider order) and skipped hints.
 * Keeps `wt://` only with `webtransport`, `iroh://` only with `p2p` (its `relay=` parameters are
 * stripped), `wss://` and `broker+wss://`, and `ws://` / `broker+ws://` on loopback or with
 * `allowInsecureWs`. Throws
 * `pairing URI contains no browser-compatible endpoints (need wt://, iroh:// or wss://)` when nothing is left.
 */
export function filterWebCompatibleEndpoints(
  endpoints: string[],
  options?: { p2p?: boolean; allowInsecureWs?: boolean; webtransport?: boolean }
): { candidates: WebCandidate[]; skipped: SkippedHint[] };
/** `lan2_group` or `remote3_group` for a code as typed (any case, hyphens optional); throws `pairing code invalid` for a malformed one. */
export function classifyPairingCode(code: string): "lan2_group" | "remote3_group";
/** The core rule: admission material goes only to a byte-equal configured origin. */
export function relayAuthOriginAllowed(url: string, origins: string[]): boolean;
export const MAX_RELAY_FRAME_LEN: number;
export const MAX_QUEUED_BYTES: number;
export const MAX_QUEUED_FRAMES: number;
export const MAX_WT_FRAME_LEN: number;
export const MAX_WT_QUEUED_BYTES: number;
export const MAX_WEBRTC_FRAME_LEN: number;
export const MAX_WEBRTC_QUEUED_BYTES: number;

export function hasWebRtcSupport(): boolean;

export class WebRtcStream implements TendrilStream {
  constructor(pc: RTCPeerConnection, dc: RTCDataChannel);
  readonly provider: "p2p";
  readonly fastOpenSent: boolean;
  maxFrame(): number;
  send(bytes: Uint8Array): Promise<void>;
  recv(timeoutMs?: number): Promise<WebStreamRecvResult>;
  close(): Promise<void>;
}

export interface WebRtcUpgradeOptions {
  timeoutMs?: number;
  signal?: AbortSignal | null;
  iceServers?: RTCIceServer[];
  rtcPeerConnectionImpl?: typeof RTCPeerConnection;
}

export interface WebRtcUpgradeResult {
  upgraded: boolean;
  reason?: string;
  route: WebCandidate | null;
}

export interface PathUpgradeMessage {
  type: "offer" | "answer" | "reject";
  upgrade_id: number;
  protocol?: string;
  sdp?: string;
  reason?: string;
}

export interface WtStreamOptions {
  timeoutMs?: number;
  signal?: AbortSignal | null;
  webTransportImpl?: typeof WebTransport;
}

export class WtStream implements TendrilStream {
  readonly provider: "direct";
  readonly fastOpenSent: boolean;
  maxFrame(): number;
  send(bytes: Uint8Array): Promise<void>;
  recv(timeoutMs?: number): Promise<WebStreamRecvResult>;
  abort(reason?: unknown): void;
  close(): Promise<void>;
}

export function validateWtUrl(endpoint: string): {
  httpsUrl: string;
  bareHost: string;
  port: number;
  certhashBytes: Uint8Array | null;
  isLanOrLoopback: boolean;
};

export function dialWtStream(endpoint: string, options?: WtStreamOptions): Promise<WtStream>;
export function dialWtStream(
  options: WtStreamOptions & { endpoint?: string; url?: string }
): Promise<WtStream>;

export class RelayStream implements TendrilStream {
  /** Each queued frame counts as at least 256 bytes against `maxQueuedBytes`. */
  constructor(ws: WebSocket, maxQueuedBytes?: number, maxQueuedFrames?: number);
  readonly fastOpenSent: boolean;
  maxFrame(): number;
  send(bytes: Uint8Array): void;
  recv(timeoutMs?: number): Promise<WebStreamRecvResult>;
  close(): void;
}

export function validateRelayWsUrl(
  relayUrl: string,
  allowInsecureWs?: boolean
): { url: string; bareHost: string; host: string };

export function validateBrokerWsUrl(
  brokerUrl: string,
  allowInsecureWs?: boolean
): { url: string; bareHost: string; host: string };

export function canonicalRelayHost(host: string): string;

export function dialBrokerStream(
  brokerUrl: string,
  options?: {
    allowInsecureWs?: boolean;
    timeoutMs?: number;
    signal?: AbortSignal | null;
  }
): Promise<TendrilStream>;
export function dialBrokerStream(options: {
  brokerUrl?: string;
  url?: string;
  endpoint?: string;
  allowInsecureWs?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal | null;
}): Promise<TendrilStream>;

export function dialRelayStream(options: {
  relayUrl: string;
  targetPub: string;
  expectedHost?: string | null;
  allowInsecureWs?: boolean;
  relayAuthTicket?: string | Record<string, unknown> | null;
  relayAuthSecret?: string | Uint8Array | null;
  initFrame?: Uint8Array | null;
  timeoutMs?: number;
  signal?: AbortSignal | null;
}): Promise<TendrilStream>;

/**
 * Dials the meeting mailbox `mailboxPub` on a `/v1/relay` URL with no `init_frame`. A relay that
 * holds no such mailbox rejects with an `Error` whose `relayCode` is `offline`.
 */
export function dialMeetingStream(options: {
  relayUrl: string;
  mailboxPub: Uint8Array;
  expectedHost?: string | null;
  allowInsecureWs?: boolean;
  relayAuthTicket?: string | Record<string, unknown> | null;
  relayAuthSecret?: string | Uint8Array | null;
  timeoutMs?: number;
  signal?: AbortSignal | null;
}): Promise<TendrilStream>;

/**
 * The public mailbox key of `epoch` for a typed meeting `code` and a bare relay host. A
 * diagnostic and vector helper: it returns the public key only, and runs one 19 MiB Argon2id in a
 * Web Worker when the page has one. Rejects with a coded error (`pairing_code_invalid`,
 * `invalid_pairing_uri`).
 */
export function meetingMailboxPub(
  code: string | Uint8Array,
  relayHost: string,
  epoch: number
): Promise<Uint8Array>;

/** `meetingMailboxPub` for a `ws://` or `wss://` relay URL: the salt host is the URL's host. */
export function meetingMailboxPubForUrl(
  code: string | Uint8Array,
  relayUrl: string,
  epoch: number
): Promise<Uint8Array>;

/** Options of `TendrilWebClient.pairMeeting`. */
export interface PairMeetingOptions {
  /** A `ws://` or `wss://` URL on the `/v1/relay` path, without userinfo or fragment. */
  relayUrl: string;
  /** The typed meeting code, `TND-XXXX-XXXX-XXXX`. A `Uint8Array` is zeroed after use. */
  code: string | Uint8Array;
  /** The host the relay proves, when it differs from the URL host. It is the salt host. */
  expectedHost?: string | null;
  name?: string;
  kind?: string;
  relayAuthTicket?: string | Record<string, unknown> | null;
  relayAuthSecret?: string | Uint8Array | null;
  relayAuthOrigins?: string[] | null;
  allowInsecureWs?: boolean;
  timeoutMs?: number;
  /** Aborting closes the dial and rejects with the signal's reason. */
  signal?: AbortSignal | null;
}

/** A recorded meeting pairing. `state` is `active` for a host already confirmed under the same keys. */
export interface PairMeetingResult {
  host_id: string;
  host_device_id: string;
  sas: string;
  state: "pending" | "active";
}

export function dialRelayV2Stream(options: {
  relayUrl: string;
  deriveV2Dial: (ctx: V2RelayDialContext) => V2RelayDialDerived | Promise<V2RelayDialDerived>;
  expectedHost?: string | null;
  allowInsecureWs?: boolean;
  relayAuthTicket?: string | Record<string, unknown> | null;
  relayAuthSecret?: string | Uint8Array | null;
  initFrame?: Uint8Array | null;
  timeoutMs?: number;
  signal?: AbortSignal | null;
}): Promise<TendrilStream>;

export function dialIrohStream(options: {
  endpoint: string;
  /**
   * Single custom iroh relay for this dial, used when `p2pRelayUrls` is not set.
   * `TendrilWebClient` passes it only for explicit endpoint dials.
   */
  relayUrlOverride?: string | null;
  p2pRelayUrls?: string[] | null;
  p2pRelayAuthToken?: string | Uint8Array | null;
  p2pApiSecret?: never | null;
  /**
   * Dial a URI hint or a stored non-operator route: no address lookup, through `p2pRelayUrls`
   * or the Default relay map.
   */
  hint?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal | null;
}): Promise<TendrilStream>;

export function dialIrohV2Stream(options: {
  endpoint: string;
  /** 1 or 2 derived hex EndpointIds for the target peer's active `+-300 s` epochs. */
  endpointIds: string[];
  relayUrlOverride?: string | null;
  p2pRelayUrls?: string[] | null;
  p2pRelayAuthToken?: string | Uint8Array | null;
  p2pApiSecret?: never | null;
  hint?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal | null;
}): Promise<TendrilStream>;

export function b64urlEncode(bytes: Uint8Array): string;
export function b64urlDecode(str: string): Uint8Array;
export function deviceId(staticPub: Uint8Array): string;
export function fingerprintHost(staticPub: Uint8Array): string;
export function fingerprintDevice(staticPub: Uint8Array): string;
export function pairingSas(handshakeHash: Uint8Array): string;
export function computeCodeMac(code: string, handshakeHash: Uint8Array): Uint8Array;
export function computeCodeMacBytes(codeBytes: Uint8Array, handshakeHash: Uint8Array): Uint8Array;
export function computeCodeMacWorker(
  code: string | Uint8Array,
  handshakeHash: Uint8Array,
  options?: { timeoutMs?: number }
): Promise<Uint8Array>;
export function benchmarkArgon2(
  runs?: number,
  options?: { useWorker?: boolean }
): Promise<BenchmarkResult>;
export function verifyRotationChainJson(
  pinnedSigningB64: string,
  pinnedStaticB64: string,
  pinnedSeq: number,
  chainJson: string,
  curStaticB64: string,
  curSigningB64: string
): number;
export function verifyGrantJson(
  grantJson: string,
  issuerKeysJson: string,
  expectedSubject: string,
  expectedRootIssuer: string,
  requestedCap: string,
  nowUnix: number,
  crlJson?: string | null
): boolean;
export function parsePairingUri(uri: string): ParsedPairingUri;
export function parseShareUri(uri: string): ShareUriInfo;
export function computeRelayAuthHmacB64(
  secretBytes: Uint8Array,
  op: "register" | "dial",
  relayHost: string,
  nonce: Uint8Array,
  pubOrTarget: Uint8Array
): string;
export function deriveV2RelayDial(
  mailboxSecret: Uint8Array,
  relayHost: string,
  unixSecs: number,
  dialNonce: Uint8Array,
  connId: Uint8Array
): V2RelayDialDerived;
export function v2EpochWithinSkew(serverEpoch: number, claimedEpoch: number): boolean;

export class WasmV2PakePairInitiator {
  constructor(
    identity: unknown,
    device_name: string,
    device_kind: string,
    code: string,
    pinned_host_json?: string | null
  );
  static new_bytes(
    identity: unknown,
    device_name: string,
    device_kind: string,
    code: Uint8Array,
    pinned_host_json?: string | null
  ): WasmV2PakePairInitiator;
  start(): Uint8Array;
  feed_bytes(bytes: Uint8Array, roster: unknown): string;
  drain_events_json(): string;
  free(): void;
}

export interface GroupMemberView {
  device_id: string;
  name: string;
  caps: string[];
  endpoints: string[];
  /** Present and true when this browser's roster revokes the member. */
  revoked_here?: true;
}

export interface GroupView {
  group_id: string;
  name: string;
  seq: number;
  min_wire_version: number;
  expires_at: string;
  members: GroupMemberView[];
  revoked: string[];
}

export interface GroupIngestOutcome {
  group_id: string;
  seq: number;
  status: "created" | "updated" | "unchanged";
  newly_revoked: string[];
  newly_joined: string[];
  removed: string[];
}

export interface GroupBroadcastReport {
  delivered: string[];
  offline: string[];
  failed: [string, string][];
}

export type GroupEvent =
  | { event: "app_data"; sender_device_id: string; payload_b64: string }
  | { event: "manifest_updated"; seq: number }
  | { event: "member_joined"; device_id: string }
  /** A peer left the group, or the local device itself did (then the group stops all delivery). */
  | { event: "member_revoked"; device_id: string }
  /**
   * Refused or passthrough audit. Queued audits are coalesced per authenticated sender: `audit` is the
   * most recent one in full and `count` is how many audits from that sender the entry covers. Listeners
   * see every audit with `count: 1`.
   */
  | { event: "audit"; audit: unknown; count: number };

export interface GroupSession {
  readonly peerDeviceId: string | null;
  isClosed(): boolean;
  sendData(payload: Uint8Array): Promise<void>;
  pollEvent?(timeoutMs?: number): Promise<PollEvent>;
}

export interface TendrilWebGroupOptions {
  /** Supplies a session for a recipient with none attached; resolve null when unreachable. */
  sessionFor?: ((peerId: string) => Promise<GroupSession | null> | GroupSession | null) | null;
  concurrency?: number;
  sendTimeoutMs?: number;
  pumpPollMs?: number;
}

/**
 * Group fan-out and inbound delivery over the app's sessions. Obtain one with
 * `TendrilWebClient.openGroup()`. All group policy is decided in WASM.
 */
export class TendrilWebGroup {
  private constructor();
  readonly groupId: string;
  isClosed(): boolean;
  members(): GroupView;
  /** Returns true, or throws the core error ("group authorization denied: ..."). */
  authorizePeer(peerId: string, cap: string): true;
  /** Registers an established session and starts delivering its inbound group data. */
  attach(session: GroupSession): string;
  detach(peerId: string): void;
  handleSessionEvent(session: GroupSession, event: PollEvent | Record<string, unknown>): Promise<void>;
  /** Rejects once the local device is no longer an active, unrevoked member. */
  broadcast(data: Uint8Array | string, requiredCap?: string | null): Promise<GroupBroadcastReport>;
  on(name: GroupEvent["event"] | "*", fn: (event: GroupEvent) => void): () => boolean;
  /** Resolves the next event, or null on timeout or once closed. */
  pollEvent(timeoutMs?: number): Promise<GroupEvent | null>;
  close(): void;
}

export type GroupV2MemberMode = "root" | "mesh" | "spoke" | "observer" | "operator";

/** `0` = group-bound direct, `1` = group-bound routed mesh, `2` = unbound paired. */
export type GroupV2SenderKind = 0 | 1 | 2;

export interface GroupV2Checkpoint {
  rootEpoch: number;
  hashB64: string;
}

export interface GroupV2IngestOptions {
  boundGroupId?: string | null;
  pairedSenderId?: string | null;
}

export interface GroupV2EpochBatchOptions extends GroupV2IngestOptions {
  peerSessionId?: number;
}

export interface GroupV2RootView {
  device_id: string;
  votes: number;
}

export interface GroupV2MemberView {
  device_id: string;
  name: string;
  mode: GroupV2MemberMode;
  static_pub: string;
  signing_pub_hash: string;
  relay_pub: string;
  endpoints: string[];
  caps: string[];
  /** Present and true when this browser's roster revokes the member. */
  revoked_here?: true;
}

export interface GroupV2CrlRef {
  root_epoch: number;
  seq: number;
}

export interface GroupV2InfoView {
  group_id: string;
  genesis_hash: string;
  name: string;
  root_epoch: number;
  seq: number;
  rv_seq: number;
  min_wire_version: number;
  threshold: number;
  expires_at: string;
  roots: GroupV2RootView[];
  members: GroupV2MemberView[];
  revoked_members: string[];
  active_crl: GroupV2CrlRef | null;
  local_mode: GroupV2MemberMode | null;
}

export interface GroupV2VerifiedMemberPin {
  device_id: string;
  mode: GroupV2MemberMode;
  static_pub: string;
  signing_pub_hash: string;
  caps: string[];
}

export type GroupV2EvictedSquat =
  | { kind: "v1"; group_id: string }
  | { kind: "v2"; group_id: string; genesis_hash: string };

export interface GroupV2IngestOutcome {
  group_id: string;
  genesis_hash: string;
  root_epoch: number;
  seq: number;
  rv_seq: number;
  status: "created" | "updated" | "unchanged";
  newly_revoked: string[];
  newly_joined: string[];
  removed: string[];
  dropped_rendezvous_secrets: boolean;
  dropped_edge_secrets: boolean;
  cleared_local_grant: boolean;
  promoted_to_hub: boolean;
  self_static_pub_collision: boolean;
  evicted_squat: GroupV2EvictedSquat | null;
  grant_updated: boolean;
}

export type GroupV2EpochBatchOutcome =
  | {
      status: "catchup_pending";
      group_id: string;
      genesis_hash: string;
      staged_root_epoch: number;
      staged_seq: number;
      deadline_unix: number;
    }
  | GroupV2IngestOutcome;

export interface GroupV2CrlOutcome {
  group_id: string;
  root_epoch: number;
  seq: number;
  idempotent_replay: boolean;
  revoked_devices: string[];
  revoked_nonces: string[];
}

export interface GroupV2GrantOutcome {
  group_id: string;
  action: "replace" | "idempotent_sync";
  cleared_previous_mode: GroupV2MemberMode | null;
  mode: GroupV2MemberMode;
  pruned_pairwise: number;
}

export type GroupV2Event =
  | { event: "app_data"; sender_device_id: string; payload_b64: string }
  | { event: "manifest_updated"; root_epoch: number; seq: number; rv_seq: number }
  | { event: "crl_updated"; root_epoch: number; seq: number }
  | { event: "grant_updated"; mode: GroupV2MemberMode | null }
  | { event: "edge_bootstrap_updated"; rv_seq: number }
  | { event: "member_joined"; device_id: string }
  | { event: "member_revoked"; device_id: string }
  | { event: "audit"; audit: unknown; count: number };

export interface GroupV2ObserverSession {
  readonly peerDeviceId: string | null;
  pollEvent?(timeoutMs?: number): Promise<PollEvent>;
}

export interface TendrilWebGroupV2ObserverOptions {
  pumpPollMs?: number;
}

export type GroupV2UpdateSummary =
  | { kind: "manifest_v2"; group_id: string; outcome: GroupV2IngestOutcome }
  | { kind: "epoch_batch"; group_id: string; outcome: GroupV2EpochBatchOutcome }
  | { kind: "quorum_crl"; group_id: string; outcome: GroupV2CrlOutcome }
  | { kind: "quorum_grant"; group_id: string; outcome: GroupV2GrantOutcome }
  | { kind: "edge_bootstrap"; group_id: string; rv_seq: number }
  | { kind: "forgotten"; group_id: string };

/**
 * Strictly observer-only groups-v2 inbound handle over the app's sessions. Obtain one with
 * `TendrilWebClient.openGroupV2Observer()`. No broadcast, send, signing, or admin APIs exist.
 */
export class TendrilWebGroupV2Observer {
  private constructor();
  readonly groupId: string;
  isClosed(): boolean;
  info(): GroupV2InfoView;
  verifiedMemberPins(): GroupV2VerifiedMemberPin[];
  authorizePeer(peerId: string, cap: string): true;
  attach(session: GroupV2ObserverSession): string;
  detach(peerId: string): void;
  handleSessionEvent(
    session: GroupV2ObserverSession,
    event: PollEvent | Record<string, unknown>
  ): Promise<void>;
  on(name: GroupV2Event["event"] | "*", fn: (event: GroupV2Event) => void): () => boolean;
  pollEvent(timeoutMs?: number): Promise<GroupV2Event | null>;
  close(): void;
  _onV2Update(summary: GroupV2UpdateSummary): void;
}

export class WasmV2SessionInitiator {
  constructor(
    identity: unknown,
    target_host_id: string,
    roster: unknown,
    grant_json?: string | null,
    crl_seq?: number | null
  );
  static new_share(
    identity: unknown,
    share_uri: string,
    options_json: string | null | undefined,
    now_unix: number
  ): WasmV2SessionInitiator;
  is_share_session(): boolean;
  with_upgrade_caps(caps_json: string): void;
  negotiated_upgrade_caps_json(): string;
  can_send_path_upgrade(): boolean;
  send_path_upgrade(msg_json: string, now_ms: number): Uint8Array;
  start(now_unix: number): Uint8Array;
  feed_bytes(chunk: Uint8Array, now_unix: number, now_ms: number, roster: unknown): string;
  poll_write(): Uint8Array;
  drain_events_json(): string;
  send_data(payload: Uint8Array, now_ms: number): Uint8Array;
  send_dummy_cover(bucket_size: number, now_ms: number): Uint8Array;
  next_ping_delay_ms(): number;
  send_ping(cookie: number, now_ms: number): Uint8Array;
  authorize(requested_cap: string, now_unix: number, roster: unknown): boolean;
  authorize_path(action: string, path: string, now_unix: number, roster: unknown): boolean;
  check_peer_active(roster: unknown): void;
  rekey(now_ms: number): Uint8Array;
  close(code: number, reason: string, now_ms: number): Uint8Array;
  tick(now_unix: number, now_ms: number, roster: unknown): Uint8Array;
  peer_device_id(): string | undefined;
  apply_group_rendezvous(book: unknown, roster: unknown, now_unix: number): string;
  apply_group_v2_frames(
    book: unknown,
    roster: unknown,
    peer_session_id: number,
    now_unix: number
  ): string;
  with_group_v2_opt_in(): void;
  is_established(): boolean;
  is_closed(): boolean;
  free(): void;
}

export interface TendrilWebClientOptions {
  hostId?: string | null;
  identityJson?: string | null;
  identityBytes?: Uint8Array | null;
  rosterJson?: string | null;
  rosterBytes?: Uint8Array | null;
  onPersistRoster?: ((rosterJson: string) => void | Promise<void>) | null;
  onPersistRosterBytes?: ((rosterBytes: Uint8Array) => void | Promise<void>) | null;
  groupBookJson?: string | null;
  groupBookBytes?: Uint8Array | null;
  onPersistGroupBook?: ((groupBookJson: string) => void | Promise<void>) | null;
  onPersistGroupBookBytes?: ((groupBookBytes: Uint8Array) => void | Promise<void>) | null;
}

export interface WebTransportDialOptions {
  /** Explicit operator endpoint. Omit it and `relayUrl` on connect to dial stored routes. */
  endpoint?: string | null;
  /**
   * Explicit relay URL; a `URL#<relay key>` form dials the mailbox of that key and also checks
   * the host key before `msg3`. Pairing rejects a `/v2/relay` URL before dialing.
   */
  relayUrl?: string | null;
  targetPub?: string | null;
  expectedHost?: string | null;
  /**
   * Single custom iroh relay for an explicit `endpoint` dial only. Not applied to pairing-URI
   * hints or stored routes, which dial through `p2pRelayUrls` or the n0 public relay map.
   * Ignored when `p2pRelayUrls` is set.
   */
  relayUrlOverride?: string | null;
  p2pRelayUrls?: string[] | null;
  p2pRelayAuthToken?: string | Uint8Array | null;
  p2pApiSecret?: never | null;
  relayAuthTicket?: string | Record<string, unknown> | null;
  relayAuthSecret?: string | Uint8Array | null;
  /**
   * Origins (`scheme://host:port`) that may receive `relayAuthTicket`/`relayAuthSecret`. Relays
   * learned from a URI, a stored route or an announcement get credentials only when listed; the
   * explicit `relayUrl`/`endpoint` of the call always does.
   */
  relayAuthOrigins?: string[] | null;
  allowInsecureWs?: boolean;
  timeoutMs?: number;
}

export interface PairingPolicyOptions {
  /** Which routes a pairing stores; default `allSigned`. */
  routePolicy?: RoutePolicy;
  /** Store the committed route of an unsigned pairing (conflicts with `routePolicy: "none"`). */
  saveRoute?: boolean;
}

export interface ConnectPolicyOptions {
  /** A fresh pairing URI for this paired host: its code is ignored, its keys are checked. */
  recoveryUri?: string | null;
  /** Approve the recovery URI's routes even when not newer than the stored ones. */
  replaceRoutes?: boolean;
  /** Policy for recovery routes and host route announcements; default `allSigned`. */
  routePolicy?: RoutePolicy;
  /** Advertise `"webrtc/v1"` upgrade capability on non-direct connects; default `true`. */
  webrtcUpgrade?: boolean;
  /** Automatically upgrade to WebRTC when negotiated on non-direct connects; default `false`. */
  autoUpgradeWebRtc?: boolean;
  /** Optional ICE server list passed to `RTCPeerConnection` during upgrade; default `[]`. */
  iceServers?: RTCIceServer[];
  /** Use the conservative low-power planner preset (`maxInFlight = 2`, `750 ms` P2P cold hold). */
  lowPower?: boolean;
  /** Maximum concurrent in-flight route dials (`>= 0`, `0` uses the planner preset default). */
  maxInFlight?: number | null;
  /** Opt-in idle session close timer in milliseconds (`1..=2147483647`), reset on app events. */
  idleTimeoutMs?: number | null;
  /** Opt in to `groups-v2` negotiation (`SessionHello.group_v2 = true`); default `false`. */
  groupV2OptIn?: boolean;
}

/**
 * Roster persistence contract: each mutation runs in a FIFO critical section that holds the
 * roster lock while `onPersistRoster`/`onPersistRosterBytes` runs. A persist callback may call
 * client methods without awaiting them (they run after the current section); it must not await
 * them, which deadlocks (a warning is logged after 5 s). Use one client per roster storage.
 * A failed persist of a route-only change rolls it back. A failed persist of authenticated
 * evidence (CRLs, rotations, revocations, wire floors) locks the client: every later roster
 * operation throws. A connect that changed nothing persists nothing.
 */
export class TendrilWebClient {
  private constructor();
  static create(options?: TendrilWebClientOptions): Promise<TendrilWebClient>;
  info(): EndpointInfo;
  exportIdentityJson(): string;
  exportIdentityBytes(): Uint8Array;
  exportRosterJson(): string;
  exportRosterBytes(): Uint8Array;
  /** The roster entry, including `routes` and `route_meta`, or null. */
  getPeer(
    peerId: string
  ): ({ routes: StoredRoute[]; route_meta: RouteMeta | null } & Record<string, unknown>) | null;
  peerRoutes(peerId: string): PeerRoutes;
  /** Replaces the `operator` routes of an active peer (at most six; an empty array clears). */
  setPeerRoutes(peerId: string, routes: string[]): Promise<StoredRoute[]>;
  /** Removes the routes of one source (`operator` when omitted), or every route with `"all"`. */
  clearPeerRoutes(peerId: string, source?: RouteSource | "all" | null): Promise<void>;
  /** Applies a fresh host-signed pairing URI offline: no network, no code use. */
  applyRouteUri(
    uri: string,
    options?: { routePolicy?: RoutePolicy; replaceRoutes?: boolean }
  ): Promise<RouteApplyResult>;
  confirmPeer(peerId: string, sas?: string | null): Promise<void>;
  /** Removes a `pending` peer entry and every unconfirmed host claim naming `peerId`; revokes nothing. */
  removePendingPeer(peerId: string): Promise<void>;
  /**
   * Drops every unconfirmed host claim naming `hostId`, touching no roster entry and revoking
   * nothing. Rejects when no claim names it.
   */
  removePendingHost(hostId: string): Promise<void>;
  /**
   * Drops an initiator-side host pin, its secrets, routes, held grants, and pending claims.
   * Host-side entries are refused even when `options.force` is `true`; hosts revoked for a
   * rotation fork reject with `code === "rotation_fork_detected"` unless `options.force` is `true`.
   */
  forgetHost(hostId: string, options?: { force?: boolean }): Promise<void>;
  /**
   * The unconfirmed host claims left by unpinned pairing, oldest first. `host_id` is the
   * unauthenticated label a claim names and `device_id` the id derived from its static key in
   * the handshake.
   */
  pendingHosts(): PendingHostClaim[];
  /**
   * The roster, ordered by `peer_id`. A host paired without a pinned key is listed by
   * `pendingHosts`, not here, until `confirmPeer`.
   */
  peers(): Peer[];
  /**
   * Revokes the keys of the claims whose handshake-derived `deviceId` matches. A claimed
   * `host_id` never matches, and no roster entry holding other keys is touched.
   */
  revokePendingHost(deviceId: string): Promise<void>;
  addTrustAnchor(anchorId: string, signingPubB64: string): Promise<void>;
  revokeTrustAnchor(anchorId: string): Promise<void>;
  mintEnrollmentToken(options: {
    targetHostId: string;
    subject?: string | null;
    ttlSecs?: number;
  }): string;
  mintRelayTicket(
    relayHost: string,
    role?: "register" | "dial" | "any",
    targetPubOrWildcard?: string,
    ttlSecs?: number
  ): string;
  pairingFloor(staticPub: Uint8Array | string): number;
  peerV2Summary(peerId: string): PeerV2Summary;
  exportGroupBookJson(): string;
  exportGroupBookBytes(): Uint8Array;
  groupIds(): string[];
  groupMembers(groupId: string): GroupView;
  groupSiblingEndpoints(groupId: string, memberDeviceId: string): string[];
  deriveGroupMemberP2pV2Ids(groupId: string, memberDeviceId: string): string[];
  /** Returns true, or throws the core error ("group authorization denied: ..."). */
  groupAuthorizePeer(groupId: string, peerId: string, cap: string): true;
  /**
   * Hands a manifest (JSON string or object) or a `group_manifest_unverified` session event
   * received on `session` to the WASM group book, which verifies and pins it.
   */
  ingestGroupManifest(
    manifestOrEvent: string | object,
    session: { readonly peerDeviceId: string | null }
  ): Promise<GroupIngestOutcome>;
  /**
   * Opens fan-out and inbound delivery for a group whose manifest is already ingested. The
   * browser is a member-side endpoint: root-side create, add, remove, and admin `sync` are not
   * available, and there is no inbound listener.
   */
  openGroup(groupId: string, options?: TendrilWebGroupOptions): TendrilWebGroup;
  groupV2Ids(): string[];
  /** Member lists include `revoked_here: true` for devices this browser's roster revokes. */
  groupV2Info(groupId: string): GroupV2InfoView;
  /** Verified member pins, omitting members this browser's roster revokes. */
  groupV2VerifiedMemberPins(groupId: string): GroupV2VerifiedMemberPin[];
  /** Checks local observer status, this browser's current roster, then group authorization. */
  groupV2AuthorizePeer(groupId: string, peerId: string, cap: string): true;
  registerGroupV2PinnedGenesis(
    genesisHashB64: string,
    checkpoint?: GroupV2Checkpoint | null
  ): Promise<GroupV2EvictedSquat | null>;
  ingestGroupV2Manifest(
    manifestJson: string | object,
    opts?: GroupV2IngestOptions
  ): Promise<GroupV2IngestOutcome>;
  ingestGroupV2EpochBatch(
    batchJson: string | object,
    opts?: GroupV2EpochBatchOptions
  ): Promise<GroupV2EpochBatchOutcome>;
  ingestGroupV2Crl(crlJson: string | object): Promise<GroupV2CrlOutcome>;
  ingestGroupV2LocalGrant(
    grantJson: string | object,
    senderDeviceId: string,
    senderKind: GroupV2SenderKind
  ): Promise<GroupV2GrantOutcome>;
  forgetGroupV2(groupId: string): Promise<boolean>;
  openGroupV2Observer(
    groupId: string,
    options?: TendrilWebGroupV2ObserverOptions
  ): TendrilWebGroupV2Observer;
  enroll(
    options: WebTransportDialOptions & {
      hostId: string;
      hostStaticPubB64: string;
      hostSigningPubB64: string;
      hostRotationSeq?: number;
      tokenJson: string;
      deviceName?: string;
      deviceKind?: string;
    }
  ): Promise<EnrollResult>;
  /**
   * Pairs over an explicit endpoint or races the browser-compatible hints of `pairingUri` using
   * Happy Eyeballs multi-route dialing up to `msg2` verification, committing on exactly one.
   * Throws `TendrilAttemptError`.
   */
  pair(
    options: WebTransportDialOptions &
      PairingPolicyOptions & {
        code?: string;
        pairingUri?: string | null;
        /** Optional Unix-seconds clock override for checking advisory pairing URI `exp`. */
        nowUnix?: number | null;
        /**
         * The host's keys. A `pairingUri` that disagrees is refused with `invalid_pairing_uri`.
         * `min_wire_version` applies to `pairV2` only.
         */
        pinnedHost?: string | V2PinnedHostInput | null;
        deviceName?: string;
        deviceKind?: string;
      }
  ): Promise<PairResult>;
  /**
   * Pairs with the host of a typed meeting code (ADR 0006). The relay URL and code are checked
   * before any Argon2id or dial; the current epoch's mailbox is dialed and the neighbouring one
   * only after `offline`. The host is recorded as an unconfirmed claim whose confirmation needs
   * the SAS, and no route is saved. Throws `TendrilAttemptError` whose `code` is stable
   * (`pairing_code_invalid`, `invalid_pairing_uri`, `meeting_not_found`, `timeout`,
   * `transport_closed`, a relay code such as `rate_limited`). The browser cannot host a meeting.
   */
  pairMeeting(options: PairMeetingOptions): Promise<PairMeetingResult>;
  /**
   * Pairs over Wire `0x02` PAKE using an explicit endpoint or sequential candidate dialing of
   * `pairingUri`. Throws `TendrilAttemptError`.
   */
  pairV2(
    options: WebTransportDialOptions &
      PairingPolicyOptions & {
        code?: string | Uint8Array;
        pairingUri?: string | null;
        /** Optional Unix-seconds clock override for checking advisory pairing URI `exp`. */
        nowUnix?: number | null;
        /** The host's keys. A `pairingUri` that disagrees is refused with `invalid_pairing_uri`. */
        pinnedHost?: string | V2PinnedHostInput | null;
        deviceName?: string;
        deviceKind?: string;
      }
  ): Promise<PairResult>;
  /**
   * Connects over an explicit endpoint, or, with neither `endpoint` nor `relayUrl`, over the
   * peer's stored routes (and a signed `recoveryUri`'s hints). Throws `TendrilAttemptError`.
   */
  connect(
    options: WebTransportDialOptions &
      ConnectPolicyOptions & {
        targetHostId: string;
        grantJson?: string | null;
        /**
         * Without `grantJson`, the grant that the host delivered earlier is presented, if it is
         * still usable: the client keeps it in its roster, so it survives a reload only with a
         * persist callback. `true` leaves it out of this connect and keeps it stored. Set it when
         * a 0.5 host ends every session over that grant (the connect resolves and the session then
         * ends before any event), for example because it revoked the grant.
         */
        skipHeldGrant?: boolean;
        crlSeq?: number | null;
      }
  ): Promise<TendrilWebSession>;
  connectV2(
    options: WebTransportDialOptions &
      ConnectPolicyOptions & {
        useRelayV2?: boolean;
        targetHostId: string;
        grantJson?: string | null;
        /** As for `connect`. */
        skipHeldGrant?: boolean;
        crlSeq?: number | null;
      }
  ): Promise<TendrilWebSession>;
  /**
   * Connects to a host using a mandatory-signed `tendril://share` URI (or `#` fragment wrapper).
   * Uses a fresh ephemeral identity by default for `any` audience shares, never writes to the
   * client roster, and forbids `webrtc/v1` upgrades.
   */
  connectShare(shareUri: string, opts?: ConnectShareOptions): Promise<TendrilWebSession>;
  /**
   * Waits up to `timeoutMs` (default `60000`) for host confirmation (`refused_pending`) on Wire
   * v2 using jittered `[0.75 * base, base]` delays (`2, 5, 10, 30 s` cap). Retries
   * `refused_pending`, uncommitted wakeable misses, and `host_key_unverified` within the `11 s`
   * decoy window; stops immediately on non-pending refusals, security/local errors, abort, or
   * deadline.
   */
  awaitHostConfirmation(
    options: WebTransportDialOptions &
      ConnectPolicyOptions & {
        useRelayV2?: boolean;
        targetHostId: string;
        grantJson?: string | null;
        skipHeldGrant?: boolean;
        crlSeq?: number | null;
        timeoutMs?: number;
        signal?: AbortSignal | null;
        nowMs?: () => number;
      }
  ): Promise<TendrilWebSession>;
  free(): void;
}

export class TendrilWebSession {
  private constructor();
  /** Device id derived from the static key authenticated by the handshake. */
  readonly peerDeviceId: string | null;
  /**
   * The path provider: `direct` (WebTransport), `p2p` (iroh and WebRTC), `relay` or `broker`;
   * more values may be added. It names the provider, not the network: `p2p` may still pass
   * through a relay.
   */
  readonly path: ProviderName;
  /**
   * Privacy-preserving route descriptor `{ provider, path_class, upgraded }`, or null.
   * Never exposes a remote address, port, hostname, endpoint URL, hint, or ICE candidate.
   */
  readonly routeInfo: SessionRoute | null;
  /** JSON form of `routeInfo` with no remote address. */
  routeJson(): string;
  /** What a `recoveryUri` given to `connect` did to the stored routes, or null. */
  readonly recoveryRoutes: RouteApplyResult | null;
  /** Outcome of the last host route set this session received, or null. */
  readonly lastRouteSet: RouteSetStatus | null;
  /** Endpoint-free connects: the winning route, skipped hints and failed candidates. */
  route?: WebCandidate;
  skipped?: SkippedHint[];
  failures?: CandidateFailure[];
  isEstablished(): boolean;
  isClosed(): boolean;
  sendData(payload: Uint8Array | string): Promise<void>;
  sendDummyCover(bucketSize?: number): Promise<void>;
  nextPingDelayMs(): number;
  poll(timeoutMs?: number): Promise<PollEvent>;
  pollEvent(timeoutMs?: number): Promise<PollEvent>;
  rekey(): Promise<void>;
  ping(cookie?: number): Promise<void>;
  tick(): Promise<void>;
  /**
   * Whether the grant of this session allows `requestedCap`. The capability is matched as opaque
   * text and no path is checked: use `authorizePath` for paths. Only the host's answer is a gate:
   * here it says what this client may ask of the host, from a grant the host signed. A delivered
   * grant arrives as a `grant_updated` event; the client keeps it by itself. A grant that has
   * expired or is revoked is dropped with a `grant_rejected` event, and the session goes on.
   */
  authorize(requestedCap: string): boolean;
  /**
   * Whether the grant of this session covers `action` (`fs.read`) on `path`.
   *
   * `path` is absolute. A space, an accent or a `%` must be percent-encoded with uppercase hex
   * digits, in the grant and in the check alike, so `fs.read:/photos/*` allows
   * `/photos/Summer%202026.jpg` and refuses `/photos/Summer 2026.jpg`. The whole rule is in
   * [spec/grants-v1.md](https://github.com/agync/tendril/blob/main/spec/grants-v1.md).
   *
   * `(` and `%28` do not match, so write path text one way, in the grant and in the check:
   * `encodeURIComponent` on each segment, joined with `/`. Every Tendril binding names this form
   * (Python: `quote(segment, safe="!'()")`). A `*` or a backslash has no accepted form in a path,
   * raw or escaped: `encodeURIComponent` leaves `*` raw and the check refuses it. The library
   * never decodes. To open the file, call `decodeURIComponent(path)` on the checked text, once,
   * after this check. Never parse the path as a URL.
   */
  authorizePath(action: string, path: string): boolean;
  negotiatedUpgradeCaps(): string[];
  canSendPathUpgrade(): boolean;
  upgradeToWebRtc(options?: WebRtcUpgradeOptions): Promise<WebRtcUpgradeResult>;
  close(code?: number, reason?: string): Promise<void>;
}
