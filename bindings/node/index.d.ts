import type { Duplex } from "node:stream";

export function deviceId(staticPub: Buffer): string;
export function fingerprintHost(staticPub: Buffer): string;
export function fingerprintDevice(staticPub: Buffer): string;
export function pairingSas(handshakeHash: Buffer): string;
export function computeCodeMac(code: string, handshakeHash: Buffer): Promise<Buffer>;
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
  nowUnixSecs: number,
  crlJson?: string | null
): boolean;
export function verifyWakeTag(
  wakeSecret: Buffer,
  wakeTagB64: string,
  nowUnixSecs: number
): boolean;

/**
 * Parses a `tendril://share` URI (raw or fragment-wrapped) and returns redacted JSON omitting
 * `sk`. Throws an error with `code` `invalid_share_uri` on malformed, unsigned, or unsafe input.
 */
export function parseShareUri(uri: string): string;

/** Options of `Session.openStream`. An unknown name is refused. */
export interface StreamOptions {
  /** How many bytes the peer may send ahead of your reads: 64 KiB to 16 MiB, 1 MiB by default. */
  window?: number | null;
  /** How many bytes you send ahead of the peer's reads, at most: 64 KiB to 16 MiB. */
  maxSendWindow?: number | null;
  /** The grant of the session must allow this capability, now and on every 1 s check. */
  requiredCap?: string | null;
  /**
   * PING interval, 1000 to 3600000. Absent is the default, 60 s on an accepted session and none
   * on a dialed one; 0 turns it off.
   */
  keepaliveMs?: number | null;
  /** How long `openStream` waits for the peer: 1000 to 60000, 10000 by default. */
  timeoutMs?: number | null;
}

/**
 * The byte stream of a stream session: a `Duplex` with `allowHalfOpen`.
 *
 * `write` returns `false` when the peer does not read, and no more than the window and a send
 * buffer of 256 KiB is held. `end()` ends the write side; `destroy()` aborts the stream in both
 * directions. After both sides ended, `close` waits until the peer has read or discarded
 * everything, 120 s at most; then the stream is aborted with `stream_timeout`. A second
 * `destroy()` ends that wait at once. A stream that breaks emits `error` with `code`
 * `stream_reset`, `stream_timeout`, `stream_denied`, `peer_revoked`, `refused_*` and so on, so
 * listen for it. After a revoke no byte can be read while the stream is open; at most 64 KiB
 * already in the Duplex of a stream that had finished cleanly stays readable (more only after a
 * `read(size)` with a larger `size`, which makes Node buffer that much).
 */
export interface TendrilStream extends Duplex {
  /** The authenticated peer: its device id, or its host id on the side that dialed. */
  readonly peerId: string;
  /**
   * Ends the write side, drops unread input and resolves when the peer has read or discarded
   * everything and has ended its side too, `lingerMs` (10000, from 0 to 120000) at most. It
   * rejects otherwise and the stream is destroyed. A `lingerMs` out of bounds rejects with
   * `code` `stream_invalid_config` and leaves the stream open. Success does not prove that the
   * peer read the bytes.
   */
  closeStream(lingerMs?: number): Promise<void>;
}

/**
 * Decodes a `0x0C ROUTE_SET` payload and verifies its hybrid signature against the 1984-byte
 * `signingPub`. Returns JSON `{"seq","issued_at","routes"}` only when both succeed. Throws an
 * `Error` whose message is `signing key invalid`, `route set decode failed` or
 * `route set signature invalid`. There is no unverified decode.
 */
export function verifyRouteSet(payload: Buffer, signingPub: Buffer): string;

/**
 * The error of a session the host refused over an authenticated channel. Rejected by a refused
 * Wire v2 `connectV2` (or `connectWithOptions` with `wire: 2`), and by `sendData`, `rekey` and
 * `close` on a session the host ended with a refusal. A Wire v1 connect resolves before the
 * refusal arrives and never rejects with it: the session then reports a `closed` event whose
 * `refusal` is set, and the next `sendData`, `rekey` or `close` rejects. `pollEvent` never
 * rejects with it.
 *
 * - `refused_revoked` (`closeCode` 4001): the host blocks this device key permanently. Re-pairing
 *   needs a new device identity, so offer to forget the host.
 * - `refused_pending` (`closeCode` 4004): the host has not confirmed this device yet. Retry with
 *   backoff.
 * - `refused` (`closeCode` 4400 to 4499): a reserved admission refusal.
 *
 * A host sends at most one notice per peer in a short window, so a rapid retry can fail with a
 * plain `Error` instead. Test with `isRefusedError`.
 */
export interface RefusedError extends Error {
  code: "refused_revoked" | "refused_pending" | "refused";
  closeCode: number;
}

/** `true` when `err` is a [`RefusedError`](#refusederror). */
export function isRefusedError(err: unknown): err is RefusedError;

/**
 * The `closed` event of `Session.pollEvent`, as parsed JSON. `refusal` is `"revoked"`,
 * `"pending"`, `"other"` or `null`; it is set only on a session this endpoint dialed.
 */
export interface ClosedEvent {
  status: "event";
  event: "closed";
  code: number;
  reason: string;
  refusal: "revoked" | "pending" | "other" | null;
}

/**
 * Privacy-preserving route descriptor for a live session.
 * Never carries any remote address, port, hostname, endpoint URL, hint, or ICE candidate.
 */
export interface SessionRoute {
  provider: "local" | "direct" | "overlay" | "p2p" | "relay" | "broker";
  path_class: "lan" | "remote";
  upgraded: boolean;
}

/**
 * The error of a meeting call. `code` is the stable machine code: `pairing_code_invalid`,
 * `invalid_pairing_uri`, `meeting_not_found`, `meeting_relay_unsupported`,
 * `meeting_quota_exhausted`, `meeting_relay_full`, `meeting_relay_error`,
 * `meeting_admission_required`, `meeting_displaced`, `meeting_decoy_cap`, `meeting_code_spent`,
 * `timeout` (a `waitMeeting` that saw no event), `closed` (the endpoint closed) or a transport
 * code such as `rate_limited`. An aborted call rejects with the signal's reason instead.
 */
export interface MeetingError extends Error {
  code: string;
}

/**
 * A pairing or confirm call failed. `code` is the stable machine code, such as
 * `pairing_code_invalid`, `pairing_auth_failed`, `pairing_code_burned`, `rate_limited`,
 * `pairing_path_disallowed`, `pairing_sas_mismatch`, `pairing_sas_required`, `peer_not_found`,
 * `peer_revoked`, `enrollment_token_expired`, `pairing_rejected` or `storage`. A code that does
 * not have the right shape is `pairing_code_invalid` before anything is dialed. A refusal
 * reported over an authenticated channel stays a [`RefusedError`](#refusederror). An accept call
 * that times out, or whose listener closed, rejects with an `Error` without one of these codes.
 */
export interface PairingError extends Error {
  code: string;
}

/** Options of `Endpoint.openMeeting`. */
export interface MeetingOpenOptions {
  /** The host the relay proves, when it differs from the URL host. It is the salt host. */
  expectedHost?: string | null;
  /** Code lifetime, 1 to 900 seconds. Defaults to 900. */
  ttlSecs?: number | null;
  /** A dedicated 32-byte issuer seed. The endpoint identity key signs tickets when absent. */
  issuerSeed?: Buffer | null;
  /** Refuse a relay that admits `register` without a ticket. */
  requireRelayAdmission?: boolean | null;
  /** Aborting drops the call and releases the meeting it had started. */
  signal?: AbortSignal;
}

/** A meeting whose every epoch is registered. Show `code` to the person who joins. */
export interface OpenedMeeting {
  meetingId: string;
  code: string;
  issuedAt: number;
  expiresAt: number;
  epochs: number[];
  /** `ticket` when every registration presented a ticket, `open` when the relay did not ask. */
  admission: "ticket" | "open";
}

export type MeetingFailureReason =
  | "relay_unsupported"
  | "quota_exhausted"
  | "relay_full"
  | "relay_error"
  | "admission_required"
  | "displaced"
  | "decoy_cap"
  | "code_spent";

/**
 * The next event of a meeting. `paired` carries the new device and the SAS to compare: the entry
 * is recorded `pending` and `confirmPeer` needs the SAS. `failed` and `expired` end the meeting.
 */
export type MeetingEvent =
  | { event: "paired"; peerId: string; sas: string }
  | { event: "failed"; reason: MeetingFailureReason }
  | { event: "expired" };

/** Options of `Endpoint.pairMeeting`. Relay admission follows `configureTransportsJson`. */
export interface PairMeetingOptions {
  expectedHost?: string | null;
  name?: string | null;
  kind?: string | null;
  allowInsecureWs?: boolean | null;
  timeoutMs?: number | null;
  signal?: AbortSignal;
}

/** A peer or trust anchor that `revokePeer` revoked beside the named peer. */
export interface AlsoRevoked {
  id: string;
  /** Chosen by the peer: untrusted display text. The anchor id for a trust anchor. */
  name: string;
  kind: "peer" | "trust_anchor";
  reason: "same_static_key" | "same_signing_key";
}

/** A recorded meeting pairing. `state` is `active` for a host already confirmed under the same keys. */
export interface PairMeetingResult {
  hostId: string;
  hostDeviceId: string;
  sas: string;
  state: "pending" | "active";
}

/**
 * The mailbox public key of `epoch` for a typed meeting `code` and a bare relay host. A
 * diagnostic and vector helper: it returns the public key only, and runs one 19 MiB Argon2id off
 * the event loop.
 */
export function meetingMailboxPub(code: string, relayHost: string, epoch: number): Promise<Buffer>;

/** `meetingMailboxPub` for a `ws://` or `wss://` relay URL: the salt host is the URL host. */
export function meetingMailboxPubForUrl(
  code: string,
  relayUrl: string,
  epoch: number
): Promise<Buffer>;

export function groupV2DeriveGenesis(genesisAnchorJson: string): string;
export function groupV2AssembleManifest(proposalJson: string, sharesJson: string): string;
export function groupV2AssembleGrant(grantUnsignedJson: string, sharesJson: string): string;
export function groupV2AssembleCrl(crlUnsignedJson: string, sharesJson: string): string;

export class Endpoint {
  constructor(stateDir?: string | null, hostId?: string | null);
  infoJson(): string;
  serveDirect(listenAddr?: string | null): Promise<string>;
  serveRelay(relayUrl: string, expectedHost?: string | null): Promise<string>;
  serveP2p(relayMode?: string | null): Promise<string>;
  serveP2pV2(relayMode?: string | null, peerId?: string | null): Promise<string>;
  issueCode(kind?: string | null): string;
  pairInitiate(
    endpoint: string,
    code: string,
    relayHost?: string | null,
    name?: string | null,
    kind?: string | null
  ): Promise<string>;
  /**
   * Resolves to JSON with the `device_id` and `sas` of the next device that pairs. One long call:
   * it keeps waiting through a wrong code, a hang-up or a rate limit until a pairing succeeds or
   * `timeoutMs` passes. With several calls at once, any of them may take the result. After a
   * [`PairingError`](#pairingerror) with code `storage` the pairing may exist, so read `peers`;
   * a code whose claim could not be stored is spent.
   */
  pairAccept(timeoutMs?: number | null): Promise<string>;
  confirmPeer(peerId: string, sas?: string | null): void;
  /**
   * Resolves to the roster as a JSON array ordered by `peer_id`. Each row holds `peer_id`,
   * `device_id`, `name`, `kind`, `direction` (`host` when `kind === "host"`, `device` otherwise;
   * reflects stored `kind`, not an authenticated host-pin check), `state` (`pending`, `active`
   * or `revoked`), `fingerprint`, `min_wire_version`, `has_routes`, `unlinked_key_hint` and
   * `shared_signing_key_peers`. `name` and `kind` are chosen by the peer: treat them as
   * untrusted display text. `shared_signing_key_peers` lists other non-manifest-pinned
   * `peer_id`s (sorted) sharing the same signing key with a different static key, and
   * `unlinked_key_hint` is `true` when that list is non-empty: a hint, not proof that they are
   * one device (revoking one still revokes the other). A host paired without a pinned key is
   * listed by `pendingHosts`, not here, until `confirmPeer`.
   */
  peers(): Promise<string>;
  /**
   * A signed grant that stays on this host until the application delivers it: for a grant handed
   * over by other means, such as a file, a QR code or a client that is not connected. The client
   * passes it as `grantJson`. On an accepted session use `Session.grant`, which sends it and
   * lets the client keep it.
   */
  mintGrant(peerId: string, caps: string[], ttlSecs?: number | null): string;
  /**
   * Revokes `peerId` and clears its grants. `notify` unset follows the refusal policy, which
   * records a notice unless `revokedNoticeTtlSecs` is `0`; `false` revokes silently and clears an
   * earlier notice. Throws for an unknown peer.
   *
   * Returns what else that revoked: every other peer and trust anchor that was usable before the
   * call and shares a key with `peerId`; empty when there is none.
   */
  revokePeer(peerId: string, notify?: boolean | null): AlsoRevoked[];
  /**
   * Sets the host refusal policy and persists it with the roster. `pending` refuses unconfirmed
   * peers with close code 4004 (default `true`). `revokedNoticeTtlSecs` is the lifetime of a notice
   * recorded at revocation (default 30 days); `0` records none. Notices already recorded keep their
   * expiry.
   */
  setRefusalPolicy(pending?: boolean | null, revokedNoticeTtlSecs?: number | null): void;
  /** Drops the refusal notice of `peerId`, which stays revoked. Throws for an unknown peer. */
  clearRefusalNotice(peerId: string): void;
  /**
   * Resolves to the unconfirmed host claims left by unpinned pairing, oldest first, as a JSON
   * array of `{"host_id", "device_id", "name", "static_pub", "signing_pub_hash", "rotation_seq",
   * "min_wire_version", "pairing_sas"}`. `host_id` is the unauthenticated label a claim names and
   * `device_id` the id derived from its static key in the handshake.
   */
  pendingHosts(): Promise<string>;
  /** Drops every unconfirmed host claim naming `hostId` and revokes nothing. */
  removePendingHost(hostId: string): void;
  /**
   * Drops an initiator-side host pin, its secrets, routes, held grants, and pending claims.
   * Host-side entries are refused even when `force` is `true`; hosts revoked for a rotation
   * fork throw an error with code `rotation_fork_detected` unless `force` is `true`.
   */
  forgetHost(hostId: string, force?: boolean | null): void;
  /**
   * Revokes the keys of the claims whose handshake-derived `deviceId` matches; a claimed
   * `host_id` never matches.
   */
  revokePendingHost(deviceId: string): void;
  addTrustAnchor(anchorId: string, signingPub: Buffer): void;
  revokeTrustAnchor(anchorId: string): void;
  mintEnrollmentToken(
    targetHostId: string,
    subject?: string | null,
    ttlSecs?: number | null
  ): string;
  /**
   * Enrols as a machine under the endpoint's `route_policy` (default `all_signed`). With a state
   * directory the host is pinned and its Day-2 routes are stored in one transaction: the host's
   * signed set and the endpoint dialed as the `committed` route (`committed_only` keeps the
   * endpoint alone, `none` requests and stores nothing). The result JSON adds `routes_persisted`
   * (stored routes, `[]` under `none`), `route_warnings` (reasons a route was not stored; the
   * enrolment still succeeded) and `routes_reason` (`null`, or `"no_state_dir"` on a memory-only
   * endpoint, which stores no route). A host that predates route sets rejects `all_signed` as a
   * protocol error before it spends the token: configure `route_policy` `"committed_only"` or
   * `"none"` for it.
   */
  enrollInitiate(
    endpoint: string,
    hostId: string,
    hostStaticPub: Buffer,
    hostSigningPub: Buffer,
    tokenJson: string,
    relayHost?: string | null,
    hostRotationSeq?: number | null,
    name?: string | null,
    kind?: string | null
  ): Promise<string>;
  /**
   * An empty or null `endpoint` dials the target's stored routes. Without `grantJson` the grant
   * that the host delivered earlier is presented, if it is still usable: it is kept in the state
   * directory, or in memory without one. `connectWithOptions` with `skipHeldGrant` leaves it out.
   */
  connect(
    endpoint: string | null | undefined,
    targetHostId: string,
    grantJson?: string | null,
    relayHost?: string | null
  ): Promise<Session>;
  /**
   * The next peer whose handshake finishes. Peers are answered side by side, so one that stalls
   * delays nobody else. A session that no call takes within 10 s is dropped.
   */
  acceptSession(timeoutMs?: number | null): Promise<Session>;
  /**
   * Every key is accepted in snake_case (`relay_auth_secret`, `wake_pre_wake`, `wake_coalesce_secs`,
   * `wake_apns_mode`, `wake_apns_topic`, `wake_apns_loc_key`, `wake_apns_team_id`,
   * `wake_apns_key_id`, `wake_apns_p8_pem`, `wake_apns_client_cert_pem`,
   * `wake_apns_client_key_pem`, `relay_auth_origins`, ...) and in camelCase (`relayAuthSecret`,
   * `wakePreWake`, `wakeCoalesceSecs`, `wakeApnsMode`, `wakeApnsTopic`, `wakeApnsLocKey`,
   * `wakeApnsTeamId`, `wakeApnsKeyId`, `wakeApnsP8Pem`, `wakeApnsClientCertPem`,
   * `wakeApnsClientKeyPem`, `relayAuthOrigins`, ...). Besides the relay, p2p and wake keys:
   * `relay_auth_origins` (string[] of scheme://host[:port]), `advertise` ("auto" | "explicit"),
   * `advertised_endpoints` (string[]), `p2p_port_mapping` (boolean, defaults to `true` on desktop
   * listeners and `false` on mobile or `low_power` listeners and all dialers; false stops P2P
   * endpoints from probing the router), `p2p_ephemeral` (boolean; uses an ephemeral key and
   * disables `Pkarr` publishing on Day-1 `serveP2p` unless `p2p_pkarr` overrides), `p2p_bind_addrs`
   * (string[] of at most one IPv4 and one IPv6 address such as "0.0.0.0:0"; camelCase
   * `p2pPortMapping`, `p2pEphemeral`, `p2pBindAddrs`), `route_policy` ("all_signed" |
   * "committed_only" | "none"), `sign_routes` (boolean), `power_profile` ("standard" | "low_power",
   * camelCase `powerProfile`), `session_write_timeout_ms` (number from 1000 to 120000, default
   * 30000, camelCase `sessionWriteTimeoutMs`: how long one write on a session may wait before
   * the session's write side ends; applies to sessions connected or accepted after this call),
   * and `wake_retry_max_delay_ms` (number, camelCase `wakeRetryMaxDelayMs`). `accept_streams`
   * (boolean, camelCase `acceptStreams`) lets this host accept stream sessions, at most
   * `max_streams` at once (1 to 4096, 64) and `max_streams_per_peer` of one peer (1 to
   * `max_streams`, 8): a client over a limit reads `stream_busy` and the accept rejects with
   * `capacity_exceeded`. The call replaces
   * the whole configuration: pass every key you use each time, because a key left out returns to
   * its default (the write limit to 30 s, relay credentials to none). A changed advertise set is published off the calling thread, and the
   * next `issuePairingUri` or `refreshRoutes` waits for that publish; a publish error is not an
   * error of this call (the issuance or refresh reports it).
   */
  configureTransportsJson(transportConfigJson: string): void;
  mintRelayTicket(
    relayHost: string,
    role?: string | null,
    targetPubOrWildcard?: string | null,
    ttlSecs?: number | null
  ): string;
  serveRelayV2(
    relayUrl: string,
    expectedHost?: string | null,
    peerId?: string | null
  ): Promise<string>;
  pairV2Initiate(
    endpoint: string,
    code: string,
    relayHost?: string | null,
    name?: string | null,
    kind?: string | null,
    pinnedHostJson?: string | null
  ): Promise<string>;
  /** `pairAccept` for Wire v2. */
  pairV2Accept(timeoutMs?: number | null): Promise<string>;
  /**
   * Issues a typed meeting code and registers its mailbox on the relay at `relayUrl`. Resolves
   * only after the relay admitted every epoch. Rejects with `meeting_relay_unsupported` when the
   * relay does not accept delegated tickets for this issuer.
   */
  openMeeting(relayUrl: string, options?: MeetingOpenOptions | null): Promise<OpenedMeeting>;
  /**
   * Waits for the next event of a meeting. Rejects with code `timeout` when none arrives, and
   * with `meeting_not_found` for an unknown meeting or one whose terminal event was read.
   */
  waitMeeting(
    meetingId: string,
    timeoutMs?: number | null,
    options?: { signal?: AbortSignal }
  ): Promise<MeetingEvent>;
  /** Releases a meeting at once. An unknown meeting is a no-op. */
  closeMeeting(meetingId: string): Promise<void>;
  /**
   * Pairs with the host of a meeting `code` over the relay at `relayUrl`. The host is recorded
   * `pending` and no route is saved.
   */
  pairMeeting(
    relayUrl: string,
    code: string,
    options?: PairMeetingOptions | null
  ): Promise<PairMeetingResult>;
  /** An empty or null `endpoint` dials the target's stored routes. */
  connectV2(
    endpoint: string | null | undefined,
    targetHostId: string,
    grantJson?: string | null,
    relayHost?: string | null
  ): Promise<Session>;
  /**
   * Day-2 connect with every option in one JSON object: `{"wire": 1 | 2, "grant": object,
   * "skipHeldGrant": boolean, "endpoint": string, "recovery_uri": string,
   * "replace_routes": boolean, "route_policy": string, "relay_host": string,
   * "idle_timeout_ms" | "idleTimeoutMs": number}`.
   *
   * Without `grant` the grant kept from the host is presented. `skipHeldGrant` (or
   * `skip_held_grant`) leaves it out of this connect and keeps it stored. Set it when a 0.5 host
   * ends every session over that grant (the connect resolves and the session then ends before
   * any event), for example because it revoked the grant.
   *
   * `"stream": true` asks for a byte stream in place of messages (`Session.openStream`). A host
   * that does not accept streams rejects the connect with `code` `stream_unsupported`.
   */
  connectWithOptions(targetHostId: string, optionsJson: string): Promise<Session>;
  /**
   * Waits up to `timeoutMs` for host confirmation (`refused_pending`) on Wire v2.
   * `optionsJson` defaults `wire` to `2`; `wire != 2` or `timeoutMs <= 0` rejects.
   * Retries `refused_pending`, uncommitted wakeable misses, and `host_key_unverified`
   * within the `11 s` decoy window; exits promptly on close, non-pending refusals,
   * security/local errors, or deadline.
   */
  awaitHostConfirmation(
    targetHostId: string,
    timeoutMs: number,
    optionsJson?: string | null
  ): Promise<Session>;
  /**
   * Issues a pairing URI from the announced route set. Options
   * `{"kind": "auto" | "lan" | "remote", "host_name": string, "sign_routes": boolean,
   * "include_exp": boolean}`. `include_exp` defaults to `false` until 1.0.
   * Resolves to JSON
   * `{"uri", "code_kind", "dropped", "uri_len", "qr_version_m", "route_seq", "expires_at"}`.
   */
  issuePairingUri(optionsJson?: string | null): Promise<string>;
  /**
   * Pairs over Wire v1 from a scanned pairing URI. Options
   * `{"route_policy": "all_signed" | "committed_only" | "none", "save_route": boolean,
   * "endpoint": string, "code": string}`. Resolves to the pairing outcome JSON plus
   * `provider`, `endpoint`, `committed`, `route_check`, `routes_persisted`, `routes_reason`
   * and `skipped`.
   */
  pairUri(
    pairingUri: string,
    name?: string | null,
    kind?: string | null,
    optionsJson?: string | null
  ): Promise<string>;
  /** As `pairUri` over Wire v2 PAKE; the outcome adds `"wire_version": 2`. */
  pairV2Uri(
    pairingUri: string,
    name?: string | null,
    kind?: string | null,
    optionsJson?: string | null
  ): Promise<string>;
  /**
   * Replaces the peer's operator routes. `routesJson` is a JSON array of endpoint strings
   * (at most six; an empty array clears them). Resolves to the peer's routes as JSON
   * `[{"hint", "source"}]`.
   */
  setPeerRoutes(peerId: string, routesJson: string): Promise<string>;
  /**
   * Resolves to JSON `{"routes": [{"hint", "source"}], "route_meta": {"seq", "issued_at",
   * "origin"} | null, "last_route_set": {"outcome", "seq"} | null}`.
   */
  peerRoutes(peerId: string): Promise<string>;
  /** Removes routes of `source`: "operator" (default), "signed", "committed" or "all". */
  clearPeerRoutes(peerId: string, source?: string | null): Promise<void>;
  /**
   * Applies a fresh signed pairing URI to the matching paired host offline. Options
   * `{"replace_routes": boolean, "route_policy": string}`. Resolves to JSON
   * `{"peer_id", "applied", "reason", "route_seq"}`.
   */
  applyRouteUri(pairingUri: string, optionsJson?: string | null): Promise<string>;
  /**
   * Re-scans the host's addresses and publishes the announced route set. `snapshotJson` is the
   * complete network snapshot `{"networks": [{"id", "iface", "if_index", "transports", "addrs"}]}`;
   * null re-enumerates natively or reuses the retained snapshot. Resolves to JSON
   * `{"route_seq", "changed"}`.
   */
  refreshRoutes(snapshotJson?: string | null): Promise<string>;
  /**
   * Notifies the route announcer whether an external OS path monitor owns interface-change
   * refreshes, suppressing periodic background polling while active.
   */
  setExternalPathMonitor(active: boolean): void;
  acceptV2(timeoutMs?: number | null): Promise<Session>;
  /**
   * Creates a revocable `tendril://share` link and resolves to JSON with `share_id`, `uri`,
   * `uri_len`, `qr_version_m`, `route_seq`, `expires_at`, `audience`, `caps`, and `dropped`.
   */
  issueShareUri(optionsJson: string): Promise<string>;
  /** Resolves to a JSON array of live share summaries without `sk` or `transport_seed`. */
  listShares(): Promise<string>;
  /** Withdraws `shareId` immediately and cuts open guest sessions. */
  withdrawShare(shareId: string): Promise<void>;
  /** Marks `deviceId` as kicked on a `claim` share without revoking any paired entry. */
  kickShareDevice(shareId: string, deviceId: string): Promise<void>;
  /** Connects to a revocable `tendril://share` URI without mutating the caller roster. */
  connectShare(shareUri: string, optionsJson?: string | null): Promise<Session>;
  groupCreate(
    name: string,
    minWireVersion: number,
    endpoints?: string[] | null
  ): Promise<string>;
  groupAddMember(
    groupId: string,
    peerId: string,
    caps?: string[] | null,
    endpoints?: string[] | null
  ): Promise<string>;
  groupRemoveMember(groupId: string, peerId: string): Promise<string>;
  groupIngestManifest(manifestJson: string, senderPeerId: string): Promise<string>;
  groupOpen(
    groupId: string,
    listenAddr?: string | null,
    relayListen?: boolean | null
  ): Promise<Group>;
  groupV2InitSingle(
    name: string,
    minWireVersion: number,
    endpoints?: string[] | null,
    ttlSecs?: number | null
  ): Promise<string>;
  groupV2RemoveMember(
    groupId: string,
    peerId: string,
    ttlSecs?: number | null,
    supersedeSigned?: boolean | null
  ): Promise<string>;
  groupV2ValidateProposal(
    proposalJson: string,
    preSignedSharesJson?: string | null
  ): Promise<string>;
  groupV2PrepareAndSignManifest(
    proposalJson: string,
    preSignedSharesJson?: string | null
  ): Promise<string>;
  groupV2SignGrant(grantUnsignedJson: string): Promise<string>;
  groupV2SignCrl(crlUnsignedJson: string): Promise<string>;
  groupV2RegisterPinnedGenesis(
    genesisHashB64: string,
    checkpointEpoch?: number | null,
    checkpointHashB64?: string | null
  ): Promise<string>;
  groupV2IngestManifest(
    manifestJson: string,
    boundGroupId?: string | null,
    pairedSenderId?: string | null
  ): Promise<string>;
  groupV2IngestEpochBatch(
    batchJson: string,
    boundGroupId?: string | null,
    pairedSenderId?: string | null
  ): Promise<string>;
  groupV2IngestCrl(crlJson: string): Promise<string>;
  groupV2IngestLocalGrant(
    grantJson: string,
    senderPeerId: string,
    senderKind: number
  ): Promise<string>;
  groupV2Forget(groupId: string): Promise<void>;
  groupV2ListJson(): Promise<string>;
  groupV2Open(
    groupId: string,
    listenAddr?: string | null,
    relayListen?: boolean | null,
    meshRoutesEdges?: boolean | null
  ): Promise<GroupV2>;
  close(): void;
}

export class Group {
  private constructor();
  readonly groupId: string;
  readonly localEndpoint: string | null;
  broadcast(data: Buffer, requiredCap?: string | null): Promise<string>;
  sync(): Promise<string>;
  pollEvent(timeoutMs?: number | null): Promise<string | null>;
  authorizePeer(peerId: string, cap: string): boolean;
  /**
   * Poll what you need before you call close: it drops the messages that you have not polled,
   * and this binding does not tell you how many.
   */
  close(): Promise<void>;
}

export class GroupV2 {
  private constructor();
  readonly groupId: string;
  readonly localEndpoint: string | null;
  setMeshRoutesEdges(enabled: boolean): void;
  verifiedMemberPinsJson(): string;
  sync(): Promise<string>;
  sendTo(peerId: string, data: Buffer, requiredCap?: string | null): Promise<void>;
  broadcast(data: Buffer, requiredCap?: string | null): Promise<string>;
  pushQuorumGrant(peerId: string, grantJson: string): Promise<void>;
  pollEvent(timeoutMs?: number | null): Promise<string | null>;
  authorizePeer(peerId: string, cap: string): boolean;
  /**
   * Poll what you need before you call close: it drops the messages that you have not polled,
   * and this binding does not tell you how many.
   */
  close(): Promise<void>;
}

export class Session {
  private constructor();
  readonly peerId: string;
  /**
   * `true` for a session that carries a byte stream: `sendData` then rejects with `code`
   * `stream_session`.
   */
  readonly isStream: boolean;
  /**
   * Opens the byte stream of a stream session, once. The peer must open it too.
   *
   * Rejects with `code` `stream_not_negotiated`, `stream_already_open`,
   * `stream_invalid_config`, `stream_open_timeout`, `stream_denied` and so on.
   */
  openStream(options?: StreamOptions | null): Promise<TendrilStream>;
  /**
   * The path provider: `local`, `direct`, `overlay`, `p2p`, `relay` or `broker`; more values may
   * be added. It names the provider, not the network: `p2p` may still pass through a relay.
   */
  readonly path: string;
  /**
   * Privacy-preserving JSON route descriptor `{"provider", "path_class": "lan"|"remote", "upgraded"}`
   * with no remote address, port, hostname, endpoint URL, hint, or ICE candidate.
   */
  routeJson(): string;
  sendData(payload: Buffer): Promise<void>;
  pollEvent(timeoutMs?: number | null): Promise<string>;
  /**
   * Whether the grant of this session allows `requestedCap`. The capability is matched as opaque
   * text and no path is checked: use `authorizePath` for paths. Only the host's answer is a gate.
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
  /**
   * Grants `caps` to the peer of this accepted session and resolves to the grant JSON.
   *
   * The grant is saved, made the grant of this session and sent, so `authorize` allows `caps`
   * when the promise resolves. The client keeps it and presents it on later connects by itself.
   * The host loop, with the capabilities chosen by the peer id:
   *
   * ```js
   * const session = await host.acceptSession();
   * const caps = capsByPeer.get(session.peerId);
   * if (caps && !session.authorize("notes.sync")) await session.grant(caps, 86400);
   * ```
   *
   * A client's `authorize` is no decision for the host: it answers from a grant that the other
   * side signed. A new grant replaces the grant of this session but revokes nothing: the client
   * can present the earlier one until it expires or its nonce is revoked, so use short
   * lifetimes. Use `Endpoint.mintGrant` only for a grant that reaches the client by other means,
   * such as a file or a QR code.
   *
   * Rejects with `code` `peer_revoked`, `peer_pending`, `peer_not_found` (also a peer known only
   * as a host under a custom host id: pair it as a device), `invalid_capability`,
   * `invalid_timestamp` (a lifetime of 0), `frame_too_large` (over 32 KiB of grant JSON),
   * `storage`, `closed`, `timeout` or `io`. After `closed`, `timeout` or `io` the grant may be
   * saved and not delivered: grant again on the next session. A dialed session rejects with
   * `code` `InvalidArg` and mints nothing. The call can wait for the session write limit.
   */
  grant(caps: string[], ttlSecs?: number | null): Promise<string>;
  rekey(): Promise<void>;
  close(code?: number | null, reason?: string | null): Promise<void>;
}
