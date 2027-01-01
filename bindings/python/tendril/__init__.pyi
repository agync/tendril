"""Types of the package. Methods that return `str` return JSON unless said otherwise."""

import io
from typing import Any, Literal, TypedDict, final

class P2pTransportConfig(TypedDict, total=False):
    """The P2P socket keys of the JSON given to `Endpoint.configure_transports_json`.

    `p2p_port_mapping` defaults to `True` on desktop/server listeners, `False` on iOS/Android
    listeners, and `False` on all dialers; `False` keeps a P2P endpoint from probing the router
    for a UPnP, NAT-PMP or PCP mapping. `p2p_ephemeral` set to `True` uses an ephemeral node key
    and disables `n0` Pkarr/DNS publishing on Day-1 `serve_p2p` unless `p2p_pkarr` is also
    `True`. `p2p_bind_addrs` lists at most one IPv4 and one IPv6 socket address (`"0.0.0.0:0"`,
    `"[::]:0"`) for the QUIC UDP sockets; the default is every interface. An invalid entry raises
    `ValueError` naming `p2p_bind_addrs`. `p2p_relay_mode` accepts `"n0"` as an alias of
    `"default"`.
    """

    p2p_relay_mode: str
    p2p_port_mapping: bool
    p2p_ephemeral: bool
    p2p_bind_addrs: list[str]

class RefusedError(RuntimeError):
    """A host that knows this device refused the session over an authenticated channel.

    Raised by a refused Wire v2 `connect_v2` (or `connect_with_options` with `wire` 2), and by
    `send_data`, `rekey` and `close` on a session the host ended with a refusal. A Wire v1 connect
    returns before the refusal arrives and never raises it: the session then reports a `closed`
    event whose `refusal` field is set, and the next `send_data`, `rekey` or `close` raises this
    error. `poll_event` never raises it.

    `reason` is `"revoked"` (close code 4001: the host blocks this device key for good, so
    re-pairing needs a new device identity; offer to forget the host), `"pending"` (4004: the host
    has not confirmed this device yet; retry with backoff) or `"other"` (4400 to 4499).
    `close_code` is the wire close code and `code` the stable machine code (`"refused_revoked"`,
    `"refused_pending"` or `"refused"`).

    A host sends at most one notice per peer in a short window, so a rapid retry can fail with a
    plain `RuntimeError` instead.
    """

    reason: str
    close_code: int
    code: str

class MeetingError(RuntimeError):
    """A meeting call failed.

    `code` is the stable machine code: `pairing_code_invalid`, `invalid_pairing_uri`,
    `meeting_not_found`, `meeting_relay_unsupported`, `meeting_quota_exhausted`,
    `meeting_relay_full`, `meeting_relay_error`, `meeting_admission_required`,
    `meeting_displaced`, `meeting_decoy_cap`, `meeting_code_spent`, `timeout` (a `wait_meeting`
    that saw no event), `closed` (the endpoint closed) or a transport code such as
    `rate_limited`.
    """

    code: str

class PairingError(RuntimeError):
    """A pairing or confirm call failed.

    `code` is the stable machine code, such as `pairing_code_invalid`, `pairing_auth_failed`,
    `pairing_code_burned`, `rate_limited`, `pairing_path_disallowed`, `pairing_sas_mismatch`,
    `pairing_sas_required`, `peer_not_found`, `peer_revoked`, `enrollment_token_expired`,
    `pairing_rejected` or `storage`. A code that does not have the right shape is
    `pairing_code_invalid` before anything is dialed. A refusal reported over an authenticated
    channel stays a `RefusedError`. An accept call that times out, or whose listener closed,
    raises a plain `RuntimeError`.
    """

    code: str

class AlsoRevoked(TypedDict):
    id: str
    name: str
    kind: Literal["peer", "trust_anchor"]
    reason: Literal["same_static_key", "same_signing_key"]


class OpenedMeeting(TypedDict):
    meeting_id: str
    code: str
    issued_at: int
    expires_at: int
    epochs: list[int]
    admission: str

class MeetingEvent(TypedDict, total=False):
    """`event` is `"paired"` (with `peer_id` and `sas`), `"failed"` (with `reason`) or
    `"expired"`."""

    event: str
    peer_id: str
    sas: str
    reason: str

class PairMeetingResult(TypedDict):
    host_id: str
    host_device_id: str
    sas: str
    state: str

class GroupV2Error(RuntimeError):
    """A groups-v2 call failed with a stable machine code on `code`."""

    code: str

@final
class Session:
    @property
    def peer_id(self) -> str: ...
    @property
    def path(self) -> str:
        """The path provider: `local`, `direct`, `overlay`, `p2p`, `relay` or `broker`.

        More values may be added. It names the provider, not the network: `p2p` may still pass
        through a relay.
        """
    def route_json(self) -> str:
        """JSON `{"provider", "path_class": "lan"|"remote", "upgraded"}` with no remote address."""
    def send_data(self, payload: bytes) -> None:
        """Sends one message of at most 65,499 bytes."""
    def poll_event(self, timeout_ms: int = 5000) -> str:
        """JSON with `status` `"event"`, `"would_block"` or `"eof"`."""
    def authorize(self, requested_cap: str) -> bool:
        """Whether the grant of this session allows `requested_cap`.

        The capability is matched as opaque text and no path is checked: use `authorize_path`
        for paths. Only the host's answer is a gate. On a client it says what this client may
        ask for and must never decide what the host may do.
        """
    def authorize_path(self, action: str, path: str) -> bool:
        """Whether the grant of this session covers `action` (`fs.read`) on `path`.

        `path` is absolute. A space, an accent or a `%` must be percent-encoded with uppercase
        hex digits, in the grant and in the check alike, so `fs.read:/photos/*` allows
        `/photos/Summer%202026.jpg` and refuses `/photos/Summer 2026.jpg`. The whole rule is in
        `spec/grants-v1.md`: https://github.com/agync/tendril/blob/main/spec/grants-v1.md

        `(` and `%28` do not match, so write path text one way, in the grant and in the check:
        `urllib.parse.quote(segment, safe="!'()")` on each segment, joined with `/`. Every
        Tendril binding names this form, what JavaScript's `encodeURIComponent` writes. A `*`
        or a backslash has no accepted form in a path, raw or escaped.
        The library never decodes. To open the file, call
        `urllib.parse.unquote(path, errors="strict")` on the checked text, once, after this
        check. Never parse the path as a URL.
        """
    def grant(self, caps: list[str], ttl_secs: int = 3600) -> str:
        """Grants `caps` to the peer of this accepted session and returns the grant JSON.

        The grant is saved, made the grant of this session and sent, so `authorize` allows
        `caps` when the call returns. The client keeps it and presents it on later connects
        by itself. The host loop, with the capabilities chosen by the peer id:

            session = host.accept_session()
            caps = caps_by_peer.get(session.peer_id)
            if caps and not session.authorize("notes.sync"):
                session.grant(caps, ttl_secs=86400)

        A client's `authorize` is no decision for the host: it answers from a grant that the
        other side signed. A new grant replaces the grant of this session but revokes nothing:
        the client can present the earlier one until it expires or its nonce is revoked, so
        use short lifetimes. Use `Endpoint.mint_grant` only for a grant that reaches the client
        by other means, such as a file or a QR code.

        Raises `RuntimeError` with `code` `peer_revoked`, `peer_pending`, `peer_not_found`
        (also a peer known only as a host under a custom host id: pair it as a device),
        `invalid_capability`, `invalid_timestamp` (a lifetime of 0), `frame_too_large` (over
        32 KiB of grant JSON), `storage`, `closed`, `timeout` or `io`. After `closed`,
        `timeout` or `io` the grant may be saved and not delivered: grant again on the next
        session. A dialed session raises without a `code` and mints nothing. The call can
        block for the session write limit; Ctrl-C is raised when it returns.
        """
    def rekey(self) -> None: ...
    def close(self, code: int = 1000, reason: str = "normal") -> None: ...
    @property
    def is_stream(self) -> bool:
        """`True` for a session that carries a byte stream: `send_data` then fails with the
        code `stream_session`."""
    def open_stream(
        self,
        *,
        window: int | None = None,
        max_send_window: int | None = None,
        required_cap: str | None = None,
        keepalive: float | None = None,
        timeout: float = 10.0,
    ) -> "Stream":
        """Opens the byte stream of a stream session, once. The peer must open it too.

        `window` (64 KiB to 16 MiB, 1 MiB) is how many bytes the peer may send ahead of your
        reads, `max_send_window` how many you send ahead of the peer's. With `required_cap`
        the grant of the session must allow it, now and on every 1 s check. `keepalive` is a
        PING interval in seconds (1 to 3600): `None` is the default, 60 s on an accepted
        session and none on a dialed one, and 0 turns it off. `timeout` (1 to 60 s) is how
        long this call waits.

        Raises `RuntimeError` with `code` `stream_not_negotiated`, `stream_already_open`,
        `stream_invalid_config`, `stream_open_timeout`, `stream_denied` and so on, or
        `RefusedError`.
        """

class Stream(io.RawIOBase):
    """The byte stream of a session, from `Session.open_stream`.

    As any raw file, `read` and `readinto` return what is there and `write` returns how many
    bytes it took, which can be fewer than given. Wrap it in `io.BufferedReader` or
    `io.BufferedRWPair` for the usual file calls. One thread can read while another writes,
    closes or aborts. A wait releases the GIL and Ctrl-C ends it.

    A timeout or Ctrl-C loses no byte in `read`, `readinto`, `readline` and `write`, except for
    a signal between the native return and the next bytecode, the window of every Python socket.
    A buffered wrapper drops what it had gathered in a call that one of them ends, as over a
    socket, and dropping an `io.BufferedReader` or `io.TextIOWrapper` over the stream calls
    `close()`, which can wait for the linger.

    Dropping the stream itself does not wait: it is aborted, or after `shutdown_write` it
    finishes in the background for up to 10 s. That finish needs a living `Endpoint` or
    `Session`: use `with` or `close()` to be sure. A `with` block that raises aborts the stream,
    so half a message never looks complete to the peer.

    A call that fails raises an `OSError` subclass with `code`: `PermissionError`
    (`peer_revoked`, `stream_denied`, `refused_*`), `ConnectionResetError` (`stream_reset`),
    `BrokenPipeError` (`stream_closed`), `TimeoutError` (`stream_timeout`) and so on. A
    `TimeoutError` without a `code` is the limit of `settimeout`: the stream goes on.
    """

    @property
    def peer_id(self) -> str: ...
    def readable(self) -> bool: ...
    def writable(self) -> bool: ...
    def settimeout(self, timeout: float | None) -> None:
        """Seconds that one read or write waits before `TimeoutError`; `None` waits for ever.

        Raises `ValueError` for a negative, NaN, infinite or too large value."""
    def readinto(self, buffer: Any) -> int:
        """Reads into `buffer`; 0 means that the peer ended its side."""
    def readall(self) -> bytes: ...
    def readline(self, size: int | None = -1) -> bytes: ...
    def write(self, data: Any) -> int:
        """Takes bytes of `data` into the send buffer and returns how many, at least one.

        Returning says nothing about delivery."""
    def writelines(self, lines: Any) -> None: ...
    def shutdown_write(self) -> None:
        """Ends the write side. Every accepted byte still leaves, and reading goes on."""
    def close(self, linger: float = 10.0) -> None:
        """Ends the write side, drops unread input and waits for the peer, `linger` s at most.

        `linger` is 0 to 120; any other value raises `ValueError` with `code`
        `stream_invalid_config` and leaves the stream open. Success means that the peer has read or discarded everything and has ended its side too.
        It does not prove that the peer read the bytes. After `linger` the stream is aborted and
        this raises `TimeoutError` (`stream_timeout`); a stream that failed before raises its
        cause.
        """
    def abort(self) -> None:
        """Ends the stream at once in both directions. Never blocks."""
    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        """`close()`, or `abort()` when the block raised."""

@final
class Group:
    @property
    def group_id(self) -> str: ...
    @property
    def local_endpoint(self) -> str | None: ...
    def broadcast(self, data: bytes, required_cap: str | None = None) -> str: ...
    def sync(self) -> str: ...
    def poll_event(self, timeout_ms: int = 5000) -> str | None: ...
    def authorize_peer(self, peer_id: str, cap: str) -> bool: ...
    def close(self) -> None:
        """Poll what you need before you call close: it drops the messages that you have not
        polled, and this binding does not tell you how many."""
    def __enter__(self) -> "Group": ...
    def __exit__(
        self, _exc_type: Any = None, _exc_value: Any = None, _traceback: Any = None
    ) -> None: ...

@final
class GroupV2:
    @property
    def group_id(self) -> str: ...
    @property
    def local_endpoint(self) -> str | None: ...
    def set_mesh_routes_edges(self, enabled: bool) -> None: ...
    def verified_member_pins_json(self) -> str: ...
    def sync(self) -> str: ...
    def send_to(
        self, peer_id: str, data: bytes, required_cap: str | None = None
    ) -> None: ...
    def broadcast(self, data: bytes, required_cap: str | None = None) -> str: ...
    def push_quorum_grant(self, peer_id: str, grant_json: str) -> None: ...
    def poll_event(self, timeout_ms: int = 5000) -> str | None: ...
    def authorize_peer(self, peer_id: str, cap: str) -> bool: ...
    def close(self) -> None:
        """Poll what you need before you call close: it drops the messages that you have not
        polled, and this binding does not tell you how many."""
    def __enter__(self) -> "GroupV2": ...
    def __exit__(
        self, _exc_type: Any = None, _exc_value: Any = None, _traceback: Any = None
    ) -> None: ...

@final
class Endpoint:
    def __init__(self, state_dir: str | None = None, host_id: str | None = None) -> None: ...
    def open_meeting(
        self,
        relay_url: str,
        *,
        expected_host: str | None = None,
        ttl_secs: int | None = None,
        issuer_seed: bytes | None = None,
        require_relay_admission: bool = False,
    ) -> OpenedMeeting:
        """Issues a typed meeting code and registers its mailbox on the relay.

        Returns only after the relay admitted every epoch. Blocks with the GIL released, and a
        signal such as Ctrl-C drops the call and releases the meeting it had started. Raises
        `MeetingError` (`meeting_relay_unsupported` when the relay does not accept delegated
        tickets for this issuer).
        """
    def wait_meeting(self, meeting_id: str, timeout_ms: int = 5000) -> MeetingEvent:
        """Waits for the next event of a meeting; `MeetingError` `timeout` when none arrives."""
    def close_meeting(self, meeting_id: str) -> None:
        """Releases a meeting at once. An unknown meeting is a no-op."""
    def pair_meeting(
        self,
        relay_url: str,
        code: str,
        *,
        expected_host: str | None = None,
        name: str | None = None,
        kind: str | None = None,
        allow_insecure_ws: bool = False,
        timeout_ms: int | None = None,
    ) -> PairMeetingResult:
        """Pairs with the host of a meeting code. The host is recorded `pending`; no route is
        saved. Blocks with the GIL released."""
    def group_v2_init_single(
        self,
        name: str,
        min_wire_version: int,
        endpoints: list[str] | None = None,
        ttl_secs: int = 2592000,
    ) -> str: ...
    def group_v2_remove_member(
        self,
        group_id: str,
        peer_id: str,
        ttl_secs: int = 2592000,
        supersede_signed: bool = False,
    ) -> str: ...
    def group_v2_validate_proposal(
        self, proposal_json: str, pre_signed_shares_json: str | None = None
    ) -> str: ...
    def group_v2_prepare_and_sign_manifest(
        self, proposal_json: str, pre_signed_shares_json: str | None = None
    ) -> str: ...
    def group_v2_sign_grant(self, grant_unsigned_json: str) -> str: ...
    def group_v2_sign_crl(self, crl_unsigned_json: str) -> str: ...
    def group_v2_register_pinned_genesis(
        self,
        genesis_hash_b64: str,
        checkpoint_epoch: int = 0,
        checkpoint_hash_b64: str | None = None,
    ) -> str: ...
    def group_v2_ingest_manifest(
        self,
        manifest_json: str,
        bound_group_id: str | None = None,
        paired_sender_id: str | None = None,
    ) -> str: ...
    def group_v2_ingest_epoch_batch(
        self,
        batch_json: str,
        bound_group_id: str | None = None,
        paired_sender_id: str | None = None,
    ) -> str: ...
    def group_v2_ingest_crl(self, crl_json: str) -> str: ...
    def group_v2_ingest_local_grant(
        self, grant_json: str, sender_peer_id: str, sender_kind: int
    ) -> str: ...
    def group_v2_forget(self, group_id: str) -> None: ...
    def group_v2_list_json(self) -> str: ...
    def group_v2_open(
        self,
        group_id: str,
        listen_addr: str | None = None,
        relay_listen: bool = False,
        mesh_routes_edges: bool = False,
    ) -> GroupV2: ...
    def info_json(self) -> str:
        """`device_id`, `host_id` and the public keys of this endpoint."""
    def configure_transports_json(self, transport_config_json: str) -> None:
        """Replaces the transport configuration. `session_write_timeout_ms` (1000 to 120000,
        default 30000) is how long one write on a session may wait before the session's write
        side ends; it applies to sessions connected or accepted after the call. With
        `accept_streams` `true` this host accepts stream sessions, at most `max_streams` at once
        (1 to 4096, 64) and `max_streams_per_peer` of one peer (1 to `max_streams`, 8); a
        client over a limit reads `stream_busy` and the accept raises `capacity_exceeded`. Pass
        every key you use each time: a key left out returns to its default."""
    def mint_relay_ticket(
        self,
        relay_host: str,
        role: str | None = None,
        target_pub_or_wildcard: str | None = None,
        ttl_secs: int | None = None,
    ) -> str: ...
    def serve_direct(self, listen_addr: str = "127.0.0.1:0") -> str:
        """Listens on TCP and returns the bound address, not JSON."""
    def serve_relay(self, relay_url: str, expected_host: str | None = None) -> str: ...
    def serve_relay_v2(
        self,
        relay_url: str,
        expected_host: str | None = None,
        peer_id: str | None = None,
    ) -> str: ...
    def serve_p2p(self, relay_mode: str | None = None) -> str: ...
    def serve_p2p_v2(
        self, relay_mode: str | None = None, peer_id: str | None = None
    ) -> str: ...
    def issue_code(self, kind: str = "lan") -> str:
        """A single-use typed code, not JSON."""
    def issue_pairing_uri(self, options_json: str | None = None) -> str:
        """JSON whose `uri` is the `tendril://pair` link to show as a QR code.

        Options `{"kind": "auto"|"lan"|"remote", "host_name": str, "sign_routes": bool,
        "include_exp": bool}`. `include_exp` defaults to `False` until 1.0; output includes
        `expires_at` (`int | None`).
        """
    def pair_uri(
        self,
        pairing_uri: str,
        name: str | None = None,
        kind: str | None = None,
        options_json: str | None = None,
    ) -> str: ...
    def pair_v2_uri(
        self,
        pairing_uri: str,
        name: str | None = None,
        kind: str | None = None,
        options_json: str | None = None,
    ) -> str: ...
    def pair_initiate(
        self,
        endpoint: str,
        code: str,
        relay_host: str | None = None,
        name: str = "py-device",
        kind: str = "python",
    ) -> str: ...
    def pair_accept(self, timeout_ms: int = 5000) -> str:
        """JSON with the `device_id` and `sas` of the next device that pairs.

        One long call: it keeps waiting through a wrong code, a hang-up or a rate limit until a
        pairing succeeds or `timeout_ms` passes. With several calls at once, any of them may take
        the result. After a `PairingError` with code `storage` the pairing may exist, so read
        `peers`; a code whose claim could not be stored is spent.
        """
    def pair_v2_initiate(
        self,
        endpoint: str,
        code: str,
        relay_host: str | None = None,
        name: str | None = None,
        kind: str | None = None,
        pinned_host_json: str | None = None,
    ) -> str: ...
    def pair_v2_accept(self, timeout_ms: int = 5000) -> str:
        """`pair_accept` for Wire v2."""
    def confirm_peer(self, peer_id: str, sas: str | None = None) -> None: ...
    def mint_grant(self, peer_id: str, caps: list[str], ttl_secs: int = 3600) -> str:
        """A signed grant. It stays on this host until the application delivers it.

        For a grant handed over by other means: a file, a QR code, or a client that is not
        connected. The client passes it as `grant_json`. On an accepted session use
        `Session.grant`, which sends it and lets the client keep it.
        """
    def revoke_peer(self, peer_id: str, notify: bool | None = None) -> list[AlsoRevoked]:
        """Revokes the peer and returns what else that revoked.

        One row for every other peer and trust anchor that was usable before the call and shares
        a key with `peer_id`; empty when there is none. `name` is chosen by the peer: untrusted
        display text.
        """
    def set_refusal_policy(
        self, pending: bool | None = None, revoked_notice_ttl_secs: int | None = None
    ) -> None: ...
    def clear_refusal_notice(self, peer_id: str) -> None: ...
    def peers(self) -> str:
        """JSON array of the roster, ordered by `peer_id`.

        Each row holds `peer_id`, `device_id`, `name`, `kind`, `direction` (`host` when
        `kind == "host"`, `device` otherwise; reflects stored `kind`, not an authenticated
        host-pin check), `state` (`pending`, `active` or `revoked`), `fingerprint`,
        `min_wire_version`, `has_routes`, `unlinked_key_hint` and `shared_signing_key_peers`.
        `name` and `kind` are chosen by the peer: treat them as untrusted display text.
        `shared_signing_key_peers` lists other non-manifest-pinned `peer_id`s (sorted) sharing the
        same signing key with a different static key, and `unlinked_key_hint` is `true` when that
        list is non-empty: a hint, not proof that they are one device (revoking one still revokes
        the other). A host paired without a pinned key is listed by `pending_hosts`, not here,
        until `confirm_peer`.
        """
    def pending_hosts(self) -> str: ...
    def remove_pending_host(self, host_id: str) -> None: ...
    def forget_host(self, host_id: str, force: bool = False) -> None: ...
    def revoke_pending_host(self, device_id: str) -> None: ...
    def add_trust_anchor(self, anchor_id: str, signing_pub: bytes) -> None: ...
    def revoke_trust_anchor(self, anchor_id: str) -> None: ...
    def mint_enrollment_token(
        self, target_host_id: str, subject: str | None = None, ttl_secs: int = 900
    ) -> str: ...
    def enroll_initiate(
        self,
        endpoint: str,
        host_id: str,
        host_static_pub: bytes,
        host_signing_pub: bytes,
        token_json: str,
        relay_host: str | None = None,
        host_rotation_seq: int = 0,
        name: str = "py-machine",
        kind: str = "machine",
    ) -> str: ...
    def set_peer_routes(self, peer_id: str, routes_json: str) -> str: ...
    def peer_routes(self, peer_id: str) -> str: ...
    def clear_peer_routes(self, peer_id: str, source: str | None = None) -> None: ...
    def apply_route_uri(
        self, pairing_uri: str, options_json: str | None = None
    ) -> str: ...
    def refresh_routes(self, snapshot_json: str | None = None) -> str: ...
    def set_external_path_monitor(self, active: bool) -> None: ...
    def connect(
        self,
        endpoint: str | None,
        target_host_id: str,
        grant_json: str | None = None,
        relay_host: str | None = None,
        *,
        skip_held_grant: bool = False,
        stream: bool = False,
    ) -> Session:
        """Opens a session. `endpoint` `None` uses the stored routes of the host.

        Without `grant_json` the grant that the host delivered earlier is presented, if it is
        still usable: it is kept in the state directory, or in memory without one.
        `skip_held_grant` leaves it out of this connect and keeps it stored. Set it when a 0.5
        host ends every session over that grant (the connect succeeds and the session then ends
        before any event), for example because it revoked the grant.

        `stream` asks for a byte stream in place of messages (`Session.open_stream`). A host
        that does not accept streams fails the connect with the code `stream_unsupported`.
        """
    def connect_v2(
        self,
        endpoint: str | None,
        target_host_id: str,
        grant_json: str | None = None,
        relay_host: str | None = None,
        *,
        skip_held_grant: bool = False,
        stream: bool = False,
    ) -> Session:
        """`connect` over Wire v2."""
    def connect_with_options(
        self,
        target_host_id: str,
        options_json: str,
        *,
        skip_held_grant: bool = False,
        stream: bool = False,
    ) -> Session:
        """`connect` with every option in one JSON object. The keys `skip_held_grant` and
        `stream` in it are the same as the keywords."""
    def await_host_confirmation(
        self,
        target_host_id: str,
        timeout_ms: int,
        options_json: str | None = None,
        *,
        skip_held_grant: bool = False,
        stream: bool = False,
    ) -> Session:
        """Wait up to `timeout_ms` for host confirmation (`refused_pending`) on Wire v2.

        `options_json` defaults `wire` to `2`; `wire != 2` or `timeout_ms == 0` raises
        `ValueError`. Retries `refused_pending`, uncommitted wakeable misses, and
        `host_key_unverified` within the `11 s` decoy window; exits promptly on close,
        non-pending refusals, security/local errors, or deadline.
        """
    def accept_session(self, timeout_ms: int = 5000) -> Session:
        """The next peer whose handshake finishes.

        Peers are answered side by side, so one that stalls delays nobody else. A session that no
        call takes within 10 s is dropped.
        """
    def accept_v2(self, timeout_ms: int = 5000) -> Session: ...
    def issue_share_uri(self, options_json: str) -> str:
        """Creates a revocable `tendril://share` link and returns JSON with `share_id`, `uri`,
        `uri_len`, `qr_version_m`, `route_seq`, `expires_at`, `audience`, `caps` and `dropped`."""
    def list_shares(self) -> str:
        """JSON array of live share summaries without `sk` or `transport_seed`."""
    def withdraw_share(self, share_id: str) -> None:
        """Withdraws `share_id` immediately and cuts open guest sessions."""
    def kick_share_device(self, share_id: str, device_id: str) -> None:
        """Marks `device_id` as kicked on a `claim` share without revoking any paired entry."""
    def connect_share(
        self, share_uri: str, options_json: str | None = None
    ) -> Session:
        """Connects to a revocable `tendril://share` URI without mutating the caller roster."""
    def close(self) -> None: ...
    def group_create(
        self, name: str, min_wire_version: int, endpoints: list[str] | None = None
    ) -> str: ...
    def group_add_member(
        self,
        group_id: str,
        peer_id: str,
        caps: list[str] | None = None,
        endpoints: list[str] | None = None,
    ) -> str: ...
    def group_remove_member(self, group_id: str, peer_id: str) -> str: ...
    def group_ingest_manifest(
        self, manifest_json: str, sender_peer_id: str
    ) -> str: ...
    def group_open(
        self,
        group_id: str,
        listen_addr: str | None = None,
        relay_listen: bool = False,
    ) -> Group: ...

def meeting_mailbox_pub(code: str, relay_host: str, epoch: int) -> bytes:
    """The mailbox public key of `epoch` for a typed code and a bare relay host.

    A diagnostic and vector helper: it returns the public key only, and runs one 19 MiB
    Argon2id with the GIL released.
    """

def meeting_mailbox_pub_for_url(code: str, relay_url: str, epoch: int) -> bytes:
    """`meeting_mailbox_pub` for a `ws://` or `wss://` relay URL: the salt host is the URL host."""

def verify_route_set(payload: bytes, signing_pub: bytes) -> str:
    """Decodes a `0x0C ROUTE_SET` payload and verifies its hybrid signature.

    Returns JSON `{"seq", "issued_at", "routes"}` only when the structure and the signature
    against the 1984-byte `signing_pub` are both valid. Raises `ValueError` with the message
    `signing key invalid`, `route set decode failed` or `route set signature invalid`.
    There is no unverified decode.
    """

def verify_wake_tag(wake_secret: bytes, wake_tag_b64: str, now_unix_secs: int) -> bool:
    """Verifies an epoch-blinded wake tag over the +-1 hour window against a 32-byte secret."""

def parse_share_uri(uri: str) -> str:
    """Parses a `tendril://share` URI (raw or fragment-wrapped) and returns redacted JSON
    omitting `sk`."""

def device_id(static_pub: bytes) -> str: ...
def fingerprint_host(static_pub: bytes) -> str: ...
def fingerprint_device(static_pub: bytes) -> str: ...
def pairing_sas(handshake_hash: bytes) -> str: ...
def compute_code_mac(code: str, handshake_hash: bytes) -> bytes: ...
def verify_rotation_chain_json(
    pinned_signing_b64: str,
    pinned_static_b64: str,
    pinned_seq: int,
    chain_json: str,
    cur_static_b64: str,
    cur_signing_b64: str,
) -> int: ...
def verify_grant_json(
    grant_json: str,
    issuer_keys_json: str,
    expected_subject: str,
    expected_root_issuer: str,
    requested_cap: str,
    now_unix_secs: int,
    crl_json: str | None = None,
) -> bool: ...
def group_v2_derive_genesis(genesis_anchor_json: str) -> str: ...
def group_v2_assemble_manifest(proposal_json: str, shares_json: str) -> str: ...
def group_v2_assemble_grant(grant_unsigned_json: str, shares_json: str) -> str: ...
def group_v2_assemble_crl(crl_unsigned_json: str, shares_json: str) -> str: ...
