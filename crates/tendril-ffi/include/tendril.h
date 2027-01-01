/* Manually maintained C ABI header kept in lockstep with crates/tendril-ffi/src/lib.rs. */
#ifndef TENDRIL_H
#define TENDRIL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TENDRIL_KEY_LEN 32
#define TENDRIL_SIGNING_PUB_LEN 1984
#define TENDRIL_SIGNING_HASH_LEN 32
#define TENDRIL_MLDSA65_PUB_LEN 1952
#define TENDRIL_MLDSA65_SIG_LEN 3309

typedef struct TendrilEndpoint TendrilEndpoint;
typedef struct TendrilSession TendrilSession;
typedef struct TendrilStream TendrilStream;
typedef struct TendrilGroup TendrilGroup;
typedef struct TendrilGroupV2 TendrilGroupV2;

enum TendrilResult {
    TENDRIL_OK = 0,
    TENDRIL_WOULD_BLOCK = 1,
    TENDRIL_EOF = 2,
    TENDRIL_ERR_INVALID_ARG = -1,
    TENDRIL_ERR_NOT_FOUND = -2,
    TENDRIL_ERR_CLOSED = -5,
    TENDRIL_ERR_PROTOCOL = -6,
    TENDRIL_ERR_INTERNAL = -7,
    /* The peer authenticated a refusal: its host revoked or has not confirmed this device.
     * tendril_last_error_code holds refused_revoked, refused_pending or refused. Also a byte
     * stream that lacks a capability, here or at the peer: stream_denied. */
    TENDRIL_ERR_REFUSED = -8
};

/* Close codes a host sends to refuse a known peer (closed event "code"). */
#define TENDRIL_CLOSE_PEER_REVOKED 4001
#define TENDRIL_CLOSE_PEER_PENDING 4004

/* Copies the last thread-local error message into buf (NUL-terminated). Returns bytes needed. */
int32_t tendril_last_error(char *buf, size_t cap);

/* Copies the stable machine code of the last error on this thread into buf, "" when untyped
 * (refused_revoked, refused_pending, refused, host_key_unverified, ...). Same contract as
 * tendril_last_error: no allocation, NUL-terminated, returns bytes needed, never changes the
 * stored error. Read both on the thread of the failing call, before its next FFI call. */
int32_t tendril_last_error_code(char *buf, size_t cap);

/* Frees a NUL-terminated UTF-8 string allocated by tendril-ffi. */
void tendril_string_free(char *ptr);

/* Vector and pure-core helpers delegating to tendril-core. */
int32_t tendril_device_id(const uint8_t *static_pub_32, char **out_str);
int32_t tendril_fingerprint_host(const uint8_t *static_pub_32, char **out_str);
int32_t tendril_fingerprint_device(const uint8_t *static_pub_32, char **out_str);
int32_t tendril_pairing_sas(const uint8_t *handshake_hash_32, char **out_str);
int32_t tendril_compute_code_mac(
    const char *code,
    const uint8_t *handshake_hash_32,
    uint8_t *out_mac_32
);
int32_t tendril_verify_rotation_chain_json(
    const char *pinned_signing_b64,
    const char *pinned_static_b64,
    uint64_t pinned_seq,
    const char *chain_json,
    const char *cur_static_b64,
    const char *cur_signing_b64,
    uint64_t *out_final_seq
);
int32_t tendril_verify_grant_json(
    const char *grant_json,
    const char *issuer_keys_json,
    const char *expected_subject,
    const char *expected_root_issuer,
    const char *requested_cap,
    uint64_t now_unix,
    const char *crl_json_opt,
    uint8_t *out_allowed
);
int32_t tendril_verify_wake_tag(
    const uint8_t *wake_secret_32,
    const char *wake_tag_b64,
    uint64_t now_unix_secs,
    uint8_t *out_matched
);

/* Endpoint lifecycle and operations. */
TendrilEndpoint *tendril_endpoint_new(const char *state_dir, const char *host_id);
TendrilEndpoint *tendril_endpoint_new_from_state(
    const char *identity_json_opt,
    const char *roster_json_opt,
    const char *host_id_opt
);

/*
 * External ML-DSA-65 signing custody descriptor.
 * - `public_key` (`public_key_len == TENDRIL_MLDSA65_PUB_LEN`) is copied synchronously before
 *   `tendril_endpoint_new_sealed_with_options` returns.
 * - `sign` and `drop_ctx` may be called concurrently from arbitrary worker threads and must not
 *   unwind across the C ABI.
 * - Ownership of `ctx` transfers on entry to `tendril_endpoint_new_sealed_with_options`, and
 *   `drop_ctx(ctx)` executes once iff both `drop_ctx != NULL` and `ctx != NULL` (on failure return
 *   or final internal `Arc` drop).
 */
typedef struct TendrilMlDsa65Signer {
    void *ctx;
    const uint8_t *public_key;
    size_t public_key_len;
    int32_t (*sign)(
        void *ctx,
        const uint8_t *msg,
        size_t msg_len,
        const uint8_t *mldsa_ctx,
        size_t mldsa_ctx_len,
        uint8_t *out_sig,
        size_t out_sig_len
    );
    void (*drop_ctx)(void *ctx);
} TendrilMlDsa65Signer;

/* Like tendril_endpoint_new_from_state, but the runtime persists roster and group state itself in
 * state_dir (rt-roster.sealed, rt-groups.sealed), sealed under a key derived from the identity.
 * Group secrets never cross this boundary. Without identity_json_opt an identity is generated and
 * no runtime state is written: save it, then reopen with it. roster_json_opt needs
 * identity_json_opt and is parsed and written only for a directory with no runtime state (ignored
 * otherwise). Callers that generate and save an identity must serialize that per state_dir across
 * threads and processes (the bindings hold an exclusive lock on state_dir/.identity.lock). NULL
 * (last error set) when state_dir is NULL or empty or the state cannot be opened. */
TendrilEndpoint *tendril_endpoint_new_sealed(const char *state_dir, const char *identity_json_opt,
                                             const char *roster_json_opt, const char *host_id_opt);
/* Like tendril_endpoint_new_sealed with optional JSON runtime/role options and external ML-DSA-65
 * signer custody. options_json_opt may be NULL or {"runtime_profile": "default"|"extension",
 * "client_only": bool, "power_profile": "standard"|"low_power"}. When mldsa_signer_opt is
 * non-NULL, ownership of mldsa_signer_opt->ctx transfers immediately on entry so drop_ctx(ctx)
 * (if both drop_ctx and ctx are non-NULL) runs once on any failure (NULL return) or when the
 * endpoint and all internal handles drop. An open session, byte stream or group keeps the signer:
 * free them too before you expect drop_ctx. A TendrilStream keeps its session, the runtime and the
 * identity alive, also after tendril_session_free and tendril_endpoint_free. */
TendrilEndpoint *tendril_endpoint_new_sealed_with_options(
    const char *state_dir,
    const char *identity_json_opt,
    const char *roster_json_opt,
    const char *host_id_opt,
    const char *options_json_opt,
    const TendrilMlDsa65Signer *mldsa_signer_opt
);
int32_t tendril_endpoint_close(TendrilEndpoint *ep);
/* Frees ep after closing its inbound router, stopping hosting and the route announcer, and
 * shutting down the group hub. Any already-opened sessions remain valid independently.
 * No other call on ep may be running or start. tendril_endpoint_close ends the calls that wait
 * for a peer (tendril_session_accept[_v2], tendril_endpoint_pair[_v2]_accept and
 * tendril_endpoint_meeting_wait) and drops the handshakes of the accept calls; it does not cut
 * short a call that dials. Close, wait until every call has returned, then free. */
void tendril_endpoint_free(TendrilEndpoint *ep);

int32_t tendril_endpoint_export_identity_json(const TendrilEndpoint *ep, char **out_json);
int32_t tendril_endpoint_export_roster_json(const TendrilEndpoint *ep, char **out_json);
int32_t tendril_endpoint_info_json(const TendrilEndpoint *ep, char **out_json);
int32_t tendril_endpoint_serve_direct(TendrilEndpoint *ep, const char *listen_addr, char **out_endpoint);
int32_t tendril_endpoint_serve_relay(
    TendrilEndpoint *ep,
    const char *relay_url,
    const char *expected_host,
    char **out_endpoint
);
int32_t tendril_endpoint_serve_p2p(
    TendrilEndpoint *ep,
    const char *relay_mode_opt,
    char **out_endpoint
);
int32_t tendril_endpoint_serve_p2p_v2(
    TendrilEndpoint *ep,
    const char *relay_mode_opt,
    const char *peer_id_opt,
    char **out_endpoint
);
int32_t tendril_endpoint_issue_code(TendrilEndpoint *ep, const char *kind, char **out_code);

/* A pairing that the code check, the protocol or the roster refuses sets a stable
 * tendril_last_error_code. Other failures, such as a bad argument or a timeout, may leave it
 * empty. A malformed typed code is refused before any dial (TENDRIL_ERR_INVALID_ARG,
 * pairing_code_invalid). A code the host refuses as wrong, expired, used or burned is
 * pairing_auth_failed. After a pairing call fails with TENDRIL_ERR_INTERNAL the pairing may
 * exist: read tendril_endpoint_peers. */
int32_t tendril_endpoint_pair_initiate(
    TendrilEndpoint *ep,
    const char *endpoint,
    const char *relay_host,
    const char *code,
    const char *name,
    const char *kind,
    char **out_json
);
/* Waits up to timeout_ms for a pairing to succeed. An attempt the peer spoils (wrong code, bad
 * frame, hang-up, handshake timeout, rate limit) does not end the call, and an accepted claim is
 * returned even if the reply to the peer cannot be sent. Use one long call: with several at once,
 * any of them may take the result. Peers are answered side by side; a pairing that finishes after
 * the call returned is the result of the next one. A claim that is being checked when
 * tendril_endpoint_close is called is still decided, possibly after the close has returned. Its
 * pairing is then stored and not returned: read tendril_endpoint_peers.
 * Returns TENDRIL_WOULD_BLOCK when the time is used up, and
 * TENDRIL_ERR_INTERNAL ("storage") at once when state cannot be stored. Wire v1 only: it fails
 * with pairing_code_burned once failed guesses left no live code and m2m enrollment is off;
 * if that happened between two calls, the next one says so. */
int32_t tendril_endpoint_pair_accept(
    TendrilEndpoint *ep,
    uint64_t timeout_ms,
    char **out_json
);

/* Promotes a pending peer. A wrong SAS is pairing_sas_mismatch and a missing one
 * pairing_sas_required. Confirming an active peer again succeeds without a SAS or with the
 * pairing SAS. */
int32_t tendril_endpoint_confirm_peer(TendrilEndpoint *ep, const char *peer_id, const char *sas);
int32_t tendril_endpoint_mint_grant(
    TendrilEndpoint *ep,
    const char *peer_id,
    const char *caps_json,
    uint64_t ttl_secs,
    char **out_grant_json
);
/* Revokes peer_id; records a refusal notice under the endpoint refusal policy. */
int32_t tendril_endpoint_revoke_peer(TendrilEndpoint *ep, const char *peer_id);
/* options_json: NULL or {"notify": bool}. NULL and an absent notify follow the policy;
 * {"notify": false} revokes silently. TENDRIL_ERR_NOT_FOUND for an unknown peer. */
int32_t tendril_endpoint_revoke_peer_with_options(
    TendrilEndpoint *ep,
    const char *peer_id,
    const char *options_json
);
/* As tendril_endpoint_revoke_peer_with_options, and tells what else that revoked. A revoke reaches
 * every entry and trust anchor with the same signing or static key. out_json: array, empty if
 * none, of {"id", "name", "kind", "reason"}; kind is "peer" or "trust_anchor", reason is
 * "same_static_key" (another entry of the same device) or "same_signing_key". name is chosen by
 * the peer: untrusted display text. NULL after a failure; free with tendril_string_free. */
int32_t tendril_endpoint_revoke_peer_listing(
    TendrilEndpoint *ep,
    const char *peer_id,
    const char *options_json,
    char **out_json
);
/* policy_json: {"pending": bool, "revoked_notice_ttl_secs": u64}, absent fields default to
 * (true, 30 days); 0 records no notice. Persisted with the roster. */
int32_t tendril_endpoint_set_refusal_policy_json(TendrilEndpoint *ep, const char *policy_json);
/* Drops the refusal notice of peer_id, which stays revoked. TENDRIL_ERR_NOT_FOUND if unknown. */
int32_t tendril_endpoint_clear_refusal_notice(TendrilEndpoint *ep, const char *peer_id);
/* The roster's peers. out_json: array ordered by peer_id (the key to connect, confirm or
 * revoke) of {"peer_id", "device_id", "name", "kind", "direction", "state", "fingerprint",
 * "min_wire_version", "has_routes", "unlinked_key_hint", "shared_signing_key_peers"}; direction
 * is "host" when kind is "host" and "device" otherwise (reflects stored kind, not an
 * authenticated host-pin check), state is "pending", "active" or "revoked". name and kind are
 * chosen by the peer: untrusted display text. shared_signing_key_peers lists other
 * non-manifest-pinned peer_ids (sorted) pinning the same signing key with a different static
 * key, and unlinked_key_hint is true when that list is non-empty: a hint, not proof that they
 * are one device (revoking one still revokes the other). Unconfirmed host claims are listed by
 * tendril_endpoint_pending_hosts. Free out_json with tendril_string_free. */
int32_t tendril_endpoint_peers(TendrilEndpoint *ep, char **out_json);
/* Unconfirmed host claims left by unpinned pairing. out_json: array, oldest first, of
 * {"host_id", "device_id", "name", "static_pub", "signing_pub_hash", "rotation_seq",
 * "min_wire_version", "pairing_sas"}; host_id is the unauthenticated label a claim names and
 * device_id the id derived from its static key in the handshake. Free out_json with
 * tendril_string_free. */
int32_t tendril_endpoint_pending_hosts(TendrilEndpoint *ep, char **out_json);
/* Drops every claim naming host_id and revokes nothing. TENDRIL_ERR_NOT_FOUND when none. */
int32_t tendril_endpoint_remove_pending_host(TendrilEndpoint *ep, const char *host_id);
/* Drops an initiator-side host pin, its secrets, routes, held grants, and pending claims.
 * options_json: NULL or {"force": bool} (default false). Refuses host-side peer entries even with
 * force=true (TENDRIL_ERR_PROTOCOL, protocol_violation). Refuses hosts revoked by a rotation fork
 * unless force=true (TENDRIL_ERR_PROTOCOL, rotation_fork_detected). TENDRIL_ERR_NOT_FOUND if
 * unknown. */
int32_t tendril_endpoint_forget_host(
    TendrilEndpoint *ep,
    const char *host_id,
    const char *options_json
);
/* Revokes the keys of the claims whose device_id matches, never a claimed host_id.
 * TENDRIL_ERR_NOT_FOUND when no claim has that device_id. */
int32_t tendril_endpoint_revoke_pending_host(TendrilEndpoint *ep, const char *device_id);

int32_t tendril_endpoint_add_trust_anchor(
    TendrilEndpoint *ep,
    const char *anchor_id,
    const uint8_t *signing_pub,
    size_t signing_pub_len
);
int32_t tendril_endpoint_revoke_trust_anchor(TendrilEndpoint *ep, const char *anchor_id);
int32_t tendril_endpoint_mint_enrollment_token(
    TendrilEndpoint *ep,
    const char *target_host_id,
    const char *subject_opt,
    uint64_t ttl_secs,
    char **out_token_json
);
/* Enrols under the endpoint's route_policy. out_json gains routes_persisted, route_warnings and
 * routes_reason: routes_reason is null with a state directory and "no_state_dir" on a memory-only
 * endpoint, which requests and stores no route. The default all_signed asks the host for its route
 * set; a host that predates route sets rejects that as a protocol error before it spends the
 * token, so configure route_policy "committed_only" or "none" to enrol against it. */
int32_t tendril_endpoint_enroll_initiate(
    TendrilEndpoint *ep,
    const char *endpoint,
    const char *relay_host_opt,
    const char *host_id,
    const uint8_t *host_static_pub_32,
    const uint8_t *host_signing_pin,
    size_t host_signing_pin_len,
    uint64_t host_rotation_seq,
    const char *token_json,
    const char *name,
    const char *kind,
    char **out_json
);

/*
 * Pairing URIs and routes. Every out_json string is freed with tendril_string_free.
 *
 * tendril_endpoint_configure_transports_json accepts power_profile ("standard" or "low_power"),
 * p2p_port_mapping (bool; default true on non-mobile standard listeners, false on low_power or
 * iOS/Android listeners, and false on all dialers; false keeps a P2P endpoint from probing the
 * router for a UPnP, NAT-PMP or PCP mapping), p2p_ephemeral (bool; when true keeps Day-1
 * tendril_endpoint_serve_p2p on an ephemeral EndpointId with Pkarr disabled unless p2p_pkarr opts
 * in), and p2p_bind_addrs (array of at most one IPv4 and one IPv6 "host:port" such as "0.0.0.0:0"
 * and "[::]:0"; default every interface; an invalid entry is an error naming p2p_bind_addrs).
 * p2p_relay_mode accepts "n0" as an alias of "default".
 *
 * tendril_endpoint_configure_transports_json also accepts wake_* keys (wake_url, wake_adapter,
 * wake_secret_b64, wake_auth_token, wake_pre_wake, wake_retry_delay_ms, wake_retry_max_delay_ms,
 * wake_max_attempts, wake_timeout_ms, wake_coalesce_secs, wake_apns_mode, wake_apns_topic,
 * wake_apns_loc_key, wake_apns_team_id, wake_apns_key_id, wake_apns_p8_pem,
 * wake_apns_client_cert_pem, wake_apns_client_key_pem), advertised_endpoints (array of strings),
 * relay_auth_origins (array of "scheme://host[:port]"; relay admission material is attached only
 * to these origins or to the explicit endpoint of a call), advertise ("auto", default, or
 * "explicit"), route_policy ("all_signed", default, "committed_only" or "none") and sign_routes
 * (default true).
 *
 * session_write_timeout_ms (1000..=120000, default 30000, refused outside) limits one write on a
 * session opened after the call. A write that exceeds it ends the write side of that session.
 * Group pools keep their own 1 s write limit, on purpose: this key does not change it. Each call
 * replaces the whole configuration, so a later call without the key sets the limit back to 30000.
 * The merging helpers of the Go, Kotlin and Swift bindings, such as ConfigureRoutes, keep it.
 *
 * accept_streams (bool, default false) lets tendril_session_accept and tendril_session_accept_v2
 * accept byte stream sessions from the clients that ask for one; the others still get message
 * sessions. A host with this on cannot serve 0.1.0 clients. max_streams (1..=4096, default 64) and
 * max_streams_per_peer (1..=max_streams, default 8 or max_streams if that is lower) limit the
 * accepted stream sessions that are open at once; a value outside is refused. Over a limit the
 * client gets stream_busy, and the accept returns NULL with an empty tendril_last_error_code: the
 * endpoint is fine, so go on with the next accept. All three count from the next accept on, and
 * open streams stay. Each call replaces them, so a later call without accept_streams turns it off
 * again.
 */
/* options_json_opt: NULL or {"kind": "auto"|"lan"|"remote", "host_name": str,
 * "sign_routes": bool, "include_exp": bool}. include_exp defaults to false until 1.0.
 * out_json: {"uri", "code_kind", "dropped", "uri_len", "qr_version_m", "route_seq", "expires_at"}.
 * Returns TENDRIL_ERR_CLOSED after tendril_endpoint_close. */
int32_t tendril_endpoint_issue_pairing_uri(
    TendrilEndpoint *ep,
    const char *options_json_opt,
    char **out_json
);
/* options_json_opt: NULL or {"route_policy", "save_route", "endpoint", "code"}; an empty "code"
 * is rejected before any dial.
 * out_json: {"device_id", "host_id", "sas", "status", "host_confirmed", "provider", "endpoint",
 * "committed", "route_check", "routes_persisted", "routes_reason", "skipped"}. "routes_reason" is
 * null, or "unsigned_uri", "route_key_rotated" or "stale_route_seq" when no routes were written. */
int32_t tendril_endpoint_pair_uri(
    TendrilEndpoint *ep,
    const char *pairing_uri,
    const char *name_opt,
    const char *device_kind_opt,
    const char *options_json_opt,
    char **out_json
);
int32_t tendril_endpoint_pair_v2_uri(
    TendrilEndpoint *ep,
    const char *pairing_uri,
    const char *name_opt,
    const char *device_kind_opt,
    const char *options_json_opt,
    char **out_json
);
/* routes_json: JSON array of endpoint strings replacing the operator routes. Returns 0,
 * TENDRIL_ERR_INVALID_ARG for a bad list (nothing is written), TENDRIL_ERR_NOT_FOUND for an
 * unknown peer, or TENDRIL_ERR_PROTOCOL for a pending or revoked one. */
int32_t tendril_endpoint_set_peer_routes(
    TendrilEndpoint *ep,
    const char *peer_id,
    const char *routes_json
);
/* out_json: {"routes": [{"hint", "source"}], "route_meta": {"seq", "issued_at", "origin"} | null,
 * "last_route_set": {"outcome", "seq"} | null}. */
int32_t tendril_endpoint_peer_routes(TendrilEndpoint *ep, const char *peer_id, char **out_json);
/* source_opt: NULL or "operator", "signed", "committed", "all". */
int32_t tendril_endpoint_clear_peer_routes(
    TendrilEndpoint *ep,
    const char *peer_id,
    const char *source_opt
);
/* Offline application of a fresh signed pairing URI. options_json_opt: NULL or
 * {"replace_routes", "route_policy"}. out_json: {"peer_id", "applied", "reason", "route_seq"}. */
int32_t tendril_endpoint_apply_route_uri(
    TendrilEndpoint *ep,
    const char *pairing_uri,
    const char *options_json_opt,
    char **out_json
);
/* Host re-scan. snapshot_json_opt: NULL or the complete network snapshot
 * {"networks": [{"id", "iface", "if_index", "transports", "addrs"}]}. out_json may be NULL;
 * otherwise {"route_seq", "changed"}. Returns TENDRIL_ERR_CLOSED after tendril_endpoint_close. */
int32_t tendril_endpoint_refresh_routes(
    TendrilEndpoint *ep,
    const char *snapshot_json_opt,
    char **out_json
);
/* Notifies the announcer that an OS-driven path monitor (NWPathMonitor or Android ConnectivityManager)
 * owns interface change notifications, suppressing redundant periodic route polling when active != 0. */
int32_t tendril_endpoint_set_external_path_monitor(TendrilEndpoint *ep, int32_t active);

/* Session lifecycle and polled queue API (independent of TendrilEndpoint lifetime once opened).
 * A NULL or "" endpoint connects over the peer's stored routes. */
TendrilSession *tendril_session_connect(
    TendrilEndpoint *ep,
    const char *endpoint,
    const char *relay_host,
    const char *target_host_id,
    const char *grant_json
);
/* Returns the next peer whose handshake finishes. Peers are answered side by side, so one that
 * stalls delays nobody else. A handshake begun within timeout_ms may finish after it, and one still
 * running when the call returns goes on for the next call. A session that no call takes within 10 s
 * is dropped. NULL is a failed handshake, a timeout or a closed endpoint. The same holds for
 * tendril_session_accept_v2. */
TendrilSession *tendril_session_accept(TendrilEndpoint *ep, uint64_t timeout_ms);
/* options_json: NULL or {"wire": 1|2, "grant": obj, "skip_held_grant": bool, "endpoint": str,
 * "relay_host": str, "recovery_uri": str, "replace_routes": bool, "route_policy": str,
 * "idle_timeout_ms": u64, "stream": bool}.
 * "stream": true asks for a session with one byte stream and no messages
 * (tendril_session_open_stream). A host without accept_streams makes the connect fail with
 * stream_unsupported.
 * Without "grant" the grant kept from the host (tendril_session_grant) is presented. With
 * "skip_held_grant": true it is left out and stays stored: use it when a 0.5 host drops every
 * session right after the connect. A "grant" given beside it is presented.
 * "relay_host" is the expected relay host of an explicit "endpoint" (the Iroh relay mode for
 * iroh://), as in tendril_session_connect. */
TendrilSession *tendril_session_connect_with_options(
    TendrilEndpoint *ep,
    const char *target_host_id,
    const char *options_json
);
/* Waits up to timeout_ms for host confirmation (refused_pending) on Wire v2. options_json is
 * NULL or as in tendril_session_connect_with_options (wire defaults to 2; wire != 2 and
 * timeout_ms == 0 return NULL and set tendril_last_error). Exits promptly on
 * tendril_endpoint_close, any non-pending refusal, or host_key_unverified outside the 11 s decoy
 * window. */
TendrilSession *tendril_session_await_host_confirmation(
    TendrilEndpoint *ep,
    const char *target_host_id,
    uint64_t timeout_ms,
    const char *options_json
);
int32_t tendril_session_shutdown(TendrilSession *sess);
int32_t tendril_session_export_roster_json(const TendrilSession *sess, char **out_json);
int32_t tendril_session_peer_id(const TendrilSession *sess, char **out_peer_id);
/* No other call on sess may be running or start. tendril_session_shutdown ends a waiting
 * tendril_session_poll_event. Wait until every call has returned, then free. */
void tendril_session_free(TendrilSession *sess);

int32_t tendril_session_send_data(TendrilSession *sess, const uint8_t *data, size_t len);
int32_t tendril_session_poll_event(
    TendrilSession *sess,
    uint64_t timeout_ms,
    char **out_event_json
);
/* Host side only: mints a grant of caps_json (a JSON array of strings, as
 * tendril_endpoint_mint_grant) for the peer of an accepted session, makes it the session's grant
 * and sends it. tendril_session_authorize allows it when this returns. The client gets a
 * grant_updated event, keeps the grant and presents it on later connects.
 *
 * The grant replaces the session's earlier one as a whole. Replacing is not revoking: a client can
 * present the earlier grant again until it expires, its nonce is revoked (tendril revoke-token) or
 * the peer is revoked. Before you revoke a nonce, stop granting those capabilities to that peer:
 * a host that grants on connect hands them out again.
 *
 * When the grant expires or is revoked, the session stays open, tendril_session_authorize denies
 * and one {"event":"grant_rejected","reason":code} event reports it. Grant again to restore access.
 * The event comes with the next REKEY or revocation list, not at the expiry: call
 * tendril_session_authorize before each use, and renew before not_after.
 *
 * It can block for the session write limit (30 s by default, "session_write_timeout_ms").
 * Another thread may call tendril_session_close or tendril_session_shutdown meanwhile, which ends
 * the wait. Free out_grant_json with tendril_string_free; it is NULL after a failure.
 *
 * A client that ends its session with tendril_session_close stores a grant that still waits for
 * its turn. tendril_endpoint_free and then tendril_session_free without a close can lose it.
 *
 * Failures, with the code of tendril_last_error_code:
 *   TENDRIL_ERR_INVALID_ARG  ""                    a dialed session (nothing is minted), bad JSON
 *   TENDRIL_ERR_INVALID_ARG  invalid_capability, invalid_timestamp (a lifetime of 0)
 *   TENDRIL_ERR_INVALID_ARG  frame_too_large       more than 32 KiB of grant JSON
 *   TENDRIL_ERR_NOT_FOUND    peer_not_found        not on the roster, or known only as a host
 *                                                  under a custom host id: pair it as a device
 *   TENDRIL_ERR_PROTOCOL     peer_pending, peer_revoked
 *   TENDRIL_ERR_PROTOCOL     closed or session_closed: the session has ended or is closing
 *   TENDRIL_ERR_INTERNAL     storage: the grant was not saved and not sent
 *   TENDRIL_ERR_PROTOCOL     timeout, io           the write failed: saved, not delivered
 * Nothing is minted for the INVALID_ARG, NOT_FOUND, peer_pending and peer_revoked rows. A write
 * that fails ends the session. closed can also mean saved and not delivered. */
int32_t tendril_session_grant(
    TendrilSession *sess,
    const char *caps_json,
    uint64_t ttl_secs,
    char **out_grant_json
);
/* Default-deny check of capability text such as "shell.exec". The text is matched as it is, with
 * no path rules: check a path with tendril_session_authorize_path. */
int32_t tendril_session_authorize(
    const TendrilSession *sess,
    const char *cap,
    uint8_t *out_allowed
);
/* Path-scoped check: action such as "fs.read", path such as "/photos/a.jpg". A path that is not
 * absolute, or holds a segment of only dots and spaces (".", "..", "..%20"), "//", "*", "?",
 * "#", a backslash, a space or a non-ASCII character, is refused. Percent-encode such names ("/photos/Summer%202026.jpg", "?" as "%3F",
 * "#" as "%23"). Every "%" starts two
 * uppercase hex digits that do not name A-Z a-z 0-9 - . _ ~ / \ * or a control byte; a literal
 * percent sign is "%25", and a name with "*" or a backslash has no accepted form. The text is
 * compared as is and never decoded, so "(" and "%28" do not match: make the grant and the check
 * with the same encoder. Java and Kotlin URLEncoder writes a space as "+", which is a literal
 * plus sign here. Decode exactly once, after the check, with a percent decoder on the checked
 * text, never a URL parser, and use the decoded name only as the sequence of path components
 * that was checked. */
int32_t tendril_session_authorize_path(
    const TendrilSession *sess,
    const char *action,
    const char *path,
    uint8_t *out_allowed
);
/* out_path: "local", "direct", "overlay", "p2p", "relay" or "broker"; more may be added. It names
 * the path provider, not the network: "p2p" may still pass through a relay. */
int32_t tendril_session_path(const TendrilSession *sess, char **out_path);
/* out_json: {"provider", "path_class": "lan"|"remote", "upgraded"}. Never exposes remote
 * addresses, ports, hostnames, endpoint URLs, hints, or ICE candidates. */
int32_t tendril_session_route_json(const TendrilSession *sess, char **out_json);
int32_t tendril_session_rekey(TendrilSession *sess);
int32_t tendril_session_close(TendrilSession *sess, uint16_t code, const char *reason);

/*
 * Byte streams. A session holds one stream in place of messages when the client connected with
 * "stream": true and the host configured "accept_streams": true. Both sides then call
 * tendril_session_open_stream. The stream is full-duplex and flow-controlled, and each direction
 * ends on its own. When the stream ends, the session ends.
 *
 * On a stream session tendril_session_send_data fails with stream_session.
 * tendril_session_grant works, and tendril_session_poll_event returns everything but data: grants,
 * grant_rejected, revocation lists and one closed event. Nobody has to poll, and the last 64
 * events are kept. A received revocation list counts at once, but it may only be saved when its
 * event is polled.
 *
 * Ending the session:
 *   tendril_session_close     ends the stream with its close code; a poll returns the closed event,
 *                             then TENDRIL_EOF.
 *   tendril_session_shutdown  ends the stream as tendril_stream_abort does, also one that finishes
 *                             in the background after its free, and an open that runs; a later open
 *                             fails with stream_closed. The peer is sure of a clean end only when
 *                             tendril_stream_close returned TENDRIL_OK before (a stream that both
 *                             sides had finished keeps it too); EOF from a read is not enough.
 *                             Polls return TENDRIL_EOF, without a closed event. When
 *                             this side never called tendril_session_open_stream the peer hears
 *                             nothing: it waits for its open timeout or for your
 *                             tendril_session_free. Use tendril_session_close there.
 *   tendril_session_free      alone does not end an open stream.
 *
 * Threads: every call but tendril_stream_free may run on any thread at any time, also while others
 * run. One read and one write make progress side by side; a second read waits for the first, and a
 * second write for the first, within its own timeout_ms. Do not call from the ML-DSA-65 signer
 * callback.
 *
 * timeout_ms of a read or write: 0 does what is possible now, UINT64_MAX waits for ever.
 *
 * Failures, with the code of tendril_last_error_code. The first cause stays:
 *   TENDRIL_ERR_INVALID_ARG  ""                     a NULL pointer, bad JSON, an unknown key
 *   TENDRIL_ERR_INVALID_ARG  stream_invalid_config  an option or the open timeout_ms out of bounds
 *   TENDRIL_ERR_INVALID_ARG  stream_not_negotiated  the session carries messages
 *   TENDRIL_ERR_INVALID_ARG  stream_already_open    a session has one stream
 *   TENDRIL_ERR_INVALID_ARG  stream_session         a message call on a stream session
 *   TENDRIL_ERR_CLOSED       stream_open_timeout    the peer did not open its side in time
 *   TENDRIL_ERR_CLOSED       stream_busy            the host is at its stream limit
 *   TENDRIL_ERR_CLOSED       stream_reset           the peer or the path ended the stream early
 *   TENDRIL_ERR_CLOSED       stream_timeout         keepalive, write limit or linger is over
 *   TENDRIL_ERR_CLOSED       stream_closed          this side closed, aborted or shut down
 *   TENDRIL_ERR_CLOSED       peer_revoked           the peer is revoked on this device
 *   TENDRIL_ERR_REFUSED      stream_denied          required_cap is missing, here or at the peer
 *   TENDRIL_ERR_REFUSED      refused_revoked, refused_pending, refused   the host refuses us
 *   TENDRIL_ERR_PROTOCOL     stream_protocol        a side broke the stream rules
 *   NULL from the connect    stream_unsupported     the host does not accept streams
 * A new connection can help after stream_open_timeout, stream_busy (wait first), stream_reset and
 * stream_timeout. The others need a change by the user or the operator.
 */
/* 1 for a stream session, 0 for a message session. Never blocks. */
int32_t tendril_session_is_stream(const TendrilSession *sess);
/* Opens the stream of a session, once. Blocks until the peer has opened its side, for timeout_ms
 * at most (1000..=60000). tendril_session_shutdown on another thread ends the wait. After a
 * failure *out is NULL.
 * options_json: NULL or {"window": n, "max_send_window": n, "required_cap": str,
 * "keepalive_ms": n}. A value out of its bounds is refused, not adjusted.
 *   window           65536..=16777216, default 1048576: most bytes the peer sends ahead of what was
 *                    read here. The stream buffers no more than this for reads.
 *   max_send_window  65536..=16777216, default 16777216: the same limit for this side's writes.
 *   required_cap     the session's grant must allow it, now and on a check every second. Otherwise
 *                    both sides get stream_denied.
 *   keepalive_ms     1000..=3600000, 0 for off. Without it an accepted stream sends a PING every
 *                    60000 ms and a dialed one sends none. A peer that is silent for this time plus
 *                    10 s ends the stream with stream_timeout. */
int32_t tendril_session_open_stream(
    TendrilSession *sess,
    const char *options_json,
    uint64_t timeout_ms,
    TendrilStream **out
);
/* TENDRIL_OK with 1 to cap bytes. TENDRIL_WOULD_BLOCK (*out_n is 0) after timeout_ms or a cancel.
 * TENDRIL_EOF once the peer has ended its side and everything was read. A connection that was cut
 * is an error, never EOF. cap 0 returns TENDRIL_OK at once. */
int32_t tendril_stream_read(
    TendrilStream *s,
    uint8_t *buf,
    size_t cap,
    uint64_t timeout_ms,
    size_t *out_n
);
/* TENDRIL_OK when all len bytes were accepted. TENDRIL_WOULD_BLOCK after timeout_ms or a cancel.
 * *out_n tells how many bytes were accepted, also after TENDRIL_WOULD_BLOCK and an error: go on
 * with data + *out_n. Accepted means copied to a local buffer of 256 KiB, not delivered. len 0
 * returns TENDRIL_OK at once. */
int32_t tendril_stream_write(
    TendrilStream *s,
    const uint8_t *data,
    size_t len,
    uint64_t timeout_ms,
    size_t *out_n
);
/* Ends the write side after every accepted byte; the peer then reads EOF. Reading goes on. A write
 * that is running fails with stream_closed. Can be repeated. Never blocks. */
int32_t tendril_stream_shutdown_write(TendrilStream *s);
/* Ends the write side as above, drops unread input, and waits for linger_ms at most (120000 at
 * most). A read or write that is running fails with stream_closed, and its *out_n is still correct.
 * TENDRIL_OK means that the peer has read or discarded everything and has ended its side too. It is
 * no proof that the peer used the bytes: only an answer from the peer's application is. After
 * linger_ms the stream is aborted and this returns TENDRIL_ERR_CLOSED, stream_timeout. linger_ms 0
 * aborts unless both sides had finished. tendril_stream_abort ends the wait with stream_closed. A
 * stream that failed before returns that error. A second call waits for the first, whatever its own
 * linger_ms, and returns the same result. The stream must still be freed. */
int32_t tendril_stream_close(TendrilStream *s, uint64_t linger_ms);
/* Ends the stream at once in both directions. Running calls fail with stream_closed, and the peer's
 * with stream_reset. TENDRIL_OK also when the stream was over. Never blocks. */
int32_t tendril_stream_abort(TendrilStream *s);
#define TENDRIL_STREAM_CANCEL_READ 1
#define TENDRIL_STREAM_CANCEL_WRITE 2
/* Makes one read or write (which: one of the two values above) return TENDRIL_WOULD_BLOCK, the one
 * that is running or, when none is, the next one. A call that waits for its turn is a next one. No
 * byte is lost: *out_n of a write counts what was accepted, and what was not read stays for the
 * next read. A call that ends for another reason at that moment does not use the cancel up: it
 * then ends the next call. Several cancels with no call to end count as one. The stream goes on.
 * Never blocks. */
int32_t tendril_stream_cancel(TendrilStream *s, int32_t which);
/* Frees a stream; NULL is allowed. No other call on s may be running or start: end them with
 * tendril_stream_abort or tendril_stream_close, wait until every call has returned, then free.
 * Never blocks. The stream may be freed before or after its session and endpoint.
 * Without tendril_stream_shutdown_write before it the stream is aborted. After one it finishes in
 * the background, for 10 s at most, but only while another handle of the endpoint (the endpoint,
 * a session, a stream) stays unfreed. Freeing the last one cuts what has not left yet, and the
 * peer then gets stream_reset, not EOF. To be sure of the last bytes, call tendril_stream_close
 * first. */
void tendril_stream_free(TendrilStream *s);

int32_t tendril_endpoint_configure_transports_json(TendrilEndpoint *ep, const char *transport_config_json);
int32_t tendril_endpoint_mint_relay_ticket(TendrilEndpoint *ep, const char *relay_host, const char *role, const char *target_pub_b64_or_wildcard, uint64_t ttl_secs, char **out_ticket_json);
/* Registers blinded /v2/relay epoch mailboxes for peer_id_opt (active non-CRL-revoked peers only)
 * or starts the dynamic roster supervisor for all eligible Active and Pending peers when null
 * (0-peer startup succeeds after validating relay_url and expected_host). */
int32_t tendril_endpoint_serve_relay_v2(TendrilEndpoint *ep, const char *relay_url, const char *expected_host, const char *peer_id_opt, char **out_endpoint);
int32_t tendril_endpoint_pair_v2_initiate(TendrilEndpoint *ep, const char *endpoint, const char *relay_host_opt, const char *code, const char *name, const char *kind, const char *pinned_host_json_opt, char **out_json);
/* As tendril_endpoint_pair_accept, for Wire v2: use one long call. A wrong v2 guess burns no
 * code, and this call never fails with pairing_code_burned. */
int32_t tendril_endpoint_pair_v2_accept(TendrilEndpoint *ep, uint64_t timeout_ms, char **out_json);

/* Meeting mailboxes from a typed code (spec/pairing-v1.md Section 8). Argument failures return
 * TENDRIL_ERR_INVALID_ARG: a NULL pointer, malformed options_json, a ttl_secs outside 1..=900, a bad
 * issuer seed, a meeting_id that is not 32 hex digits, and a malformed typed code. Only the last
 * sets tendril_last_error_code (pairing_code_invalid); the rest leave it empty. Every other failure
 * returns TENDRIL_ERR_PROTOCOL with a stable code such as meeting_relay_unsupported,
 * meeting_not_found or invalid_pairing_uri (an unusable relay URL or host). */
/* Opens a meeting on relay_url: issues a code and registers every epoch it spans; returns only after
 * all are registered. options_json: NULL or {"expected_host": str, "ttl_secs": 1..=900,
 * "issuer_seed_b64": str (32 bytes, URL-safe base64), "require_relay_admission": bool}.
 * out_json: {"meeting_id": "<32 hex>", "code": "TND-XXXX-XXXX-XXXX", "issued_at": u64,
 * "expires_at": u64, "epochs": [u64], "admission": "ticket" | "open"}. Blocks. */
int32_t tendril_endpoint_meeting_open(TendrilEndpoint *ep, const char *relay_url, const char *options_json, char **out_json);
/* Waits for the next meeting event: {"event": "paired", "peer_id": str, "sas": str} |
 * {"event": "failed", "reason": "relay_unsupported" | "quota_exhausted" | "relay_full" |
 * "relay_error" | "admission_required" | "displaced" | "decoy_cap" | "code_spent"} |
 * {"event": "expired"}. A failed or expired event ends the meeting (the next call reports
 * meeting_not_found). TENDRIL_WOULD_BLOCK on timeout leaves the last-error code empty, as
 * tendril_endpoint_pair_v2_accept does. A later meeting call drops a meeting 10 s after its code
 * expired when no wait is in flight on it and it holds no unread paired event; its unread failed
 * and expired events are dropped with it. At most 32 meetings are open per endpoint. */
int32_t tendril_endpoint_meeting_wait(TendrilEndpoint *ep, const char *meeting_id, uint64_t timeout_ms, char **out_json);
/* Releases a meeting and burns an unused code. An unknown or ended meeting is a no-op. */
int32_t tendril_endpoint_meeting_close(TendrilEndpoint *ep, const char *meeting_id);
/* Client. options_json: NULL or {"expected_host": str, "name": str, "kind": str}.
 * out_json: {"host_id": str, "host_device_id": str, "sas": str, "state": "pending" | "active"}.
 * Blocks. The host is recorded unconfirmed and needs its SAS to confirm. */
int32_t tendril_endpoint_pair_meeting(TendrilEndpoint *ep, const char *relay_url, const char *code, const char *options_json, char **out_json);
/* Diagnostic and vector helper: writes the 32-byte mailbox public key only. relay_host is a bare
 * host, relay_url a ws:// or wss:// URL. Blocks for one 19 MiB Argon2id pass (about 50 to 150 ms). */
int32_t tendril_meeting_mailbox_pub(const char *code, const char *relay_host, uint64_t epoch, uint8_t *out_pub_32);
/* As tendril_meeting_mailbox_pub, but relay_url is a ws:// or wss:// URL whose host is taken as the
 * core reads it (A-label form, port, path and query ignored). A malformed code returns
 * TENDRIL_ERR_INVALID_ARG; a malformed URL returns TENDRIL_ERR_PROTOCOL with invalid_pairing_uri. */
int32_t tendril_meeting_mailbox_pub_for_url(const char *code, const char *relay_url, uint64_t epoch, uint8_t *out_pub_32);
TendrilSession *tendril_session_connect_v2(TendrilEndpoint *ep, const char *endpoint, const char *relay_host_opt, const char *target_host_id, const char *grant_json_opt);
TendrilSession *tendril_session_accept_v2(TendrilEndpoint *ep, uint64_t timeout_ms);

/*
 * Group mesh. Admin calls need a state-directory or sealed endpoint and return manifest JSON
 * (public; rendezvous keys and pairwise secrets never cross this boundary). Free every out string
 * with tendril_string_free. caps_json and endpoints_json are null or a JSON array of strings.
 *
 * Ordinary-session 0x0A/0x0B frames: tendril_session_poll_event hands them to the runtime on
 * state-directory or sealed endpoints and reports group_manifest_ingested, group_manifest_rejected,
 * group_rendezvous_ingested or group_rendezvous_rejected ({group_id, seq, error?}). Store-less
 * endpoints keep reporting group_manifest_unverified and group_rendezvous_unverified.
 */
int32_t tendril_group_create(
    TendrilEndpoint *ep,
    const char *name,
    uint8_t min_wire_version,
    const char *endpoints_json,
    char **out_manifest_json
);
int32_t tendril_group_add_member(
    TendrilEndpoint *ep,
    const char *group_id,
    const char *peer_id,
    const char *caps_json,
    const char *endpoints_json,
    char **out_manifest_json
);
int32_t tendril_group_remove_member(
    TendrilEndpoint *ep,
    const char *group_id,
    const char *peer_id,
    char **out_manifest_json
);
/* sender_peer_id must be the authenticated peer that delivered the manifest. */
int32_t tendril_group_ingest_manifest(
    TendrilEndpoint *ep,
    const char *manifest_json,
    const char *sender_peer_id,
    char **out_group_id
);

/*
 * Opens a group handle (listen_addr may be NULL). The first open on an endpoint routes its inbound session streams through
 * the group hub; configure transports before it. Ordinary sessions still arrive via
 * tendril_session_accept and tendril_session_accept_v2. The hub reads the URLs served with
 * tendril_endpoint_serve_relay once, at the first open, and leaves their relay hosts to the app:
 * let every tendril_endpoint_serve_relay call return before the first open, or the group's
 * mailbox registration competes with a later call on a relay host named in its own entry.
 */
int32_t tendril_group_open(
    TendrilEndpoint *ep,
    const char *group_id,
    const char *listen_addr,
    TendrilGroup **out_group
);
/* Endpoint bound by listen_addr at open time; *out_endpoint is NULL when none (free otherwise). */
int32_t tendril_group_local_endpoint(const TendrilGroup *group, char **out_endpoint);
/* Pushes the manifest (and, for an admin, the rendezvous key) to members. Needed for wire v2 groups. */
int32_t tendril_group_sync(TendrilGroup *group, char **out_report_json);
/* required_cap may be null (default send capability). Report JSON: {delivered, offline, failed}. */
int32_t tendril_group_broadcast(
    TendrilGroup *group,
    const char *required_cap,
    const uint8_t *data_ptr,
    size_t data_len,
    char **out_report_json
);
/* Returns TENDRIL_OK with an event, TENDRIL_WOULD_BLOCK on timeout, TENDRIL_EOF when the pool is closed.
 * Poll what you need before tendril_endpoint_close, which drops the messages that still wait. */
int32_t tendril_group_poll_event(TendrilGroup *group, uint64_t timeout_ms, char **out_event_json);
/* TENDRIL_OK when peer_id holds cap; any refusal sets the last error. */
int32_t tendril_group_authorize_peer(const TendrilGroup *group, const char *peer_id, const char *cap);
/* Idempotent. Later calls on the handle return TENDRIL_ERR_CLOSED; tendril_group_free is safe after close. */
int32_t tendril_group_close(TendrilGroup *group);
void tendril_group_free(TendrilGroup *group);

/*
 * Multi-root quorum groups v2 (spec/groups-v2.md). Admin calls need a state-directory or sealed
 * endpoint. Raw group rendezvous keys, edge bootstrap secrets, pairwise secrets, and private keys
 * never cross this boundary. Free every out string with tendril_string_free. On failure, *out is
 * left untouched.
 *
 * Ordinary-session 0x0E/0x0F frames (and 0x0B when the group is stored as v2):
 * tendril_session_poll_event hands them to the runtime on state-directory or sealed endpoints and
 * reports group_v2_<kind>_<ingested|rejected> ({group_id, seq?, error?}). Store-less endpoints
 * report group_bundle_unverified and group_edge_bootstrap_unverified.
 *
 * Caller-trust boundary: bound_group_id, paired_sender_id, and sender_kind must come from an
 * authenticated session context (never from untrusted wire payloads or caller-supplied strings).
 * sender_kind for tendril_group_v2_ingest_local_grant:
 *   0 = GroupBound (sender_is_routed_mesh = false)
 *   1 = GroupBound (sender_is_routed_mesh = true)
 *   2 = UnboundPaired
 *
 * Signing semantics: tendril_group_v2_sign_grant and tendril_group_v2_sign_crl are pure signing
 * helpers with no GroupBook check; R12 equivocation guards apply to manifest signing via
 * tendril_group_v2_prepare_and_sign_manifest.
 */
int32_t tendril_group_v2_derive_genesis_json(const char *genesis_anchor_json, char **out_info_json);
int32_t tendril_group_v2_init_single(
    TendrilEndpoint *ep,
    const char *name,
    uint8_t min_wire_version,
    const char *endpoints_json,
    uint64_t ttl_secs,
    char **out_manifest_json
);
/* Removes and permanently revokes a non-root member from a v2 quorum group.
 * supersede_signed: 0 refuses to overtake an unstored signed seq; non-zero supersedes it.
 * On success writes JSON to *out_result_json (free with tendril_string_free):
 *   {"status":"signed","manifest":<GroupManifestV2>}
 *   {"status":"proposal","proposal":<GroupManifestV2Unsigned>}
 * Multi-root min_wire_version == 2 groups fail closed with group_unauthorized. */
int32_t tendril_group_v2_remove_member(
    TendrilEndpoint *ep,
    const char *group_id,
    const char *peer_id,
    uint64_t ttl_secs,
    uint8_t supersede_signed,
    char **out_result_json
);
int32_t tendril_group_v2_validate_proposal(
    TendrilEndpoint *ep,
    const char *proposal_json,
    const char *pre_signed_shares_json,
    char **out_validation_json
);
int32_t tendril_group_v2_prepare_and_sign_manifest(
    TendrilEndpoint *ep,
    const char *proposal_json,
    const char *pre_signed_shares_json,
    char **out_share_json
);
int32_t tendril_group_v2_assemble_manifest(
    const char *proposal_json,
    const char *shares_json,
    char **out_manifest_json
);
int32_t tendril_group_v2_sign_grant(
    TendrilEndpoint *ep,
    const char *grant_unsigned_json,
    char **out_share_json
);
int32_t tendril_group_v2_assemble_grant(
    const char *grant_unsigned_json,
    const char *shares_json,
    char **out_grant_json
);
int32_t tendril_group_v2_sign_crl(
    TendrilEndpoint *ep,
    const char *crl_unsigned_json,
    char **out_share_json
);
int32_t tendril_group_v2_assemble_crl(
    const char *crl_unsigned_json,
    const char *shares_json,
    char **out_crl_json
);
int32_t tendril_group_v2_register_pinned_genesis(
    TendrilEndpoint *ep,
    const char *genesis_hash_b64,
    uint64_t checkpoint_epoch,
    const char *checkpoint_hash_b64,
    char **out_evicted_json
);
int32_t tendril_group_v2_ingest_manifest(
    TendrilEndpoint *ep,
    const char *manifest_json,
    const char *bound_group_id,
    const char *paired_sender_id,
    char **out_outcome_json
);
int32_t tendril_group_v2_ingest_epoch_batch(
    TendrilEndpoint *ep,
    const char *batch_json,
    const char *bound_group_id,
    const char *paired_sender_id,
    char **out_outcome_json
);
int32_t tendril_group_v2_ingest_crl(
    TendrilEndpoint *ep,
    const char *crl_json,
    char **out_crl_info_json
);
int32_t tendril_group_v2_ingest_local_grant(
    TendrilEndpoint *ep,
    const char *grant_json,
    const char *sender_peer_id,
    uint8_t sender_kind,
    char **out_outcome_json
);
int32_t tendril_group_v2_forget(TendrilEndpoint *ep, const char *group_id);
int32_t tendril_group_v2_list_json(TendrilEndpoint *ep, char **out_ids_json);
int32_t tendril_group_v2_open(
    TendrilEndpoint *ep,
    const char *group_id,
    const char *listen_addr,
    uint8_t mesh_routes_edges,
    TendrilGroupV2 **out_group
);
/* Endpoint bound by listen_addr at open time; *out_endpoint is NULL when none (free otherwise). */
int32_t tendril_group_v2_local_endpoint(const TendrilGroupV2 *group, char **out_endpoint);
int32_t tendril_group_v2_set_mesh_routes_edges(TendrilGroupV2 *group, uint8_t enabled);
int32_t tendril_group_v2_verified_member_pins_json(
    const TendrilGroupV2 *group,
    char **out_pins_json
);
int32_t tendril_group_v2_sync(TendrilGroupV2 *group, char **out_report_json);
int32_t tendril_group_v2_send_to(
    TendrilGroupV2 *group,
    const char *peer_id,
    const char *required_cap,
    const uint8_t *data_ptr,
    size_t data_len
);
int32_t tendril_group_v2_broadcast(
    TendrilGroupV2 *group,
    const char *required_cap,
    const uint8_t *data_ptr,
    size_t data_len,
    char **out_report_json
);
int32_t tendril_group_v2_push_quorum_grant(
    TendrilGroupV2 *group,
    const char *peer_id,
    const char *grant_json
);
/* Returns TENDRIL_OK with an event, TENDRIL_WOULD_BLOCK on timeout, TENDRIL_EOF when a parked
 * poll wakes on close, and TENDRIL_ERR_CLOSED on subsequent calls after close (matching v1).
 * Poll what you need before tendril_endpoint_close, which drops the messages that still wait. */
int32_t tendril_group_v2_poll_event(
    TendrilGroupV2 *group,
    uint64_t timeout_ms,
    char **out_event_json
);
int32_t tendril_group_v2_authorize_peer(
    const TendrilGroupV2 *group,
    const char *peer_id,
    const char *cap
);
int32_t tendril_group_v2_close(TendrilGroupV2 *group);
void tendril_group_v2_free(TendrilGroupV2 *group);

/*
 * Revocable public and scoped share links (tendril://share, ADR-0008).
 *
 * Every out_json string is NUL-terminated UTF-8 owned by the caller; free with
 * tendril_string_free. On failure *out_json is set to NULL (when out_json is non-NULL) and
 * tendril_last_error / tendril_last_error_code hold the redacted message and stable machine code:
 *   TENDRIL_ERR_INVALID_ARG (-1): invalid_share_uri, share_capability_disallowed
 *   TENDRIL_ERR_NOT_FOUND   (-2): share_not_found, peer_not_found
 *   TENDRIL_ERR_PROTOCOL    (-6): share_limit_reached, protocol_violation, ...
 *   TENDRIL_ERR_REFUSED     (-8): share_expired, share_claim_limit_reached, share_device_kicked
 *
 * Safe to invoke concurrently across threads on one TendrilEndpoint (except tendril_endpoint_free).
 * Share secrets (sk, transport_seed) are never returned by tendril_parse_share_uri_json or
 * tendril_endpoint_list_shares_json.
 */

/* Parses and validates a raw tendril://share?v=1&... URI or fragment-wrapped
 * (#tendril://share?... / http(s)://...#tendril://share?...) string.
 * Writes redacted JSON {"v", "host", "sid", "k", "sh", "id", "seq", "aud", "sub", "rp",
 * "ep", "exp", "rq", "rs"} to *out_json (strictly omits sk). Free with tendril_string_free. */
int32_t tendril_parse_share_uri_json(const char *uri, char **out_json);

/* Issues a revocable share link on ep, binds isolated share listeners as configured, and persists
 * the share in the endpoint's roster.
 * options_json: {"caps": [string], "label"?: string, "ttl_secs"?: u64|null,
 * "audience"?: "any"|"claim"|"device"|"anchor", "max_devices"?: u8, "subject_b64"?: string,
 * "max_concurrent"?: u16, "host_name"?: string, "advertise_local"?: bool}.
 * *out_json: {"share_id", "uri", "uri_len", "qr_version_m", "route_seq", "expires_at",
 * "audience", "caps", "dropped"}. Free with tendril_string_free. */
int32_t tendril_endpoint_issue_share_uri(
    TendrilEndpoint *ep,
    const char *options_json,
    char **out_json
);

/* Lists live share links on ep as a JSON array of {"share_id", "label", "audience",
 * "subject_b64", "caps", "created_at", "expires_at", "max_devices", "max_concurrent",
 * "p2p_mode", "claimed_devices": [{"device_id", "name", "claimed_at", "kicked"}]}.
 * Strictly omits sk and transport_seed. Free with tendril_string_free. */
int32_t tendril_endpoint_list_shares_json(TendrilEndpoint *ep, char **out_json);

/* Withdraws share_id immediately, closing its isolated listeners and cutting active sessions for
 * that share without revoking any paired peer entry. Returns TENDRIL_ERR_NOT_FOUND
 * ("share_not_found") when share_id is unknown. */
int32_t tendril_endpoint_withdraw_share(TendrilEndpoint *ep, const char *share_id);

/* Marks device_id as kicked on a Claim share, keeping its claimed slot counted against
 * max_devices and cutting active sessions for that device without revoking any paired entry.
 * Returns TENDRIL_ERR_NOT_FOUND ("share_not_found" or "peer_not_found") when unknown. */
int32_t tendril_endpoint_kick_share_device(
    TendrilEndpoint *ep,
    const char *share_id,
    const char *device_id
);

/* Connects to a remote revocable share URI without mutating ep's roster.
 * options_json_opt: NULL or {"endpoint"?: string, "name"?: string, "stream"?: bool,
 * "anchor_signing_pub_b64"?: string, "anchor_grant_json"?: string, "idle_timeout_ms"?: u64,
 * "ephemeral_identity"?: bool} (ephemeral_identity defaults to true for "any", false for
 * "claim", "device", and "anchor").
 * Returns a TendrilSession handle (free with tendril_session_free) or NULL on failure with
 * tendril_last_error / tendril_last_error_code populated. */
TendrilSession *tendril_session_connect_share(
    TendrilEndpoint *ep,
    const char *share_uri,
    const char *options_json_opt
);

#ifdef __cplusplus
}
#endif

#endif /* TENDRIL_H */
