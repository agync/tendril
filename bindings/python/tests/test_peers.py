"""The peers list, session path, path checks, pairing error codes and the accept call."""

import base64
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from urllib.parse import quote, unquote

import tendril

PEER_FIELDS = [
    "device_id",
    "direction",
    "fingerprint",
    "has_routes",
    "kind",
    "min_wire_version",
    "name",
    "peer_id",
    "shared_signing_key_peers",
    "state",
    "unlinked_key_hint",
]


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def info(ep: "tendril.Endpoint") -> dict:
    return json.loads(ep.info_json())


def peer_states(ep: "tendril.Endpoint") -> dict:
    return {p["peer_id"]: p["state"] for p in json.loads(ep.peers())}


def wrong(code: str) -> str:
    """A code of the right shape that is not `code`."""
    return code[:-1] + ("A" if code[-1] != "A" else "B")


class Accept:
    """One accept call running in a thread."""

    def __init__(self, call, timeout_ms: int = 15000) -> None:
        self.result: dict = {}
        self.error: Exception | None = None

        def run() -> None:
            try:
                self.result = json.loads(call(timeout_ms))
            except Exception as err:  # noqa: BLE001 - read by the test
                self.error = err

        self.thread = threading.Thread(target=run)
        self.thread.start()

    def done(self) -> dict:
        self.thread.join(timeout=30)
        if self.error is not None:
            raise self.error
        return self.result

    def running(self) -> bool:
        self.thread.join(timeout=0.3)
        return self.thread.is_alive()


class PeersTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.endpoints: list = []
        self.dirs: list = []

    def tearDown(self) -> None:
        for ep in self.endpoints:
            ep.close()
        for directory in self.dirs:
            directory.cleanup()

    def state_dir(self) -> str:
        directory = tempfile.TemporaryDirectory()
        self.dirs.append(directory)
        return directory.name

    def endpoint(self, state_dir: str | None, host_id: str | None) -> "tendril.Endpoint":
        ep = tendril.Endpoint(state_dir, host_id)
        self.endpoints.append(ep)
        return ep

    def pair(self, host, cli, addr: str, wire: int = 1) -> tuple[str, str]:
        """Pairs with a typed code; returns the device id and the SAS, unconfirmed."""
        accept = Accept(host.pair_accept if wire == 1 else host.pair_v2_accept)
        initiate = cli.pair_initiate if wire == 1 else cli.pair_v2_initiate
        sas = json.loads(initiate(addr, host.issue_code("lan")))["sas"]
        return accept.done()["device_id"], sas

    def assert_code(self, code: str, call, *args) -> None:
        with self.assertRaises(tendril.PairingError) as ctx:
            call(*args)
        self.assertEqual(ctx.exception.code, code, str(ctx.exception))


class PeersListTest(PeersTestCase):
    def test_lists_states_after_pairing_revoke_and_reopen(self) -> None:
        host_dir, cli_dir = self.state_dir(), self.state_dir()
        host = self.endpoint(host_dir, "peers-host")
        cli = self.endpoint(cli_dir, "peers-cli")
        addr = host.serve_direct("127.0.0.1:0")
        self.assertEqual(json.loads(host.peers()), [])

        device_id, sas = self.pair(host, cli, addr)
        self.assertEqual(peer_states(host), {device_id: "pending"})
        # The unpinned host is only a claim until the SAS is confirmed.
        self.assertEqual(peer_states(cli), {})
        (claim,) = json.loads(cli.pending_hosts())
        self.assertEqual(claim["host_id"], "peers-host")
        host.confirm_peer(device_id, sas)
        cli.confirm_peer("peers-host", sas)
        self.assertEqual(peer_states(cli), {"peers-host": "active"})

        (row,) = json.loads(host.peers())
        self.assertEqual(sorted(row), PEER_FIELDS)
        self.assertEqual(row["state"], "active")
        self.assertEqual(row["direction"], "device")
        self.assertEqual(row["device_id"], device_id)
        self.assertFalse(row["unlinked_key_hint"])
        self.assertEqual(row["shared_signing_key_peers"], [])
        self.assertNotIn(sas, host.peers())
        (cli_row,) = json.loads(cli.peers())
        self.assertEqual(cli_row["direction"], "host")
        self.assertFalse(cli_row["unlinked_key_hint"])
        self.assertEqual(cli_row["shared_signing_key_peers"], [])

        self.assertEqual(host.revoke_peer(device_id), [])
        self.assertEqual(peer_states(host), {device_id: "revoked"})
        host.close()
        self.assertEqual(peer_states(self.endpoint(host_dir, None)), {device_id: "revoked"})

    def test_flags_shared_signing_key_with_different_static_key(self) -> None:
        host_dir = self.state_dir()
        host = self.endpoint(host_dir, "hint-host")
        addr = host.serve_direct("127.0.0.1:0")
        ids = []
        for label in ("a", "b", "c"):
            cli = self.endpoint(None, f"hint-cli-{label}")
            device_id, sas = self.pair(host, cli, addr)
            host.confirm_peer(device_id, sas)
            ids.append(device_id)
        id_a, id_b, id_c = ids
        host.close()

        roster_path = os.path.join(host_dir, "roster.json")
        with open(roster_path, encoding="utf-8") as handle:
            doc = json.load(handle)
        doc["entries"][id_b]["signing_pub"] = doc["entries"][id_a]["signing_pub"]
        with open(roster_path, "w", encoding="utf-8") as handle:
            json.dump(doc, handle)
        os.chmod(roster_path, 0o600)

        reopened = self.endpoint(host_dir, None)
        by_id = {row["peer_id"]: row for row in json.loads(reopened.peers())}
        self.assertTrue(by_id[id_a]["unlinked_key_hint"])
        self.assertEqual(by_id[id_a]["shared_signing_key_peers"], [id_b])
        self.assertTrue(by_id[id_b]["unlinked_key_hint"])
        self.assertEqual(by_id[id_b]["shared_signing_key_peers"], [id_a])
        self.assertFalse(by_id[id_c]["unlinked_key_hint"])
        self.assertEqual(by_id[id_c]["shared_signing_key_peers"], [])


class RevokeListingTest(PeersTestCase):
    def test_revoke_returns_what_else_shares_a_key(self) -> None:
        host = self.endpoint(self.state_dir(), "listing-host")
        cli = self.endpoint(None, "listing-cli")
        addr = host.serve_direct("127.0.0.1:0")
        device_id, sas = self.pair(host, cli, addr)
        host.confirm_peer(device_id, sas)
        host.add_trust_anchor("ci", b64url_decode(info(cli)["signing_pub"]))

        self.assertEqual(
            host.revoke_peer(device_id),
            [{"id": "ci", "name": "ci", "kind": "trust_anchor", "reason": "same_signing_key"}],
        )
        self.assertEqual(peer_states(host), {device_id: "revoked"})
        self.assertEqual(host.revoke_peer(device_id), [])


class SessionTest(PeersTestCase):
    def test_path_and_path_checks_on_both_wires(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                host = self.endpoint(self.state_dir(), f"path-host-{wire}")
                cli = self.endpoint(None, f"path-cli-{wire}")
                addr = host.serve_direct("127.0.0.1:0")
                device_id, sas = self.pair(host, cli, addr, wire)
                host.confirm_peer(device_id, sas)
                cli.confirm_peer(f"path-host-{wire}", sas)
                grant = host.mint_grant(device_id, ["fs.read:/photos/*"], 3600)

                accept = host.accept_session if wire == 1 else host.accept_v2
                connect = cli.connect if wire == 1 else cli.connect_v2
                holder: dict = {}
                t = threading.Thread(target=lambda: holder.update(sess=accept(10000)))
                t.start()
                cli_sess = connect(addr, f"path-host-{wire}", grant)
                t.join(timeout=15)
                host_sess = holder["sess"]

                self.assertEqual(cli_sess.path, "direct")
                self.assertEqual(host_sess.path, "direct")
                want_route = {"provider": "direct", "path_class": "lan", "upgraded": False}
                for sess in (cli_sess, host_sess):
                    raw_route = sess.route_json()
                    self.assertNotIn("127.0.0.1", raw_route)
                    self.assertEqual(json.loads(raw_route), want_route)

                allows = host_sess.authorize_path
                self.assertTrue(allows("fs.read", "/photos/a.jpg"))
                self.assertTrue(allows("fs.read", "/photos/Summer%202026.jpg"))
                for action, path in [
                    ("fs.write", "/photos/a.jpg"),
                    ("fs.read", "/docs/a.jpg"),
                    ("fs.read", "/photos/Summer 2026.jpg"),
                    ("fs.read", "/photos/%2e%2e/secret"),
                    ("fs.read", "/photos/%c3%a9.jpg"),
                    ("fs.read", "/photos/..?x"),
                    ("fs.read", "/photos/..#x"),
                    ("fs.read", "/photos/../secret"),
                ]:
                    self.assertFalse(allows(action, path), f"{action} {path}")

                # The same strings are tested in every binding: the one form of path text.
                for name, encoded in [
                    ("a&b (1)+\u00e9?#%'!~", "a%26b%20(1)%2B%C3%A9%3F%23%25'!~"),
                    ("e\u0301", "e%CC%81"),
                ]:
                    self.assertEqual(quote(name, safe="!'()"), encoded)
                    self.assertTrue(allows("fs.read", f"/photos/{encoded}"), encoded)
                    self.assertEqual(unquote(encoded, errors="strict"), name)
                self.assertFalse(allows("fs.read", "/photos/*"))
                self.assertFalse(allows("fs.read", "/photos/%2A"))
                cli_sess.close()


class PairingCodeTest(PeersTestCase):
    def test_malformed_and_wrong_codes(self) -> None:
        host = self.endpoint(None, "code-host")
        cli = self.endpoint(None, "code-cli")
        addr = host.serve_direct("127.0.0.1:0")
        for code in ("1234-5678", "TND-ABCD", ""):
            self.assert_code("pairing_code_invalid", cli.pair_initiate, addr, code)
            self.assert_code("pairing_code_invalid", cli.pair_v2_initiate, addr, code)

        accept = Accept(host.pair_accept)
        code = host.issue_code("lan")
        self.assert_code("pairing_auth_failed", cli.pair_initiate, addr, wrong(code))
        self.assertTrue(accept.running(), f"the accept call ended: {accept.error}")
        sas = json.loads(cli.pair_initiate(addr, code))["sas"]
        self.assertEqual(accept.done()["sas"], sas)

    def test_one_v2_accept_call_survives_a_wrong_code(self) -> None:
        host = self.endpoint(self.state_dir(), "code2-host")
        cli = self.endpoint(None, "code2-cli")
        addr = host.serve_direct("127.0.0.1:0")
        accept = Accept(host.pair_v2_accept)
        code = host.issue_code("lan")
        self.assert_code("pairing_auth_failed", cli.pair_v2_initiate, addr, wrong(code))
        self.assertTrue(accept.running(), f"the accept call ended: {accept.error}")
        sas = json.loads(cli.pair_v2_initiate(addr, code))["sas"]
        self.assertEqual(accept.done()["sas"], sas)

    def test_accept_timeout_carries_no_code(self) -> None:
        host = self.endpoint(None, "quiet-host")
        host.serve_direct("127.0.0.1:0")
        with self.assertRaises(RuntimeError) as ctx:
            host.pair_accept(100)
        self.assertNotIsInstance(ctx.exception, tendril.PairingError)


class AcceptEndTest(PeersTestCase):
    def test_five_wrong_codes_end_the_accept_call(self) -> None:
        host = self.endpoint(None, "burn-host")
        cli = self.endpoint(None, "burn-cli")
        addr = host.serve_direct("127.0.0.1:0")
        accept = Accept(host.pair_accept)
        code = host.issue_code("lan")
        for _ in range(5):
            self.assert_code("pairing_auth_failed", cli.pair_initiate, addr, wrong(code))
        with self.assertRaises(tendril.PairingError) as ctx:
            accept.done()
        self.assertEqual(ctx.exception.code, "pairing_code_burned")

    def test_a_failed_store_commit_is_not_reported_as_a_timeout(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                host_dir = self.state_dir()
                host = self.endpoint(host_dir, f"store-host-{wire}")
                cli = self.endpoint(None, f"store-cli-{wire}")
                addr = host.serve_direct("127.0.0.1:0")
                accept = Accept(host.pair_accept if wire == 1 else host.pair_v2_accept, 4000)
                initiate = cli.pair_initiate if wire == 1 else cli.pair_v2_initiate
                code = host.issue_code("lan")
                self.assert_code("pairing_auth_failed", initiate, addr, wrong(code))
                # The attempt is over; the commit at the end of the call now fails.
                with open(os.path.join(host_dir, "roster.json"), "w", encoding="utf-8") as f:
                    f.write("not a roster")
                with self.assertRaises(RuntimeError) as ctx:
                    accept.done()
                self.assertEqual(getattr(ctx.exception, "code", None), "storage", str(ctx.exception))


class ConfirmTest(PeersTestCase):
    def test_typed_confirm_errors_and_a_repeated_confirm(self) -> None:
        host_dir = self.state_dir()
        host = self.endpoint(host_dir, "conf-host")
        cli = self.endpoint(None, "conf-cli")
        addr = host.serve_direct("127.0.0.1:0")
        device_id, sas = self.pair(host, cli, addr)
        other = "000000" if sas != "000000" else "111111"

        self.assert_code("peer_not_found", host.confirm_peer, "no-such-peer", sas)
        self.assert_code("pairing_sas_required", host.confirm_peer, device_id, None)
        self.assert_code("pairing_sas_mismatch", host.confirm_peer, device_id, other)
        host.confirm_peer(device_id, sas)
        host.confirm_peer(device_id, sas)
        self.assert_code("pairing_sas_mismatch", host.confirm_peer, device_id, other)
        host.revoke_peer(device_id)
        self.assert_code("peer_revoked", host.confirm_peer, device_id, sas)

    def assert_repeat_confirm(self, cli, host_id: str, sas: str) -> None:
        other = "000000" if sas != "000000" else "111111"
        cli.confirm_peer(host_id, sas)
        self.assert_code("pairing_sas_mismatch", cli.confirm_peer, host_id, other)

    def test_repeat_confirm_after_each_pinned_path(self) -> None:
        for wire in (1, 2):
            for stored in (True, False):
                with self.subTest(path="uri", wire=wire, stored=stored):
                    name = f"uri-host-{wire}-{int(stored)}"
                    host = self.endpoint(self.state_dir(), name)
                    cli_dir = self.state_dir() if stored else None
                    cli = self.endpoint(cli_dir, f"uri-cli-{wire}-{int(stored)}")
                    host.serve_direct("127.0.0.1:0")
                    uri = json.loads(host.issue_pairing_uri())["uri"]
                    accept = Accept(host.pair_accept if wire == 1 else host.pair_v2_accept)
                    pair = cli.pair_uri if wire == 1 else cli.pair_v2_uri
                    res = json.loads(pair(uri))
                    accept.done()
                    self.assertEqual(res["status"], "active")
                    self.assert_repeat_confirm(cli, name, res["sas"])
                    if cli_dir:
                        cli.close()
                        self.assert_repeat_confirm(
                            self.endpoint(cli_dir, None), name, res["sas"]
                        )

        for stored in (True, False):
            with self.subTest(path="pinned_host_json", stored=stored):
                name = f"pin-host-{int(stored)}"
                host = self.endpoint(None, name)
                cli_dir = self.state_dir() if stored else None
                cli = self.endpoint(cli_dir, f"pin-cli-{int(stored)}")
                addr = host.serve_direct("127.0.0.1:0")
                keys = info(host)
                pin = json.dumps(
                    {
                        "host_id": name,
                        "static_pub_b64": keys["static_pub"],
                        "signing_pin_b64": keys["signing_pub_hash"],
                    }
                )
                accept = Accept(host.pair_v2_accept)
                res = json.loads(
                    cli.pair_v2_initiate(addr, host.issue_code("lan"), pinned_host_json=pin)
                )
                accept.done()
                self.assertEqual(res["status"], "active")
                self.assert_repeat_confirm(cli, name, res["sas"])
                if cli_dir:
                    cli.close()
                    self.assert_repeat_confirm(self.endpoint(cli_dir, None), name, res["sas"])


class RevokedWhileWaitingTest(PeersTestCase):
    """A peer that is revoked while its finished session waits for an accept call."""

    def check(self, wire: int) -> None:
        host = self.endpoint(self.state_dir(), "wait-host")
        host.serve_direct("127.0.0.1:0")
        clients = {}
        for _ in range(3):
            cli = self.endpoint(None, None)
            uri = json.loads(host.issue_pairing_uri())["uri"]
            accept = Accept(host.pair_accept if wire == 1 else host.pair_v2_accept)
            pair = cli.pair_uri if wire == 1 else cli.pair_v2_uri
            sas = json.loads(pair(uri, "wait-cli", "python"))["sas"]
            device_id = accept.done()["device_id"]
            host.confirm_peer(device_id, sas)
            clients[device_id] = cli

        # One accept call serves all three and returns the first; the other two sessions wait.
        sessions: dict = {}

        def connect(device_id: str) -> None:
            cli = clients[device_id]
            session = (cli.connect if wire == 1 else cli.connect_v2)(None, "wait-host")
            session.send_data(b"hello")
            sessions[device_id] = session

        threads = [threading.Thread(target=connect, args=(peer,)) for peer in clients]
        for thread in threads:
            thread.start()
        time.sleep(0.5)
        accept_session = host.accept_session if wire == 1 else host.accept_v2
        first = accept_session(20000)
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(len(sessions), 3)
        time.sleep(0.3)
        revoked, healthy = (peer for peer in clients if peer != first.peer_id)
        host.revoke_peer(revoked)

        accepted = [accept_session(5000), accept_session(5000)]
        self.assertEqual({s.peer_id for s in accepted}, {revoked, healthy})
        for session in accepted:
            if session.peer_id == healthy:
                self.assertEqual(json.loads(session.poll_event(5000))["event"], "data")
                session.send_data(b"welcome")
                continue
            with self.assertRaisesRegex(RuntimeError, "revoked"):
                session.send_data(b"secret")
            self.assertNotEqual(self.event(session), "data")

        self.assertEqual(self.event(sessions[healthy]), "data")
        self.assertNotEqual(self.event(sessions[revoked]), "data")
        for peer, outcome in ((healthy, "applied"), (revoked, None)):
            last = json.loads(clients[peer].peer_routes("wait-host"))["last_route_set"]
            self.assertEqual(last and last["outcome"], outcome)

    def event(self, session) -> str | None:
        try:
            return json.loads(session.poll_event(5000)).get("event")
        except RuntimeError:
            return None

    def test_v1_peer_gets_nothing(self) -> None:
        self.check(1)

    def test_v2_peer_gets_nothing(self) -> None:
        self.check(2)


class LaterCallTest(PeersTestCase):
    def test_a_store_that_fails_is_reported_for_an_earlier_handshake(self) -> None:
        # Over Wire v2 only: a Wire v1 call reads the store before it waits.
        state_dir = self.state_dir()
        host = self.endpoint(state_dir, "later-host")
        addr = host.serve_direct("127.0.0.1:0")
        gate = ClaimGate(addr)
        self.addCleanup(gate.listener.close)
        self.addCleanup(gate.release.set)

        def initiate(target: str, code: str) -> None:
            self.endpoint(None, None).pair_v2_initiate(target, code)

        accept = Accept(host.pair_v2_accept)
        held = threading.Thread(target=initiate, args=(gate.addr, host.issue_code("lan")))
        held.start()
        self.assertTrue(gate.held.acquire(timeout=10))
        # The call returns with this pairing; the held one finishes after it.
        initiate(addr, host.issue_code("lan"))
        accept.done()
        gate.release.set()
        held.join(timeout=30)
        self.assertEqual(len(json.loads(host.peers())), 2)

        with open(os.path.join(state_dir, "roster.json"), "w", encoding="utf-8") as file:
            file.write("not a roster")
        self.assert_code("storage", host.pair_v2_accept, 5000)


class BurnedCodeTest(PeersTestCase):
    def test_codes_burned_between_two_calls_are_reported_by_the_next(self) -> None:
        host = self.endpoint(self.state_dir(), "burn-host")
        addr = host.serve_direct("127.0.0.1:0")
        gate = ClaimGate(addr)
        self.addCleanup(gate.listener.close)
        self.addCleanup(gate.release.set)
        used, burned = host.issue_code("lan"), host.issue_code("lan")
        errors: list = []

        def guess() -> None:
            cli = tendril.Endpoint(None, None)
            try:
                cli.pair_initiate(gate.addr, wrong(burned))
            except tendril.PairingError as err:
                errors.append(err.code)
            finally:
                cli.close()

        accept = Accept(host.pair_accept)
        guesses = [threading.Thread(target=guess) for _ in range(5)]
        for thread in guesses:
            thread.start()
        for _ in guesses:
            self.assertTrue(gate.held.acquire(timeout=10))
        # The call returns with this pairing while the five guesses are under way.
        self.endpoint(None, "burn-cli").pair_initiate(addr, used)
        accept.done()
        gate.release.set()
        for thread in guesses:
            thread.join(timeout=30)
        self.assertEqual(errors, ["pairing_auth_failed"] * 5)

        started = time.monotonic()
        self.assert_code("pairing_code_burned", host.pair_accept, 15000)
        self.assertLess(time.monotonic() - started, 5)
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            host.pair_accept(100)


class EnrollmentPolicyTest(PeersTestCase):
    def test_the_policy_is_read_for_each_attempt_of_a_waiting_call(self) -> None:
        host = self.endpoint(self.state_dir(), "m2m-host")
        anchor = self.endpoint(None, "m2m-anchor")
        workers = [self.endpoint(None, f"m2m-cli-{i}") for i in range(3)]
        addr = host.serve_direct("127.0.0.1:0")
        keys = info(host)
        host_static = b64url_decode(keys["static_pub"])
        host_signing = b64url_decode(keys["signing_pub"])

        def enroll(cli, token: str) -> dict:
            return json.loads(
                cli.enroll_initiate(addr, "m2m-host", host_static, host_signing, token)
            )

        def token() -> str:
            return anchor.mint_enrollment_token("m2m-host", None, 900)

        # On while the call waits.
        accept = Accept(host.pair_accept)
        time.sleep(0.3)
        host.add_trust_anchor("m2m-anchor", b64url_decode(info(anchor)["signing_pub"]))
        self.assertEqual(enroll(workers[0], token())["status"], "active")
        self.assertEqual(accept.done()["status"], "active")

        # Off while the call waits: the claim is refused and the call goes on.
        accept = Accept(host.pair_accept)
        time.sleep(0.3)
        host.revoke_trust_anchor("m2m-anchor")
        with self.assertRaises(tendril.PairingError) as ctx:
            enroll(workers[1], token())
        self.assertIn(ctx.exception.code, ("pairing_auth_failed", "enrollment_anchor_untrusted"))
        self.assertTrue(accept.running(), f"the accept call ended: {accept.error}")
        sas = json.loads(workers[2].pair_initiate(addr, host.issue_code("lan")))["sas"]
        self.assertEqual(accept.done()["sas"], sas)


class WriteLimitTest(PeersTestCase):
    def test_accepts_1_to_120_s_and_refuses_the_rest(self) -> None:
        ep = self.endpoint(None, "limit-range")
        for ms in (1000, 30000, 120000):
            ep.configure_transports_json(json.dumps({"session_write_timeout_ms": ms}))
        for ms in (0, 999, 120001):
            with self.assertRaisesRegex(ValueError, "session write limit"):
                ep.configure_transports_json(json.dumps({"session_write_timeout_ms": ms}))

    def test_a_send_to_a_peer_that_does_not_read_fails_at_the_limit(self) -> None:
        for wire in (1, 2):
            for sender in ("client", "host"):
                with self.subTest(wire=wire, sender=sender):
                    name = f"limit-{wire}-{sender}"
                    host = self.endpoint(self.state_dir(), f"{name}-host")
                    cli = self.endpoint(None, f"{name}-cli")
                    (host if sender == "host" else cli).configure_transports_json(
                        json.dumps({"session_write_timeout_ms": 1000})
                    )
                    addr = host.serve_direct("127.0.0.1:0")
                    device_id, sas = self.pair(host, cli, addr, wire)
                    host.confirm_peer(device_id, sas)
                    cli.confirm_peer(f"{name}-host", sas)
                    grant = host.mint_grant(device_id, ["notes.sync"], 3600)

                    accept = host.accept_session if wire == 1 else host.accept_v2
                    connect = cli.connect if wire == 1 else cli.connect_v2
                    holder: dict = {}
                    thread = threading.Thread(target=lambda: holder.update(sess=accept(10000)))
                    thread.start()
                    cli_sess = connect(addr, f"{name}-host", grant)
                    thread.join(timeout=15)
                    session = cli_sess if sender == "client" else holder["sess"]

                    chunk = b"x" * 60000
                    started = time.monotonic()
                    with self.assertRaises(RuntimeError):
                        for _ in range(2000):
                            session.send_data(chunk)
                    # The default limit of 30 s would still be waiting here.
                    self.assertLess(time.monotonic() - started, 10)


class ClaimGate:
    """A TCP hop to a host that holds back what a client sends after the host's first reply:
    over Wire v1 that is its claim."""

    def __init__(self, addr: str) -> None:
        host, port = addr.removeprefix("direct:").rsplit(":", 1)
        self.target = (host, int(port))
        self.held = threading.Semaphore(0)
        self.release = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.addr = f"127.0.0.1:{self.listener.getsockname()[1]}"
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                client, _ = self.listener.accept()
                host = socket.create_connection(self.target)
            except OSError:
                return
            threading.Thread(target=self.relay, args=(client, host), daemon=True).start()

    def relay(self, client, host) -> None:
        with client, host:
            replied = threading.Event()
            args = (host, client, replied, False)
            replies = threading.Thread(target=self.forward, args=args, daemon=True)
            replies.start()
            self.forward(client, host, replied, True)
            replies.join()

    def forward(self, src, dst, replied: threading.Event, claims: bool) -> None:
        try:
            while data := src.recv(65536):
                if not claims:
                    replied.set()
                elif replied.is_set() and not self.release.is_set():
                    self.held.release()
                    self.release.wait(30)
                dst.sendall(data)
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class StalledPeerTest(PeersTestCase):
    """Peers that open a connection and then send nothing delay nobody else."""

    def stall(self, addr: str, wire: int, pairing: bool) -> None:
        host, port = addr.removeprefix("direct:").rsplit(":", 1)
        hello = b"TND" + bytes([wire, 2 if pairing else 1, int(pairing and wire == 2)])
        for _ in range(4):
            peer = socket.create_connection((host, int(port)))
            self.addCleanup(peer.close)
            peer.sendall(hello)
        # They are first in line.
        time.sleep(0.3)

    def assert_prompt(self, call, *args):
        """A handshake that stalls takes 10 s to time out."""
        started = time.monotonic()
        result = call(*args)
        self.assertLess(time.monotonic() - started, 4)
        return result

    def check_session(self, wire: int) -> None:
        host = self.endpoint(self.state_dir(), "stall-host")
        cli = self.endpoint(None, "stall-cli")
        addr = host.serve_direct("127.0.0.1:0")
        device_id, sas = self.pair(host, cli, addr, wire)
        host.confirm_peer(device_id, sas)
        cli.confirm_peer("stall-host", sas)
        self.stall(addr, wire, pairing=False)
        accept = host.accept_session if wire == 1 else host.accept_v2
        connect = cli.connect if wire == 1 else cli.connect_v2
        holder: dict = {}
        thread = threading.Thread(target=lambda: holder.update(sess=accept(20000)))
        thread.start()
        try:
            self.assert_prompt(connect, addr, "stall-host").close()
        finally:
            thread.join(timeout=30)
        self.assertEqual(holder["sess"].path, "direct")

    def check_pairing(self, wire: int) -> None:
        host = self.endpoint(self.state_dir(), "stall-host")
        cli = self.endpoint(None, "stall-cli")
        addr = host.serve_direct("127.0.0.1:0")
        self.stall(addr, wire, pairing=True)
        device_id, _ = self.assert_prompt(self.pair, host, cli, addr, wire)
        self.assertEqual(device_id, info(cli)["device_id"])

    def test_v1_session(self) -> None:
        self.check_session(1)

    def test_v2_session(self) -> None:
        self.check_session(2)

    def test_v1_pairing(self) -> None:
        self.check_pairing(1)

    def test_v2_pairing(self) -> None:
        self.check_pairing(2)


if __name__ == "__main__":
    unittest.main()
