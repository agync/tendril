"""The peers list, session path, path checks, pairing error codes and the accept call."""

import base64
import json
import os
import tempfile
import threading
import time
import unittest
from urllib.parse import quote, unquote

import tendril

PEER_FIELDS = [
    "device_id",
    "fingerprint",
    "has_routes",
    "kind",
    "min_wire_version",
    "name",
    "peer_id",
    "state",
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
        self.assertEqual(row["device_id"], device_id)
        self.assertNotIn(sas, host.peers())

        host.revoke_peer(device_id)
        self.assertEqual(peer_states(host), {device_id: "revoked"})
        host.close()
        self.assertEqual(peer_states(self.endpoint(host_dir, None)), {device_id: "revoked"})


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


if __name__ == "__main__":
    unittest.main()
