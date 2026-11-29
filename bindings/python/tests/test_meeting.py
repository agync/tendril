import _thread
import json
import os
import pathlib
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest

import tendril

ROOT = pathlib.Path(__file__).resolve().parents[3]
RELAY_BIN = ROOT / "target" / "debug" / "tendril-relay"
MEETING = json.loads((ROOT / "spec" / "vectors" / "meeting.json").read_text())
ANSI = re.compile(r"\x1b\[[0-9;]*m")
PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def ensure_relay_bin() -> None:
    if not RELAY_BIN.exists():
        subprocess.run(
            ["cargo", "build", "-p", "tendril-relay", "--bin", "tendril-relay"],
            cwd=ROOT,
            check=True,
        )


class Relay:
    """A loopback relay that admits one mailbox key and, optionally, delegated meeting tickets."""

    def __init__(self, issuer_pub_b64: str, meeting: bool = True) -> None:
        ensure_relay_bin()
        args = [
            str(RELAY_BIN),
            "--listen",
            "127.0.0.1:0",
            "--host",
            "127.0.0.1",
            "--allow-mailbox",
            issuer_pub_b64,
        ]
        if meeting:
            args.append("--delegated-meeting-tickets")
        self.proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={**os.environ, "RUST_LOG": "info"},
            text=True,
        )
        self.url = ""
        deadline = time.time() + 20
        seen = ""
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            seen += ANSI.sub("", line)
            m = re.search(r"ws://127\.0\.0\.1:\d+/v1/relay", seen)
            if m:
                self.url = m.group(0)
                break
        if not self.url:
            self.stop()
            raise RuntimeError(f"tendril-relay did not start: {seen}")
        self.drain = threading.Thread(target=self._drain, daemon=True)
        self.drain.start()

    def _drain(self) -> None:
        for _ in self.proc.stdout:
            pass

    def stop(self) -> None:
        self.proc.kill()
        self.proc.wait()
        if getattr(self, "drain", None) is not None:
            self.drain.join(5)
        self.proc.stdout.close()


def relay_key(endpoint: "tendril.Endpoint") -> str:
    return json.loads(endpoint.info_json())["relay_pub"]


def seed_pub_b64(seed: bytes) -> str:
    """The Ed25519 public key of `seed` (RFC 8032), base64url without padding."""
    import base64
    import hashlib

    p = 2**255 - 19
    d = -121665 * pow(121666, p - 2, p) % p

    def recover_x(y: int) -> int:
        xx = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
        x = pow(xx, (p + 3) // 8, p)
        if (x * x - xx) % p:
            x = x * pow(2, (p - 1) // 4, p) % p
        return p - x if x % 2 else x

    def add(a, b):
        (x1, y1), (x2, y2) = a, b
        t = d * x1 * x2 * y1 * y2
        return (
            (x1 * y2 + x2 * y1) * pow(1 + t, p - 2, p) % p,
            (y1 * y2 + x1 * x2) * pow(1 - t, p - 2, p) % p,
        )

    by = 4 * pow(5, p - 2, p) % p
    base = (recover_x(by), by)
    scalar = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    scalar = (scalar & ((1 << 254) - 8)) | (1 << 254)
    point = (0, 1)
    for bit in range(255, -1, -1):
        point = add(point, point)
        if (scalar >> bit) & 1:
            point = add(point, base)
    encoded = (point[1] | ((point[0] & 1) << 255)).to_bytes(32, "little")
    return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode()


class StallingServer:
    """Accepts TCP and never answers, so a dial hangs until the client gives up."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.accepted = threading.Event()
        self.closed = []
        self.conns = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.accepted.set()
            done = threading.Event()
            self.closed.append(done)
            self.conns.append(conn)
            threading.Thread(target=self._watch, args=(conn, done), daemon=True).start()

    @staticmethod
    def _watch(conn: socket.socket, done: threading.Event) -> None:
        try:
            while conn.recv(4096):
                pass
        except OSError:
            pass
        done.set()

    def stop(self) -> None:
        self.sock.close()
        for conn in self.conns:
            conn.close()


class MeetingVectorsTest(unittest.TestCase):
    def test_derivation_vectors_through_host_and_url_helpers(self) -> None:
        self.assertGreaterEqual(len(MEETING["derivations"]), 10)
        for v in MEETING["derivations"]:
            if v["relay_host_input_kind"] == "url":
                pub = tendril.meeting_mailbox_pub_for_url(v["code"], v["relay_host_input"], v["epoch"])
            else:
                pub = tendril.meeting_mailbox_pub(v["code"], v["relay_host_input"], v["epoch"])
            self.assertIsInstance(pub, bytes, v["name"])
            self.assertEqual(pub.hex(), v["mailbox_pub_hex"], v["name"])

    def test_rejection_vectors_carry_their_stable_codes(self) -> None:
        for v in MEETING["rejections"]:
            with self.assertRaises(tendril.MeetingError) as ctx:
                tendril.meeting_mailbox_pub(v["code"], "relay.example.com", 2000000)
            self.assertEqual(ctx.exception.code, v["expected_error"], v["name"])
        for v in MEETING["host_rejections"]:
            fn = (
                tendril.meeting_mailbox_pub_for_url
                if v["input_kind"] == "url"
                else tendril.meeting_mailbox_pub
            )
            with self.assertRaises(tendril.MeetingError) as ctx:
                fn("TND-4F9K-22XQ-8N3P", v["relay_host_input"], 2000000)
            self.assertEqual(ctx.exception.code, v["expected_error"], v["name"])

    def test_meeting_error_is_a_runtime_error(self) -> None:
        self.assertTrue(issubclass(tendril.MeetingError, RuntimeError))

    def test_bad_epoch_is_refused(self) -> None:
        for epoch in (-1, 2**64):
            with self.assertRaises(OverflowError):
                tendril.meeting_mailbox_pub("TND-4F9K-22XQ-8N3P", "relay.example.com", epoch)

    def test_no_secret_material_is_exported(self) -> None:
        names = dir(tendril) + dir(tendril.Endpoint)
        for name in names:
            self.assertIsNone(
                re.search(r"meeting_key|mailbox_sk|mailbox_seed|for_vectors", name), name
            )

    def test_derivation_releases_the_gil(self) -> None:
        ticks = []
        stop = threading.Event()

        def spin() -> None:
            while not stop.is_set():
                ticks.append(time.monotonic())
                time.sleep(0.001)

        t = threading.Thread(target=spin)
        t.start()
        try:
            time.sleep(0.05)
            before = len(ticks)
            started = time.monotonic()
            tendril.meeting_mailbox_pub("TND-4F9K-22XQ-8N3P", "relay.example.com", 2000000)
            elapsed = time.monotonic() - started
            during = len([x for x in ticks if started <= x <= started + elapsed])
        finally:
            stop.set()
            t.join()
        self.assertGreater(before, 0)
        self.assertGreater(during, 3, "another thread ran while Argon2id derived")


class MeetingEndToEndTest(unittest.TestCase):
    def test_host_opens_client_pairs_and_confirm_needs_the_sas(self) -> None:
        host = tendril.Endpoint(None, "meeting-host")
        client = tendril.Endpoint(None, "meeting-client")
        relay = Relay(relay_key(host))
        try:
            opened = host.open_meeting(relay.url, expected_host="127.0.0.1")
            self.assertRegex(opened["meeting_id"], r"^[0-9a-f]{32}$")
            self.assertRegex(opened["code"], r"^TND-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$")
            self.assertEqual(opened["admission"], "ticket")
            self.assertEqual(opened["expires_at"] - opened["issued_at"], 900)
            self.assertIn(len(opened["epochs"]), (2, 3))

            paired = client.pair_meeting(
                relay.url, opened["code"], expected_host="127.0.0.1", name="phone", kind="mobile"
            )
            self.assertEqual(paired["host_id"], "meeting-host")
            self.assertEqual(paired["host_device_id"], json.loads(host.info_json())["device_id"])
            self.assertEqual(paired["state"], "pending")

            event = host.wait_meeting(opened["meeting_id"], 20000)
            self.assertEqual(event["event"], "paired")
            self.assertEqual(event["sas"], paired["sas"])
            self.assertEqual(event["peer_id"], json.loads(client.info_json())["device_id"])

            with self.assertRaises(Exception):
                host.confirm_peer(event["peer_id"])
            with self.assertRaises(Exception):
                host.confirm_peer(event["peer_id"], "000-000")
            host.confirm_peer(event["peer_id"], event["sas"])
            with self.assertRaises(Exception):
                client.confirm_peer(paired["host_id"])
            client.confirm_peer(paired["host_id"], paired["sas"])

            routes = json.loads(client.peer_routes(paired["host_id"]))
            self.assertEqual(routes["routes"], [], "a meeting pairing persists no route")

            with self.assertRaises(tendril.MeetingError) as ctx:
                host.wait_meeting(opened["meeting_id"], 300)
            self.assertEqual(ctx.exception.code, "timeout")
            host.close_meeting(opened["meeting_id"])
            with self.assertRaises(tendril.MeetingError) as ctx:
                host.wait_meeting(opened["meeting_id"], 100)
            self.assertEqual(ctx.exception.code, "meeting_not_found")
        finally:
            host.close()
            client.close()
            relay.stop()

    def test_state_directories_keep_the_sas_requirement_across_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as host_dir, tempfile.TemporaryDirectory() as cli_dir:
            host = tendril.Endpoint(host_dir, "stored-host")
            client = tendril.Endpoint(cli_dir, "stored-client")
            relay = Relay(relay_key(host))
            try:
                opened = host.open_meeting(relay.url, expected_host="127.0.0.1")
                paired = client.pair_meeting(relay.url, opened["code"], expected_host="127.0.0.1")
                event = host.wait_meeting(opened["meeting_id"], 20000)
                host.close()
                client.close()
                host = tendril.Endpoint(host_dir, "stored-host")
                client = tendril.Endpoint(cli_dir, "stored-client")
                with self.assertRaises(Exception):
                    host.confirm_peer(event["peer_id"])
                host.confirm_peer(event["peer_id"], event["sas"])
                with self.assertRaises(Exception):
                    client.confirm_peer(paired["host_id"])
                client.confirm_peer(paired["host_id"], paired["sas"])
            finally:
                host.close()
                client.close()
                relay.stop()

    def test_dedicated_issuer_seed_signs_the_tickets(self) -> None:
        seed = os.urandom(32)
        host = tendril.Endpoint(None, "seed-host")
        client = tendril.Endpoint(None, "seed-client")
        other = tendril.Endpoint(None, "other-host")
        relay = Relay(seed_pub_b64(seed))
        try:
            opened = host.open_meeting(
                relay.url, expected_host="127.0.0.1", issuer_seed=seed, ttl_secs=300
            )
            self.assertEqual(opened["expires_at"] - opened["issued_at"], 300)
            client.pair_meeting(relay.url, opened["code"], expected_host="127.0.0.1")
            self.assertEqual(host.wait_meeting(opened["meeting_id"], 20000)["event"], "paired")
            with self.assertRaises(tendril.MeetingError) as ctx:
                other.open_meeting(relay.url, expected_host="127.0.0.1")
            self.assertEqual(ctx.exception.code, "meeting_relay_unsupported")
        finally:
            host.close()
            client.close()
            other.close()
            relay.stop()

    def test_relay_without_delegated_tickets_reveals_no_code(self) -> None:
        host = tendril.Endpoint(None, "old-relay-host")
        relay = Relay(relay_key(host), meeting=False)
        try:
            with self.assertRaises(tendril.MeetingError) as ctx:
                host.open_meeting(relay.url, expected_host="127.0.0.1")
            self.assertEqual(ctx.exception.code, "meeting_relay_unsupported")
        finally:
            host.close()
            relay.stop()

    def test_wrong_code_and_refused_inputs(self) -> None:
        host = tendril.Endpoint(None, "wrong-host")
        client = tendril.Endpoint(None, "wrong-client")
        relay = Relay(relay_key(host))
        try:
            def code_of(fn, *args, **kwargs) -> str:
                with self.assertRaises(tendril.MeetingError) as ctx:
                    fn(*args, **kwargs)
                return ctx.exception.code

            self.assertEqual(
                code_of(client.pair_meeting, relay.url, "TND-4F9K-22XQ-8N3P", expected_host="127.0.0.1"),
                "meeting_not_found",
            )
            self.assertEqual(
                code_of(client.pair_meeting, relay.url, "TND-4F9K-22XQ", expected_host="127.0.0.1"),
                "pairing_code_invalid",
            )
            for url in (
                "wss://relay.example.com/v2/relay",
                "wss://relay.example.com/other",
                "wss://relay.example.com/v1/relay#key",
                "relay:wss://relay.example.com/v1/relay",
                "ws://relay.example.com/v1/relay",
            ):
                self.assertEqual(
                    code_of(client.pair_meeting, url, "TND-4F9K-22XQ-8N3P"),
                    "invalid_pairing_uri",
                    url,
                )
            self.assertEqual(
                code_of(host.open_meeting, "wss://relay.example.com/v2/relay"),
                "invalid_pairing_uri",
            )
            self.assertEqual(code_of(host.wait_meeting, "0" * 32, 100), "meeting_not_found")
            host.close_meeting("0" * 32)
        finally:
            host.close()
            client.close()
            relay.stop()

    def test_open_and_pair_release_the_gil(self) -> None:
        host = tendril.Endpoint(None, "gil-host")
        client = tendril.Endpoint(None, "gil-client")
        relay = Relay(relay_key(host))
        ticks = []
        stop = threading.Event()

        def spin() -> None:
            while not stop.is_set():
                ticks.append(time.monotonic())
                time.sleep(0.001)

        t = threading.Thread(target=spin)
        t.start()
        try:
            started = time.monotonic()
            opened = host.open_meeting(relay.url, expected_host="127.0.0.1")
            client.pair_meeting(relay.url, opened["code"], expected_host="127.0.0.1")
            host.wait_meeting(opened["meeting_id"], 20000)
            elapsed = time.monotonic() - started
            during = len([x for x in ticks if started <= x <= started + elapsed])
            self.assertGreater(during, 20, "another thread ran during the blocking calls")
        finally:
            stop.set()
            t.join()
            host.close()
            client.close()
            relay.stop()


class MeetingCancellationTest(unittest.TestCase):
    def test_interrupt_during_open_drops_the_future_and_closes_connections(self) -> None:
        host = tendril.Endpoint(None, "interrupt-open")
        stall = StallingServer()
        try:
            threading.Timer(0.5, _thread.interrupt_main).start()
            with self.assertRaises(KeyboardInterrupt):
                host.open_meeting(f"ws://127.0.0.1:{stall.port}/v1/relay")
            self.assertTrue(stall.accepted.is_set(), "the host dialed the relay")
            for done in stall.closed:
                self.assertTrue(done.wait(5), "a connection of the interrupted open stayed open")
        finally:
            stall.stop()
            host.close()

    def test_interrupt_during_pair_drops_the_dial(self) -> None:
        client = tendril.Endpoint(None, "interrupt-pair")
        stall = StallingServer()
        try:
            threading.Timer(0.5, _thread.interrupt_main).start()
            with self.assertRaises(KeyboardInterrupt):
                client.pair_meeting(
                    f"ws://127.0.0.1:{stall.port}/v1/relay", "TND-4F9K-22XQ-8N3P"
                )
            self.assertTrue(stall.accepted.is_set(), "the client dialed the relay")
            for done in stall.closed:
                self.assertTrue(done.wait(5), "the interrupted dial stayed open")
        finally:
            stall.stop()
            client.close()

    def test_interrupt_during_wait_raises_and_keeps_the_meeting(self) -> None:
        host = tendril.Endpoint(None, "interrupt-wait")
        relay = Relay(relay_key(host))
        try:
            opened = host.open_meeting(relay.url, expected_host="127.0.0.1")
            threading.Timer(0.5, _thread.interrupt_main).start()
            started = time.monotonic()
            with self.assertRaises(KeyboardInterrupt):
                host.wait_meeting(opened["meeting_id"], 60000)
            self.assertLess(time.monotonic() - started, 10)
            with self.assertRaises(tendril.MeetingError) as ctx:
                host.wait_meeting(opened["meeting_id"], 100)
            self.assertEqual(ctx.exception.code, "timeout", "the meeting survives an interrupted wait")
        finally:
            host.close()
            relay.stop()

    def test_meetings_on_one_relay_share_one_book_and_its_quota(self) -> None:
        host = tendril.Endpoint(None, "quota-host")
        relay = Relay(relay_key(host))
        try:
            ids = [
                host.open_meeting(relay.url, expected_host="127.0.0.1")["meeting_id"]
                for _ in range(4)
            ]
            with self.assertRaises(tendril.MeetingError) as ctx:
                host.open_meeting(relay.url, expected_host="127.0.0.1")
            self.assertEqual(ctx.exception.code, "meeting_quota_exhausted")
            host.close_meeting(ids[0])
            host.open_meeting(relay.url, expected_host="127.0.0.1")
        finally:
            host.close()
            relay.stop()

    def test_closing_the_endpoint_fails_an_in_flight_wait(self) -> None:
        host = tendril.Endpoint(None, "close-wait")
        relay = Relay(relay_key(host))
        try:
            opened = host.open_meeting(relay.url, expected_host="127.0.0.1")
            threading.Timer(0.3, host.close).start()
            with self.assertRaises(tendril.MeetingError) as ctx:
                host.wait_meeting(opened["meeting_id"], 60000)
            self.assertEqual(ctx.exception.code, "closed")
        finally:
            host.close()
            relay.stop()


if __name__ == "__main__":
    unittest.main()
