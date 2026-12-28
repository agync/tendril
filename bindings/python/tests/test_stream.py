"""Byte stream sessions: `tendril.Stream` over both wires."""

from __future__ import annotations

import hashlib
import io
import json
import signal
import threading
import time
import unittest

import tendril
from test_peers import PeersTestCase

HOST = "stream-host"
CAP = "notes.sync"
ACCEPT = '{"accept_streams": true}'


class Call:
    """One blocking call in a thread."""

    def __init__(self, fn, *args, **kwargs) -> None:
        self.result = None
        self.error: BaseException | None = None

        def run() -> None:
            try:
                self.result = fn(*args, **kwargs)
            except BaseException as err:  # noqa: BLE001 - read by the test
                self.error = err

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def join(self, timeout: float = 60.0) -> None:
        self.thread.join(timeout)
        if self.thread.is_alive():
            raise AssertionError("the call did not return")

    def done(self, timeout: float = 60.0):
        self.join(timeout)
        if self.error is not None:
            raise self.error
        return self.result

    def failed(self, timeout: float = 60.0) -> BaseException:
        self.join(timeout)
        if self.error is None:
            raise AssertionError(f"the call returned {self.result!r}")
        return self.error


def pattern(size: int, seed: int) -> bytes:
    block = hashlib.shake_256(bytes([seed])).digest(65537)
    return (block * (size // len(block) + 1))[:size]


class Interrupted(BaseException):
    """What the signal handler of `SignalTest` raises."""


def wait_failed(stream) -> OSError:
    """Waits until the stream has failed, without reading: an empty write takes nothing."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            stream.write(b"")
        except OSError as err:
            return err
        time.sleep(0.01)
    raise AssertionError("the stream did not fail")


def read_digest(stream, chunk: int = 50_000) -> tuple[int, str]:
    digest, total = hashlib.sha256(), 0
    buffer = bytearray(chunk)
    while True:
        count = stream.readinto(buffer)
        if not count:
            return total, digest.hexdigest()
        digest.update(memoryview(buffer)[:count])
        total += count


def read_exactly(stream, size: int) -> bytes:
    got = bytearray()
    while len(got) < size:
        chunk = stream.read(size - len(got))
        if not chunk:
            break
        got += chunk
    return bytes(got)


class StreamCase(PeersTestCase):
    def link(self, wire: int = 1, *, store: bool = True, config: str | None = ACCEPT):
        """A paired host and client; the host accepts streams unless `config` is `None`."""
        host = self.endpoint(self.state_dir() if store else None, HOST)
        cli = self.endpoint(self.state_dir() if store else None, "stream-cli")
        if config is not None:
            host.configure_transports_json(config)
        addr = host.serve_direct("127.0.0.1:0")
        device_id, sas = self.pair(host, cli, addr, wire)
        host.confirm_peer(device_id, sas)
        cli.confirm_peer(HOST, sas)
        return host, cli, addr, device_id

    def sessions(self, host, cli, addr: str, wire: int = 1, *, stream: bool = True):
        accept = host.accept_session if wire == 1 else host.accept_v2
        accepted = Call(accept, 15000)
        connect = cli.connect if wire == 1 else cli.connect_v2
        dialed = connect(addr, HOST, stream=stream)
        return dialed, accepted.done()

    def open_both(self, dialed, accepted, host_args=None, cli_args=None):
        host_open = Call(accepted.open_stream, **(host_args or {}))
        client = dialed.open_stream(**(cli_args or {}))
        server = host_open.done()
        self.addCleanup(client.abort)
        self.addCleanup(server.abort)
        return client, server

    def streams(self, wire: int = 1, *, store: bool = True, **open_args):
        host, cli, addr, device_id = self.link(wire, store=store)
        dialed, accepted = self.sessions(host, cli, addr, wire)
        client, server = self.open_both(dialed, accepted, **open_args)
        return host, cli, device_id, client, server

    def assert_code(self, code: str, call, *args, kind=RuntimeError) -> BaseException:
        with self.assertRaises(kind) as ctx:
            call(*args)
        self.assertEqual(getattr(ctx.exception, "code", None), code, str(ctx.exception))
        return ctx.exception


class TransferTest(StreamCase):
    def test_eight_mib_each_way(self) -> None:
        size = 8 * 1024 * 1024
        for wire, store in ((1, True), (2, True), (1, False), (2, False)):
            with self.subTest(wire=wire, store=store):
                _, _, device_id, client, server = self.streams(wire, store=store)
                self.assertEqual((client.peer_id, server.peer_id), (HOST, device_id))
                up, down = pattern(size, 1), pattern(size, 2)

                def send(stream, data):
                    stream.writelines([data])
                    stream.shutdown_write()

                calls = [
                    Call(send, client, up),
                    Call(send, server, down),
                    Call(read_digest, server),
                    Call(read_digest, client),
                ]
                for call in calls[:2]:
                    call.done()
                for call, data in zip(calls[2:], (up, down)):
                    self.assertEqual(
                        call.done(), (size, hashlib.sha256(data).hexdigest())
                    )
                closing = Call(server.close)
                client.close()
                closing.done()
                self.assertTrue(client.closed)

    def test_half_close(self) -> None:
        _, _, _, client, server = self.streams()
        client.writelines([b"request"])
        client.shutdown_write()
        with self.assertRaises(BrokenPipeError):
            client.write(b"late")
        self.assertEqual(server.read(), b"request")
        self.assertEqual(server.read(10), b"")
        server.writelines([b"reply"])
        closing = Call(server.close)
        self.assertEqual(client.read(), b"reply")
        client.close()
        closing.done()
        with self.assertRaises(ValueError):
            client.read(1)


class TimeoutTest(StreamCase):
    def test_a_read_timeout_loses_nothing(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                _, _, _, client, server = self.streams(wire)
                client.settimeout(0.2)
                buffer = bytearray(16)
                with self.assertRaises(TimeoutError) as ctx:
                    client.readinto(buffer)
                self.assertIsNone(getattr(ctx.exception, "code", None))
                server.writelines([b"first"])
                client.settimeout(30)
                self.assertEqual(client.read(1), b"f")
                # A limit of 0 still tries once: the rest came with the first byte.
                client.settimeout(0)
                self.assertEqual(read_exactly(client, 4), b"irst")
                with self.assertRaises(TimeoutError):
                    client.read(1)

    def test_a_gathering_read_keeps_what_a_timeout_cut_short(self) -> None:
        _, _, _, client, server = self.streams()
        client.settimeout(1)
        server.writelines([b"abc"])
        with self.assertRaises(TimeoutError):
            client.readline()
        client.settimeout(30)
        server.writelines([b"def\nrest"])
        self.assertEqual(client.readline(), b"abcdef\n")
        client.settimeout(1)
        with self.assertRaises(TimeoutError):
            client.read()
        client.settimeout(30)
        server.writelines([b" of it"])
        server.shutdown_write()
        self.assertEqual(client.read(), b"rest of it")

    def test_a_second_reader_waits_for_its_turn(self) -> None:
        _, _, _, client, server = self.streams()
        buffer = bytearray(3)
        # The native call, so that `settimeout` below cannot reach this reader.
        first = Call(client._native.readinto, memoryview(buffer), None)
        time.sleep(0.2)
        client.settimeout(0.3)
        with self.assertRaises(TimeoutError):
            client.read(3)
        server.writelines([b"one"])
        self.assertEqual((first.done(), buffer), (3, b"one"))

    def test_a_write_timeout_accepts_exactly_what_it_reported(self) -> None:
        _, _, _, client, server = self.streams(host_args={"window": 65536})
        data = pattern(2 * 1024 * 1024, 3)
        client.settimeout(0.5)
        sent = 0
        with self.assertRaises(TimeoutError):
            while sent < len(data):
                sent += client.write(memoryview(data)[sent : sent + 100_000])
        self.assertLess(sent, len(data))
        reading = Call(read_digest, server)
        client.shutdown_write()
        self.assertEqual(
            reading.done(), (sent, hashlib.sha256(data[:sent]).hexdigest())
        )

    @unittest.skipUnless(hasattr(signal, "setitimer"), "needs setitimer")
    def test_ctrl_c_ends_a_blocked_read_and_loses_nothing(self) -> None:
        _, _, _, client, server = self.streams()

        def interrupt(*_):
            raise KeyboardInterrupt

        previous = signal.signal(signal.SIGALRM, interrupt)
        self.addCleanup(signal.signal, signal.SIGALRM, previous)
        signal.setitimer(signal.ITIMER_REAL, 0.3)
        started = time.monotonic()
        with self.assertRaises(KeyboardInterrupt):
            client.read(16)
        self.assertLess(time.monotonic() - started, 10)
        server.writelines([b"after"])
        client.settimeout(30)
        self.assertEqual(read_exactly(client, 5), b"after")


@unittest.skipUnless(hasattr(signal, "setitimer"), "needs setitimer")
class SignalTest(StreamCase):
    """A signal just before the bytes of a blocked call can move: nothing is lost or repeated."""

    def setUp(self) -> None:
        super().setUp()

        def interrupt(*_):
            raise Interrupted

        previous = signal.signal(signal.SIGALRM, interrupt)
        self.addCleanup(signal.signal, signal.SIGALRM, previous)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)

    def interrupted(self, peer_acts, round_: int, call, *args):
        """Runs `call` with a signal at 240 ms and `peer_acts` at 250 to 290 ms."""
        start = time.monotonic()

        def act():
            time.sleep(max(0, start + 0.250 + round_ % 5 * 0.01 - time.monotonic()))
            return peer_acts()

        peer = Call(act)
        result = None
        try:
            signal.setitimer(
                signal.ITIMER_REAL, max(0.001, start + 0.240 - time.monotonic())
            )
            try:
                result = call(*args)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
        except Interrupted:
            pass
        return result, peer.done()

    def test_a_read_loses_nothing(self) -> None:
        _, _, _, client, server = self.streams()
        client.settimeout(10)
        interrupts = 0
        for round_ in range(20):
            sent = b"round %02d" % round_
            got, _ = self.interrupted(
                lambda: server.writelines([sent]), round_, client.read, 8
            )
            interrupts += got is None
            got = got or b""
            self.assertEqual(got + read_exactly(client, 8 - len(got)), sent)
        self.assertGreater(interrupts, 0)

    def test_a_write_accepts_nothing_when_it_is_interrupted(self) -> None:
        _, _, _, client, server = self.streams(host_args={"window": 65536})
        data = pattern(8 * 1024 * 1024, 4)
        sent, received, interrupts = 0, bytearray(), 0

        def fill() -> None:
            nonlocal sent
            client.settimeout(0.5)
            with self.assertRaises(TimeoutError):
                while True:
                    sent += client.write(data[sent : sent + 50_000])
            client.settimeout(10)

        for round_ in range(10):
            fill()
            count, got = self.interrupted(
                lambda: read_exactly(server, 100_000),
                round_,
                lambda: client.write(data[sent : sent + 50_000]),
            )
            received += got
            interrupts += count is None
            sent += count or 0
        self.assertGreater(interrupts, 0)
        reading = Call(server.read)
        client.shutdown_write()
        received += reading.done()
        self.assertEqual(len(received), sent)
        self.assertEqual(
            hashlib.sha256(received).hexdigest(),
            hashlib.sha256(data[:sent]).hexdigest(),
        )


class RevokeTest(StreamCase):
    def open_and_wait(self, wire: int, store: bool):
        host, cli, device_id, client, server = self.streams(wire, store=store)
        # Just after a check of the once a second guard: only the roster signal is fast now.
        # A late wake here weakens the fastest-revoke check, never fails it.
        time.sleep(1.15)
        return host, cli, device_id, client, server

    def assert_revoked(self, call: Call, since: float) -> float:
        err = call.failed(10)
        took = time.monotonic() - since
        self.assertIsInstance(err, PermissionError, repr(err))
        self.assertEqual(err.code, "peer_revoked")
        return took

    def test_a_revoke_ends_a_blocked_read(self) -> None:
        store_less = []
        for wire in (1, 2):
            for store in (True, False):
                for by_host in (True, False):
                    with self.subTest(wire=wire, store=store, by_host=by_host):
                        host, cli, device_id, client, server = self.open_and_wait(
                            wire, store
                        )
                        endpoint, peer, stream, other = (
                            (host, device_id, server, client)
                            if by_host
                            else (cli, HOST, client, server)
                        )
                        reading = Call(stream.read, 100)
                        time.sleep(0.02)
                        since = time.monotonic()
                        endpoint.revoke_peer(peer)
                        took = self.assert_revoked(reading, since)
                        if not store:
                            store_less.append(took)
                        try:
                            other.write(b"too late")
                        except OSError:
                            pass
                        self.assert_code(
                            "peer_revoked", stream.read, 100, kind=PermissionError
                        )
        # Without the roster signal every one waits for the once a second check. One of four
        # is enough, so a loaded machine can delay the others.
        self.assertLess(min(store_less), 0.6, store_less)

    def test_nothing_unread_is_readable_after_a_revoke(self) -> None:
        for wire in (1, 2):
            for store in (True, False):
                with self.subTest(wire=wire, store=store):
                    host, _, device_id, client, server = self.streams(wire, store=store)
                    client.writelines([b"first\nsecret"])
                    self.assertEqual(server.readline(), b"first\n")
                    host.revoke_peer(device_id)
                    self.assertEqual(wait_failed(server).code, "peer_revoked")
                    self.assert_code(
                        "peer_revoked", server.read, 100, kind=PermissionError
                    )

    def test_bytes_kept_by_a_timeout_do_not_survive_a_revoke(self) -> None:
        host, _, device_id, client, server = self.streams()
        client.writelines([b"secret"])
        server.settimeout(0.5)
        with self.assertRaises(TimeoutError):
            server.readline()
        host.revoke_peer(device_id)
        self.assertEqual(wait_failed(server).code, "peer_revoked")
        self.assert_code("peer_revoked", server.read, 100, kind=PermissionError)


class SessionTest(StreamCase):
    def test_a_required_capability(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                host, cli, addr, _ = self.link(wire)
                dialed, accepted = self.sessions(host, cli, addr, wire)
                host_open = Call(accepted.open_stream, required_cap=CAP)
                self.assert_code("stream_denied", dialed.open_stream)
                err = host_open.failed()
                self.assertEqual(getattr(err, "code", None), "stream_denied", repr(err))

                dialed, accepted = self.sessions(host, cli, addr, wire)
                accepted.grant([CAP], ttl_secs=600)
                client, server = self.open_both(
                    dialed, accepted, host_args={"required_cap": CAP}
                )
                client.writelines([b"ok"])
                self.assertEqual(read_exactly(server, 2), b"ok")

    def test_a_host_without_the_option_has_no_streams(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                host, cli, addr, _ = self.link(wire, config=None)
                accept = host.accept_session if wire == 1 else host.accept_v2
                options = json.dumps({"wire": wire, "endpoint": addr, "stream": True})
                for connect in (
                    lambda: (cli.connect if wire == 1 else cli.connect_v2)(
                        addr, HOST, stream=True
                    ),
                    lambda: cli.connect_with_options(HOST, options),
                ):
                    accepted = Call(accept, 15000)
                    self.assert_code("stream_unsupported", connect)
                    accepted.join()

    def test_message_and_stream_sessions_stay_apart(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                host, cli, addr, _ = self.link(wire)
                dialed, accepted = self.sessions(host, cli, addr, wire, stream=False)
                self.assertEqual((dialed.is_stream, accepted.is_stream), (False, False))
                self.assert_code("stream_not_negotiated", dialed.open_stream)
                dialed.send_data(b"a message")
                self.assertEqual(json.loads(accepted.poll_event(5000))["event"], "data")

                dialed, accepted = self.sessions(host, cli, addr, wire)
                self.assertEqual((dialed.is_stream, accepted.is_stream), (True, True))
                for session in (dialed, accepted):
                    self.assert_code("stream_session", session.send_data, b"a message")
                self.open_both(dialed, accepted)
                self.assert_code("stream_already_open", dialed.open_stream)

    def test_options_out_of_bounds_are_refused(self) -> None:
        host, cli, addr, _ = self.link()
        dialed, accepted = self.sessions(host, cli, addr)
        for bad in (
            {"window": 1},
            {"window": -1},
            {"window": 65536.5},
            {"window": float("nan")},
            {"window": 1 << 40},
            {"max_send_window": -1},
            {"max_send_window": 1 << 30},
            {"keepalive": 0.5},
            {"keepalive": -1},
            {"keepalive": float("nan")},
            {"keepalive": 1e300},
            {"keepalive": 10**400},
            {"timeout": 0.1},
            {"timeout": float("nan")},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(RuntimeError) as ctx:
                    dialed.open_stream(**bad)
                self.assertEqual(ctx.exception.code, "stream_invalid_config")
        client, server = self.open_both(
            dialed, accepted, host_args={"keepalive": 0}, cli_args={"keepalive": 1.5}
        )
        for bad in (-1, float("inf"), float("nan"), 1e300):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    client.settimeout(bad)
        for bad in (-1, 120.5, float("inf"), float("nan"), 1e300):
            with self.subTest(linger=bad):
                with self.assertRaises(ValueError) as ctx:
                    client.close(bad)
                self.assertEqual(ctx.exception.code, "stream_invalid_config")
        # Refused before anything changed: the stream still works, both ways.
        self.assertFalse(client.closed)
        client.writelines([b"still"])
        server.writelines([b"open"])
        self.assertEqual(read_exactly(server, 5), b"still")
        self.assertEqual(read_exactly(client, 4), b"open")
        with self.assertRaises(TypeError):
            client.readinto(b"read only")
        for config in (
            '{"max_streams": 0}',
            '{"max_streams": 4097}',
            '{"max_streams": 2, "max_streams_per_peer": 3}',
        ):
            with self.assertRaises(ValueError):
                host.configure_transports_json(config)

    def test_a_host_limits_the_streams_of_one_peer(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                config = '{"accept_streams": true, "max_streams_per_peer": 1}'
                host, cli, addr, _ = self.link(wire, config=config)
                dialed, accepted = self.sessions(host, cli, addr, wire)
                self.open_both(dialed, accepted)
                accept = host.accept_session if wire == 1 else host.accept_v2
                over = Call(accept, 15000)
                connect = cli.connect if wire == 1 else cli.connect_v2

                def second():
                    connect(addr, HOST, stream=True).open_stream()

                self.assert_code("stream_busy", second)
                err = over.failed()
                self.assertEqual(
                    getattr(err, "code", None), "capacity_exceeded", repr(err)
                )


class FileTest(StreamCase):
    def test_buffered_wrappers(self) -> None:
        _, _, _, client, server = self.streams()
        pair = io.BufferedRWPair(client, client)
        reader = io.BufferedReader(server)
        pair.write(b"line one\nline two\n" + b"x" * 200_000)
        pair.flush()
        self.assertEqual(reader.readline(), b"line one\n")
        self.assertEqual(reader.readline(), b"line two\n")
        self.assertEqual(reader.read(200_000), b"x" * 200_000)
        server.writelines([b"answer\n"])
        self.assertEqual(pair.readline(), b"answer\n")
        closing = Call(reader.close)
        pair.close()
        closing.done()
        self.assertTrue(client.closed and server.closed)

    def test_close_and_abort_end_a_read_of_another_thread(self) -> None:
        _, _, _, client, server = self.streams()

        def serve():
            server.read()
            server.close()

        serving = Call(serve)
        reading = Call(client.read, 100)
        time.sleep(0.2)
        client.close()
        self.assert_ended_by_close(reading)
        serving.done()

        _, _, _, client, server = self.streams()
        reading = Call(client.read, 100)
        time.sleep(0.2)
        client.abort()
        self.assert_ended_by_close(reading)
        self.assert_code("stream_reset", server.read, 100, kind=ConnectionResetError)

    def assert_ended_by_close(self, reading: Call) -> None:
        err = reading.failed(30)
        # `ValueError`: the close came before the thread got into the read.
        if not isinstance(err, ValueError):
            self.assertIsInstance(err, BrokenPipeError, repr(err))
            self.assertEqual(err.code, "stream_closed")

    def test_close_times_out_when_the_peer_stays(self) -> None:
        _, _, _, client, server = self.streams()
        err = self.assert_code("stream_timeout", client.close, 0.5, kind=TimeoutError)
        self.assertTrue(client.closed, repr(err))
        self.assertEqual(wait_failed(server).code, "stream_reset")
        self.assert_code("stream_reset", server.read, 100, kind=ConnectionResetError)

    def test_a_with_block_keeps_its_own_error(self) -> None:
        _, _, _, client, server = self.streams()
        server.abort()
        with self.assertRaises(KeyError):
            with client:
                raise KeyError("the block's own")
        self.assertTrue(client.closed)

    def test_a_with_block_that_raises_aborts(self) -> None:
        _, _, _, client, server = self.streams()
        reading = Call(server.read)
        with self.assertRaises(KeyError):
            with client:
                client.writelines([b"half a mess"])
                raise KeyError("the block's own")
        err = reading.failed()
        self.assertIsInstance(err, ConnectionResetError, repr(err))
        self.assertEqual(err.code, "stream_reset")
        self.assertTrue(client.closed)

    def test_a_dropped_stream_is_reset(self) -> None:
        host, cli, addr, _ = self.link()
        dialed, accepted = self.sessions(host, cli, addr)
        opening = Call(accepted.open_stream)
        client = dialed.open_stream()
        server = opening.done()
        self.addCleanup(server.abort)
        started = time.monotonic()
        del client
        self.assert_code("stream_reset", server.read, 100, kind=ConnectionResetError)
        self.assertLess(time.monotonic() - started, 10)


if __name__ == "__main__":
    unittest.main()
