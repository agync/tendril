"""Grants delivered on an open session, kept by the client and presented again."""

import json
import threading
import time
import unittest

from test_peers import PeersTestCase

CAPS = ["notes.sync"]


def next_grant(session) -> dict:
    """The grant of the next `grant_updated` event."""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        event = json.loads(session.poll_event(1000))
        if event.get("event") == "grant_updated":
            return event["grant"]
        if event["status"] == "eof":
            break
    raise AssertionError("no grant_updated event")


class GrantTest(PeersTestCase):
    def paired(self, wire: int, cli_dir: str | None):
        host = self.endpoint(self.state_dir(), f"grant-host-{wire}")
        cli = self.endpoint(cli_dir, f"grant-cli-{wire}")
        addr = host.serve_direct("127.0.0.1:0")
        device_id, sas = self.pair(host, cli, addr, wire)
        host.confirm_peer(device_id, sas)
        cli.confirm_peer(f"grant-host-{wire}", sas)
        return host, cli, addr, device_id

    def open(self, host, wire: int, connect):
        """Runs `connect` against one accept call; returns (dialed, accepted)."""
        accept = host.accept_session if wire == 1 else host.accept_v2
        holder: dict = {}
        thread = threading.Thread(target=lambda: holder.update(sess=accept(10000)))
        thread.start()
        dialed = connect()
        thread.join(timeout=15)
        return dialed, holder["sess"]

    def allowed_on_reconnect(self, host, wire: int, connect) -> bool:
        dialed, accepted = self.open(host, wire, connect)
        allowed = accepted.authorize("notes.sync")
        dialed.close()
        return allowed

    def test_a_delivered_grant_is_kept_and_presented(self) -> None:
        for wire in (1, 2):
            for with_state_dir in (True, False):
                with self.subTest(wire=wire, with_state_dir=with_state_dir):
                    cli_dir = self.state_dir() if with_state_dir else None
                    host, cli, addr, _ = self.paired(wire, cli_dir)
                    host_id = f"grant-host-{wire}"
                    connect = "connect" if wire == 1 else "connect_v2"
                    dialed, accepted = self.open(
                        host, wire, lambda: getattr(cli, connect)(addr, host_id)
                    )
                    self.assertFalse(accepted.authorize("notes.sync"))
                    grant = json.loads(accepted.grant(CAPS, ttl_secs=600))
                    self.assertTrue(accepted.authorize("notes.sync"))
                    self.assertEqual(next_grant(dialed)["nonce"], grant["nonce"])
                    dialed.close()

                    if cli_dir is not None:
                        cli.close()
                        cli = self.endpoint(cli_dir, None)

                    def again(skip: bool, endpoint=addr):
                        return lambda: getattr(cli, connect)(
                            endpoint, host_id, skip_held_grant=skip
                        )

                    def with_options(keys: dict, **kwargs):
                        options = json.dumps({"wire": wire, "endpoint": addr, **keys})
                        return lambda: cli.connect_with_options(host_id, options, **kwargs)

                    self.assertTrue(self.allowed_on_reconnect(host, wire, again(False)))
                    self.assertFalse(self.allowed_on_reconnect(host, wire, again(True)))
                    self.assertTrue(self.allowed_on_reconnect(host, wire, again(False)))
                    # No endpoint: the stored route of the host is dialed.
                    cli.set_peer_routes(host_id, json.dumps([addr]))
                    self.assertTrue(self.allowed_on_reconnect(host, wire, again(False, None)))
                    self.assertTrue(self.allowed_on_reconnect(host, wire, with_options({})))
                    for skipping in (
                        with_options({"skip_held_grant": True}),
                        with_options({}, skip_held_grant=True),
                    ):
                        self.assertFalse(self.allowed_on_reconnect(host, wire, skipping))

    def test_grant_failures_carry_their_codes(self) -> None:
        for wire in (1, 2):
            with self.subTest(wire=wire):
                host, cli, addr, device_id = self.paired(wire, None)
                connect = cli.connect if wire == 1 else cli.connect_v2
                dialed, accepted = self.open(
                    host, wire, lambda: connect(addr, f"grant-host-{wire}")
                )

                # A dialed session mints nothing and the refusal has no code.
                with self.assertRaises(RuntimeError) as ctx:
                    dialed.grant(CAPS)
                self.assertIsNone(getattr(ctx.exception, "code", None), str(ctx.exception))

                def assert_grant_code(code: str, caps: list, ttl_secs: int = 600) -> None:
                    with self.assertRaises(RuntimeError) as ctx:
                        accepted.grant(caps, ttl_secs)
                    self.assertEqual(
                        getattr(ctx.exception, "code", None), code, str(ctx.exception)
                    )

                assert_grant_code("invalid_capability", ["no spaces"])
                assert_grant_code("invalid_timestamp", CAPS, 0)
                assert_grant_code("frame_too_large", ["notes.sync:" + "x" * 32768])
                self.assertFalse(accepted.authorize("notes.sync"))
                host.revoke_peer(device_id)
                assert_grant_code("peer_revoked", CAPS)
                dialed.close()


if __name__ == "__main__":
    unittest.main()
