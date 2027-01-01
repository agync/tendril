"""Revocable share link binding tests (`tendril://share`, ADR-0008)."""

import base64
import json
import tempfile
import threading
import unittest

import tendril


def _accept_in_thread(fn, *args) -> tuple[threading.Thread, dict]:
    holder: dict = {}

    def run() -> None:
        try:
            holder["res"] = fn(*args)
        except Exception as exc:  # noqa: BLE001 - surfaced by caller
            holder["err"] = exc

    t = threading.Thread(target=run)
    t.start()
    return t, holder


def _b64url_decode(raw: str) -> bytes:
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def _quiet_close(sess) -> None:
    try:
        sess.close()
    except RuntimeError:
        pass


class ShareLinkTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.host = tendril.Endpoint(f"{self._tmp.name}/host", "py-share-host")
        self.guest = tendril.Endpoint(f"{self._tmp.name}/guest", "py-share-guest")
        self.addCleanup(self.host.close)
        self.addCleanup(self.guest.close)

    def test_parse_share_uri_redacts_sk_and_validates_wrappers(self) -> None:
        addr = self.host.serve_direct("127.0.0.1:0")
        issued = json.loads(
            self.host.issue_share_uri(
                json.dumps(
                    {
                        "caps": ["fs.read:/pub/*"],
                        "label": "docs",
                        "advertise_local": True,
                    }
                )
            )
        )
        uri = issued["uri"]
        parsed = json.loads(tendril.parse_share_uri(uri))
        self.assertNotIn("sk", parsed)
        self.assertEqual(parsed["v"], 1)
        self.assertEqual(parsed["sid"], issued["share_id"])
        self.assertEqual(parsed["aud"], "any")
        self.assertEqual(parsed["ep"], [f"direct:{addr}"])

        wrapped_https = f"https://example.invalid/open#{uri}"
        self.assertEqual(json.loads(tendril.parse_share_uri(wrapped_https)), parsed)
        self.assertEqual(json.loads(tendril.parse_share_uri(f"#{uri}")), parsed)

        for bad in (
            "not a share uri",
            f"https://example.invalid/open?leak=tendril://share#{uri}",
            f"https://example.invalid/open?sk=secret#{uri}",
            f"https://example.invalid/open?%73%6b=secret#{uri}",
            uri.rsplit("&rq=", 1)[0],
            "tendril://share?v=1&host=h&sid=shr_0000000000000000"
            "&sk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            "&k=CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            "&sh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            "&ep=local%3A%2Ftmp%2Fx.sock&rq=1&rs=" + ("A" * 86),
        ):
            with self.subTest(bad=bad[:60]):
                with self.assertRaises(RuntimeError) as ctx:
                    tendril.parse_share_uri(bad)
                self.assertEqual(ctx.exception.code, "invalid_share_uri")

    def test_issue_list_withdraw_kick_and_rejections(self) -> None:
        addr = self.host.serve_direct("127.0.0.1:0")
        private = json.loads(
            self.host.issue_share_uri(json.dumps({"caps": ["fs.read:/pub/*"]}))
        )
        self.assertEqual(
            sorted(private),
            [
                "audience",
                "caps",
                "dropped",
                "expires_at",
                "qr_version_m",
                "route_seq",
                "share_id",
                "uri",
                "uri_len",
            ],
        )
        self.assertEqual(private["audience"], "any")
        self.assertEqual(private["caps"], ["fs.read:/pub/*"])
        self.assertEqual(json.loads(tendril.parse_share_uri(private["uri"]))["ep"], [])

        local = json.loads(
            self.host.issue_share_uri(
                json.dumps(
                    {
                        "caps": ["fs.read:/pub/*"],
                        "label": "lan-docs",
                        "ttl_secs": 300,
                        "advertise_local": True,
                    }
                )
            )
        )
        self.assertEqual(
            json.loads(tendril.parse_share_uri(local["uri"]))["ep"],
            [f"direct:{addr}"],
        )
        self.assertIsInstance(local["expires_at"], int)

        listed_raw = self.host.list_shares()
        self.assertNotIn("transport_seed", listed_raw)
        listed = json.loads(listed_raw)
        self.assertEqual(len(listed), 2)
        for row in listed:
            self.assertNotIn("sk", row)
            self.assertNotIn("transport_seed", row)
            self.assertIn("claimed_devices", row)

        for bad_caps in (
            [],
            ["pair.mint"],
            ["session.open"],
            ["roster.read"],
            ["group.admin"],
            ["share.redeem"],
        ):
            with self.subTest(bad_caps=bad_caps):
                with self.assertRaises(RuntimeError) as ctx:
                    self.host.issue_share_uri(json.dumps({"caps": bad_caps}))
                self.assertEqual(ctx.exception.code, "share_capability_disallowed")

        with self.assertRaises(RuntimeError) as ctx:
            self.host.issue_share_uri(
                json.dumps({"caps": ["fs.read:/pub/*"], "ttl_secs": 0})
            )
        self.assertEqual(ctx.exception.code, "invalid_share_uri")

        with self.assertRaises(RuntimeError) as ctx:
            self.host.withdraw_share("shr_0000000000000000")
        self.assertEqual(ctx.exception.code, "share_not_found")

        with self.assertRaises(RuntimeError) as ctx:
            self.host.kick_share_device("shr_0000000000000000", "dev-unknown")
        self.assertEqual(ctx.exception.code, "share_not_found")

        with self.assertRaises(RuntimeError) as ctx:
            self.host.kick_share_device(local["share_id"], "dev-unknown")
        self.assertEqual(ctx.exception.code, "peer_not_found")

        self.host.withdraw_share(private["share_id"])
        remaining = [r["share_id"] for r in json.loads(self.host.list_shares())]
        self.assertEqual(remaining, [local["share_id"]])

    def test_live_loopback_connect_share_and_withdrawal_cutoff(self) -> None:
        self.host.serve_direct("127.0.0.1:0")
        issued = json.loads(
            self.host.issue_share_uri(
                json.dumps(
                    {
                        "caps": ["fs.read:/pub/*"],
                        "label": "live-any",
                        "advertise_local": True,
                    }
                )
            )
        )
        t, holder = _accept_in_thread(self.host.accept_v2, 10000)
        guest_sess = self.guest.connect_share(issued["uri"])
        t.join(timeout=15)
        self.assertNotIn("err", holder)
        host_sess = holder["res"]
        self.addCleanup(_quiet_close, guest_sess)
        self.addCleanup(_quiet_close, host_sess)

        self.assertEqual(json.loads(self.guest.peers()), [])
        self.assertEqual(json.loads(self.host.peers()), [])
        self.assertTrue(host_sess.authorize_path("fs.read", "/pub/hello.txt"))
        self.assertFalse(host_sess.authorize_path("fs.write", "/pub/hello.txt"))

        guest_sess.send_data(b"hello-share")
        ev = json.loads(host_sess.poll_event(3000))
        self.assertEqual(ev["event"], "data")
        self.assertEqual(_b64url_decode(ev["data_b64"]), b"hello-share")

        self.host.withdraw_share(issued["share_id"])
        with self.assertRaises(RuntimeError) as ctx:
            host_sess.poll_event(3000)
        self.assertEqual(ctx.exception.code, "share_not_found")

        guest_ev = json.loads(guest_sess.poll_event(3000))
        self.assertEqual(guest_ev["status"], "event")
        self.assertEqual(guest_ev["event"], "closed")
        self.assertEqual(guest_ev["code"], 1008)

    def test_claim_share_kick_blocks_reconnect(self) -> None:
        self.host.serve_direct("127.0.0.1:0")
        guest_info = json.loads(self.guest.info_json())
        issued = json.loads(
            self.host.issue_share_uri(
                json.dumps(
                    {
                        "caps": ["notes.read"],
                        "audience": "claim",
                        "max_devices": 1,
                        "advertise_local": True,
                    }
                )
            )
        )
        t, holder = _accept_in_thread(self.host.accept_v2, 10000)
        guest_sess = self.guest.connect_share(
            issued["uri"], json.dumps({"name": "phone"})
        )
        t.join(timeout=15)
        self.assertNotIn("err", holder)
        host_sess = holder["res"]
        self.assertEqual(host_sess.peer_id, guest_info["device_id"])
        self.assertTrue(host_sess.authorize("notes.read"))
        guest_sess.close()
        host_sess.close()

        listed = json.loads(self.host.list_shares())
        self.assertEqual(len(listed[0]["claimed_devices"]), 1)
        self.assertEqual(
            listed[0]["claimed_devices"][0]["device_id"], guest_info["device_id"]
        )
        self.assertFalse(listed[0]["claimed_devices"][0]["kicked"])

        self.host.kick_share_device(issued["share_id"], guest_info["device_id"])
        listed_after = json.loads(self.host.list_shares())
        self.assertTrue(listed_after[0]["claimed_devices"][0]["kicked"])

        t2, holder2 = _accept_in_thread(self.host.accept_v2, 5000)
        try:
            kicked_sess = self.guest.connect_share(
                issued["uri"], json.dumps({"name": "phone"})
            )
        except RuntimeError:
            kicked_sess = None
        if kicked_sess is not None:
            try:
                ev = json.loads(kicked_sess.poll_event(5000))
                self.assertIn(ev.get("event") or ev.get("status"), ("closed", "eof"))
            except RuntimeError:
                pass
            finally:
                kicked_sess.close()
        t2.join(timeout=10)
        self.assertIn("err", holder2)
        self.assertEqual(holder2["err"].code, "share_device_kicked")


if __name__ == "__main__":
    unittest.main()
