import base64
import datetime
import json
import socket
import tempfile
import threading
import time
import unittest

import tendril


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def free_addr() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{s.getsockname()[1]}"


def rfc3339(offset_secs: int = 0) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=offset_secs)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def pair(host: "tendril.Endpoint", cli: "tendril.Endpoint") -> None:
    host_info = json.loads(host.info_json())
    host_addr = host.serve_direct("127.0.0.1:0")
    token = host.mint_enrollment_token(host_info["host_id"], None, 900)
    accepted: dict = {}

    def accept() -> None:
        accepted["res"] = json.loads(host.pair_accept(8000))

    t = threading.Thread(target=accept)
    t.start()
    res = json.loads(
        cli.enroll_initiate(
            host_addr,
            host_info["host_id"],
            b64url_decode(host_info["static_pub"]),
            b64url_decode(host_info["signing_pub"]),
            token,
            name="py-v2",
            kind="machine",
        )
    )
    t.join(timeout=10)
    assert res["status"] == "active" and accepted["res"]["status"] == "active"


def assert_no_secrets(text: str) -> None:
    for needle in (
        "group_rendezvous_key",
        "edge_bootstrap_key",
        "pair_bootstrap",
        "signing_priv",
        "static_priv",
    ):
        assert needle not in text, f"secret leaked: {needle}"


def wait_event(group: "tendril.GroupV2", want: str, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        raw = group.poll_event(250)
        if raw is None:
            continue
        ev = json.loads(raw)
        if ev["event"] == want:
            return ev
    raise AssertionError(f"no {want} event within {timeout_s}s")


class GroupV2Tests(unittest.TestCase):
    def test_v2_lifecycle_ceremony_equivocation_grant_crl_and_close(self) -> None:
        with (
            tempfile.TemporaryDirectory() as d1,
            tempfile.TemporaryDirectory() as d2,
            tempfile.TemporaryDirectory() as d3,
            tempfile.TemporaryDirectory() as de,
        ):
            r1 = tendril.Endpoint(d1)
            r2 = tendril.Endpoint(d2)
            r3 = tendril.Endpoint(d3)
            edge = tendril.Endpoint(de)
            try:
                pair(r1, r2)
                pair(r1, r3)
                pair(r1, edge)
                i1 = json.loads(r1.info_json())
                i2 = json.loads(r2.info_json())
                i3 = json.loads(r3.info_json())
                ie = json.loads(edge.info_json())
                a1, a2, a3 = free_addr(), free_addr(), free_addr()

                # Single-root init_single v2.
                m1_raw = r1.group_v2_init_single("py-single-v2", 2, [a1], 86400)
                assert_no_secrets(m1_raw)
                m1 = json.loads(m1_raw)
                single_gid = m1["group_id"]
                self.assertIn(single_gid, json.loads(r1.group_v2_list_json()))
                with self.assertRaises(RuntimeError) as ctx:
                    r1.group_v2_forget(single_gid)
                self.assertEqual(getattr(ctx.exception, "code", None), "group_unauthorized")

                # 2-of-3 council genesis.
                init_roots = sorted(
                    [
                        {"device_id": i["device_id"], "signing_pub_hash": i["signing_pub_hash"], "votes": 1}
                        for i in (i1, i2, i3)
                    ],
                    key=lambda r: r["device_id"],
                )
                anchor = {
                    "v": 2,
                    "salt": b64url_encode(b"0123456789abcdef"),
                    "threshold": 2,
                    "initial_roots": init_roots,
                }
                derived = json.loads(tendril.group_v2_derive_genesis(json.dumps(anchor)))
                gid = derived["group_id"]
                gh = derived["genesis_hash"]
                caps = [f"group.send:{gid}", f"group.recv:{gid}"]
                roots = sorted(
                    [{"device_id": i["device_id"], "votes": 1} for i in (i1, i2, i3)],
                    key=lambda r: r["device_id"],
                )
                members = sorted(
                    [
                        {
                            "device_id": i["device_id"],
                            "static_pub": i["static_pub"],
                            "name": name,
                            "mode": "root",
                            "signing_pub_hash": i["signing_pub_hash"],
                            "relay_pub": i["relay_pub"],
                            "endpoints": [f"direct:{addr}"],
                            "caps": caps,
                        }
                        for i, name, addr in ((i1, "r1", a1), (i2, "r2", a2), (i3, "r3", a3))
                    ],
                    key=lambda m: m["device_id"],
                )
                body = {
                    "v": 2,
                    "group_id": gid,
                    "genesis_hash": gh,
                    "name": "py-council",
                    "seq": 1,
                    "root_epoch": 1,
                    "rv_seq": 0,
                    "min_wire_version": 1,
                    "ts": rfc3339(0),
                    "expires_at": rfc3339(86400),
                    "sig_scheme": "hybrid-ed25519-mldsa65-v1",
                    "threshold": 2,
                    "roots": roots,
                    "genesis": anchor,
                    "root_signing_pubs": {i["device_id"]: i["signing_pub"] for i in (i1, i2, i3)},
                    "members": members,
                    "revoked_members": [],
                }
                body_json = json.dumps(body)
                for ep in (r1, r2, r3, edge):
                    self.assertEqual(ep.group_v2_register_pinned_genesis(gh, 0, None), "null")

                r1.group_v2_validate_proposal(body_json, None)
                s1 = r1.group_v2_prepare_and_sign_manifest(body_json, None)
                s2 = r2.group_v2_prepare_and_sign_manifest(body_json, None)

                # R12 equivocation check.
                fork = dict(body, name="py-council-fork")
                with self.assertRaises(RuntimeError) as eq_ctx:
                    r1.group_v2_prepare_and_sign_manifest(json.dumps(fork), None)
                self.assertEqual(getattr(eq_ctx.exception, "code", None), "group_equivocation")

                # Oversize manifest proposal vs shares codes.
                with self.assertRaises(tendril.GroupV2Error) as man_ctx:
                    tendril.group_v2_assemble_manifest(" " * (256 * 1024 + 1), "[]")
                self.assertEqual(man_ctx.exception.code, "group_manifest_too_large")
                with self.assertRaises(tendril.GroupV2Error) as bnd_ctx:
                    tendril.group_v2_assemble_manifest(body_json, " " * (2 * 1024 * 1024 + 1))
                self.assertEqual(bnd_ctx.exception.code, "group_bundle_too_large")

                manifest_json = tendril.group_v2_assemble_manifest(body_json, f"[{s1},{s2}]")
                assert_no_secrets(manifest_json)
                for ep in (r1, r2, r3):
                    ep.group_v2_ingest_manifest(manifest_json)

                grant_unsigned = json.dumps(
                    {
                        "v": 2,
                        "group_id": gid,
                        "genesis_hash": gh,
                        "root_epoch": 1,
                        "subject": ie["device_id"],
                        "mode": "spoke",
                        "subject_static_pub": ie["static_pub"],
                        "caps": caps,
                        "not_before": rfc3339(-5),
                        "not_after": rfc3339(3600),
                        "nonce": b64url_encode(b"pynonce012345678"),
                    }
                )
                gs1 = r1.group_v2_sign_grant(grant_unsigned)
                gs2 = r2.group_v2_sign_grant(grant_unsigned)
                grant_json = tendril.group_v2_assemble_grant(grant_unsigned, f"[{gs1},{gs2}]")
                batch_json = json.dumps(
                    {
                        "v": 2,
                        "group_id": gid,
                        "epoch_manifests": [],
                        "tip": json.loads(manifest_json),
                        "quorum_grant": json.loads(grant_json),
                    }
                )
                edge.group_v2_ingest_epoch_batch(batch_json)
                edge.group_v2_ingest_local_grant(grant_json, i1["device_id"], 2)

                with (
                    r1.group_v2_open(gid, a1, False, True) as g1,
                    r2.group_v2_open(gid, a2, False, False) as g2,
                    r3.group_v2_open(gid, a3, False, False) as g3,
                    edge.group_v2_open(gid, None, False, False) as ge,
                ):
                    self.assertEqual(g1.group_id, gid)
                    self.assertEqual(g1.local_endpoint, a1)
                    self.assertEqual(len(json.loads(g1.verified_member_pins_json())), 3)
                    g2.set_mesh_routes_edges(True)
                    g1.sync()
                    rep = json.loads(g1.broadcast(b"hello-py-v2"))
                    self.assertGreaterEqual(len(rep["delivered"]), 2, rep)
                    ev2 = wait_event(g2, "app_data")
                    self.assertEqual(b64url_decode(ev2["payload_b64"]), b"hello-py-v2")
                    g1.send_to(i2["device_id"], b"dm-py-v2")
                    self.assertEqual(
                        b64url_decode(wait_event(g2, "app_data")["payload_b64"]), b"dm-py-v2"
                    )
                    ge.send_to(i1["device_id"], b"edge-hi")
                    wait_event(g1, "app_data")
                    g1.push_quorum_grant(ie["device_id"], grant_json)
                    self.assertTrue(g1.authorize_peer(ie["device_id"], f"group.send:{gid}"))

                    crl_unsigned = json.dumps(
                        {
                            "v": 2,
                            "group_id": gid,
                            "genesis_hash": gh,
                            "root_epoch": 1,
                            "seq": 1,
                            "revoked_devices": [ie["device_id"]],
                            "revoked_nonces": [],
                            "ts": rfc3339(2),
                        }
                    )
                    cs1 = r1.group_v2_sign_crl(crl_unsigned)
                    cs2 = r2.group_v2_sign_crl(crl_unsigned)
                    crl_json = tendril.group_v2_assemble_crl(crl_unsigned, f"[{cs1},{cs2}]")
                    r1.group_v2_ingest_crl(crl_json)
                    with self.assertRaises(RuntimeError) as rev_ctx:
                        g1.authorize_peer(ie["device_id"], f"group.send:{gid}")
                    self.assertEqual(getattr(rev_ctx.exception, "code", None), "group_member_revoked")

                    g3.close()
                    with self.assertRaisesRegex(RuntimeError, "closed"):
                        g3.sync()
                r1.close()
            finally:
                edge.close()
                r3.close()
                r2.close()
                r1.close()

    def test_endpoint_close_closes_open_v2_groups(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            ep = tendril.Endpoint(d)
            gid = json.loads(ep.group_v2_init_single("py-close-v2", 1, [], 3600))["group_id"]
            g = ep.group_v2_open(gid, None, False, False)
            ep.close()
            with self.assertRaisesRegex(RuntimeError, "closed"):
                g.sync()
            with self.assertRaisesRegex(RuntimeError, "closed"):
                g.poll_event(10)


if __name__ == "__main__":
    unittest.main()
