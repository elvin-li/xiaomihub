"""Offline unit tests for ot/mips_central_service.py."""
from __future__ import annotations

import base64
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mips_central_service as mcs  # noqa: E402
from wire import mips as mips_wire  # noqa: E402
from wire import mqtt as mqtt_wire  # noqa: E402


def _sample_central_elf(*, drop_marker: bytes | None = None) -> bytes:
    markers = list(mcs._REQUIRED_ELF_MARKERS)
    if drop_marker is not None:
        markers = [m for m in markers if m != drop_marker]
    return (
        b"\x7fELF\x01\x01\x01" + b"\x00" * 57
        + b"central_service\x00v1.1.1\x00"
        + b"\x00".join(markers)
        + b"\x00"
        + mcs._DEFAULT_CA_PEM.encode("ascii")
    )


def _generate_test_mtls_certs(
    cdir: Path,
    server_cn: str,
    client_cn: str,
) -> tuple[Path, Path, Path, Path, Path]:
    """Generate a throwaway ECDSA CA + server + client cert chain in `cdir`."""
    cdir.mkdir(parents=True, exist_ok=True)
    ca_key = cdir / "ca.key"
    ca_crt = cdir / "ca.crt"
    srv_key = cdir / "srv.key"
    srv_csr = cdir / "srv.csr"
    srv_crt = cdir / "srv.crt"
    dev_key = cdir / "device.key"
    dev_csr = cdir / "device.csr"
    dev_crt = cdir / "device.crt"

    try:
        import datetime
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import hashes, serialization  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives.asymmetric import ec  # type: ignore[import-not-found]
        from cryptography.x509.oid import NameOID  # type: ignore[import-not-found]

        now = datetime.datetime.now(datetime.timezone.utc)
        ca_k = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TestMiotCA")])
        ca_c = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_k, hashes.SHA256())
        )
        ca_crt.write_bytes(ca_c.public_bytes(serialization.Encoding.PEM))
        ca_key.write_bytes(
            ca_k.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        for cn, k_p, c_p in ((server_cn, srv_key, srv_crt), (client_cn, dev_key, dev_crt)):
            k = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            c = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(ca_name)
                .public_key(k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=365))
                .sign(ca_k, hashes.SHA256())
            )
            k_p.write_bytes(
                k.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
            c_p.write_bytes(c.public_bytes(serialization.Encoding.PEM))
        return ca_crt, srv_crt, srv_key, dev_crt, dev_key
    except ImportError:
        ossl = shutil.which("openssl") or "openssl"
        subprocess.run([ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)], check=True, capture_output=True)
        subprocess.run([ossl, "req", "-x509", "-new", "-key", str(ca_key), "-days", "365", "-subj", "/CN=TestMiotCA", "-out", str(ca_crt)], check=True, capture_output=True)
        for cn, k_p, csr_p, c_p in ((server_cn, srv_key, srv_csr, srv_crt), (client_cn, dev_key, dev_csr, dev_crt)):
            subprocess.run([ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(k_p)], check=True, capture_output=True)
            subprocess.run([ossl, "req", "-new", "-key", str(k_p), "-subj", f"/CN={cn}", "-out", str(csr_p)], check=True, capture_output=True)
            subprocess.run([ossl, "x509", "-req", "-in", str(csr_p), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-days", "365", "-out", str(c_p)], check=True, capture_output=True)
        return ca_crt, srv_crt, srv_key, dev_crt, dev_key


class _MiniBroker:
    """In-memory MQTT v3.1.1 broker (plain TCP or mTLS) for MipsCentralService tests."""

    def __init__(self, *, ssl_ctx: ssl.SSLContext | None = None) -> None:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(16)
        self.port = self._srv.getsockname()[1]
        self._ssl_ctx = ssl_ctx
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._clients: dict[socket.socket, set[str]] = {}
        self.published: list[tuple[str, bytes]] = []
        self.subscribed: list[str] = []
        self.client_connected = threading.Event()
        self._th = threading.Thread(target=self._accept_loop, daemon=True)
        self._th.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._lock:
            for c in list(self._clients):
                try:
                    c.close()
                except OSError:
                    pass
            self._clients.clear()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except OSError:
                break
            if self._ssl_ctx is not None:
                try:
                    conn = self._ssl_ctx.wrap_socket(conn, server_side=True)
                except OSError:
                    conn.close()
                    continue
            with self._lock:
                self._clients[conn] = set()
            threading.Thread(target=self._client_loop, args=(conn,), daemon=True).start()

    @staticmethod
    def _matches(filt: str, topic: str) -> bool:
        if filt == topic:
            return True
        if filt.endswith("/#"):
            return topic.startswith(filt[:-1])
        return False

    def publish_from_server(self, topic: str, payload: bytes) -> None:
        pkt = mqtt_wire.build_publish(topic, payload)
        with self._lock:
            targets = [c for c, subs in self._clients.items() if any(self._matches(f, topic) for f in subs)]
        for c in targets:
            try:
                c.sendall(pkt)
            except OSError:
                pass

    @staticmethod
    def _decode_topics(body: bytes, *, has_qos: bool) -> list[str]:
        out: list[str] = []
        idx = 2
        while idx + 2 <= len(body):
            ln = int.from_bytes(body[idx : idx + 2], "big")
            idx += 2
            if idx + ln > len(body):
                break
            out.append(body[idx : idx + ln].decode("utf-8", "replace"))
            idx += ln + (1 if has_qos else 0)
        return out

    def _client_loop(self, conn: socket.socket) -> None:
        buf = bytearray()
        try:
            while not self._stop.is_set():
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                for ptype, flags, body in mqtt_wire.drain_packets(buf):
                    hdr_type = (ptype & 0x0F) << 4
                    if hdr_type == mqtt_wire.CONNECT:
                        conn.sendall(b"\x20\x02\x00\x00")
                        self.client_connected.set()
                    elif hdr_type == mqtt_wire.PINGREQ:
                        conn.sendall(b"\xd0\x00")
                    elif hdr_type == (mqtt_wire.SUBSCRIBE & 0xF0):
                        pid = int.from_bytes(body[:2], "big")
                        topics = self._decode_topics(body, has_qos=True)
                        with self._lock:
                            self._clients[conn].update(topics)
                            self.subscribed.extend(topics)
                        conn.sendall(bytes((mqtt_wire.SUBACK, 2 + len(topics))) + pid.to_bytes(2, "big") + b"\x00" * len(topics))
                    elif hdr_type == (mqtt_wire.UNSUBSCRIBE & 0xF0):
                        pid = int.from_bytes(body[:2], "big")
                        topics = self._decode_topics(body, has_qos=False)
                        with self._lock:
                            self._clients[conn].difference_update(topics)
                        conn.sendall(bytes((mqtt_wire.UNSUBACK, 2)) + pid.to_bytes(2, "big"))
                    elif hdr_type == mqtt_wire.PUBLISH:
                        parsed = mqtt_wire.parse_publish_body(hdr_type | flags, body)
                        if parsed is not None:
                            topic, _pid, pay = parsed
                            with self._lock:
                                self.published.append((topic, pay))
                            self.publish_from_server(topic, pay)
        except OSError:
            pass
        finally:
            with self._lock:
                self._clients.pop(conn, None)
            try:
                conn.close()
            except OSError:
                pass


class CentralProtocolCodecTests(unittest.TestCase):
    def test_mid_and_live_profile_round_trip(self) -> None:
        self.assertEqual(mcs.compute_mid("1039821910", "782001005070").hex(), "c5193e5480d8e230")
        raw_b64 = "FAAAAAAzieu/xRk+VIDY4jDAAAAQAAI="
        raw = base64.b64decode(raw_b64)
        prof = mcs.CentralProfile.unpack(raw)
        self.assertIsNotNone(prof)
        assert prof is not None
        self.assertEqual(prof.ver, 1)
        self.assertEqual(prof.online, 1)
        self.assertEqual(prof.did, 864676799)
        self.assertEqual(prof.mid.hex(), "c5193e5480d8e230")
        self.assertEqual(prof.priority, (192, 0, 0))
        self.assertEqual(prof.role, mcs.ROLE_PRIMARY)
        self.assertEqual(prof.link_type, 0)
        self.assertEqual(prof.flags_b22, 2)
        self.assertEqual(prof.pack(), raw)

    def test_profile_comparison_and_udp_beacon_codec(self) -> None:
        base = mcs.CentralProfile(online=1, did=100, priority=(160, 0, 0), link_type=0)
        hi_prio = mcs.CentralProfile(online=0, did=10, priority=(192, 0, 0), link_type=1)
        eth = mcs.CentralProfile(online=1, did=10, priority=(160, 0, 0), link_type=0)
        wifi = mcs.CentralProfile(online=1, did=999, priority=(160, 0, 0), link_type=1)
        hi_did = mcs.CentralProfile(online=1, did=200, priority=(160, 0, 0), link_type=0)

        self.assertGreater(mcs.compare_profiles(hi_prio, base), 0)
        # Ethernet (link_type=0) beats Wi-Fi (link_type=1) even with smaller DID
        self.assertGreater(mcs.compare_profiles(eth, wifi), 0)
        self.assertGreater(mcs.compare_profiles(hi_did, base), 0)

        pkt = mcs.pack_ot_beacon(base, 18883)
        self.assertEqual(len(pkt), 32)
        parsed = mcs.parse_ot_beacon(pkt)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[0].pack(), base.pack())
        self.assertEqual(parsed[1], 18883)

    def test_acl_store_and_cert_cn(self) -> None:
        self.assertEqual(
            mcs.compute_cert_cn("1039821910", "729061043", 14),
            "mips.1039821910.0d48a6a9a5c15cbb882c4003db68402fb9d74292.14",
        )
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "etc" / "central_service").mkdir(parents=True)
            (rfs / "etc" / "central_service" / "acl.json").write_text(
                json.dumps(
                    {
                        "version": 50,
                        "model": {"xiaomi.router.rd08": {"role": 2, "acl": [1, 7]}},
                        "template": {
                            "1": {"pub_topic": ["master/hotDataSync/#"], "sub_topic": ["<did>/hotDataSync/#"]},
                            "7": {"pub_topic": ["master/central/#"]},
                        },
                    }
                ),
                encoding="utf-8",
            )
            store = mcs.CentralAclStore(rfs, data)
            self.assertEqual(store.version, 50)
            res = store.build_auth_response("xiaomi.router.rd08")
            self.assertEqual(
                res,
                {
                    "acl": {
                        "pub": ["master/hotDataSync/#", "master/central/#"],
                        "sub": ["<did>/hotDataSync/#"],
                    },
                    "data": {"role": 2},
                },
            )
            self.assertFalse(store.try_update_from_json(json.dumps({"version": 49, "model": {}, "template": {}}).encode()))
            self.assertTrue(
                store.try_update_from_json(
                    json.dumps({"version": 51, "model": {"m": {"role": 3, "acl": []}}, "template": {}}).encode()
                )
            )
            self.assertEqual(store.version, 51)

    def test_compat_probe_extracts_ca_and_detects_missing_marker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            bin_p = rfs / "usr" / "bin" / "central_service"
            bin_p.parent.mkdir(parents=True)
            bin_p.write_bytes(_sample_central_elf())

            ok, spec, _ = mcs.probe_central_service_compat(rfs, data)
            self.assertTrue(ok)
            self.assertEqual(spec.version, "v1.1.1")
            self.assertIn("BEGIN CERTIFICATE", spec.ca_pem)
            self.assertEqual(spec.source, "elf")

            ok2, spec2, _ = mcs.probe_central_service_compat(rfs, data)
            self.assertTrue(ok2)
            self.assertEqual(spec2.source, "cache")

            bin_p.write_bytes(_sample_central_elf(drop_marker=b"local/central/auth"))
            ok3, _, reason3 = mcs.probe_central_service_compat(rfs, data)
            self.assertFalse(ok3)
            self.assertIn("local/central/auth", reason3)


class CentralServiceRuntimeTests(unittest.TestCase):
    def _mqtt_call(
        self,
        broker: _MiniBroker,
        topic: str,
        payload: str,
        *,
        reply_topic: str = "local/test/reply",
        version: str = "local",
        msg_id: int = 100,
    ) -> mips_wire.MipsMessage | None:
        with socket.create_connection(("127.0.0.1", broker.port), timeout=2.0) as s:
            s.sendall(mqtt_wire.build_connect("test-caller", keepalive=30))
            buf = bytearray(s.recv(4096))
            mqtt_wire.drain_packets(buf)
            s.sendall(mqtt_wire.build_subscribe(1, reply_topic))
            deadline = time.monotonic() + 2.0
            got_suback = False
            while not got_suback and time.monotonic() < deadline:
                for pt, _fl, _b in mqtt_wire.drain_packets(buf):
                    if (pt << 4) == mqtt_wire.SUBACK:
                        got_suback = True
                if not got_suback:
                    buf.extend(s.recv(4096))
            s.sendall(
                mqtt_wire.build_publish(
                    topic,
                    mips_wire.pack_mips_message(msg_id, payload, reply_topic=reply_topic, version=version),
                )
            )
            while time.monotonic() < deadline:
                for pt, fl, b in mqtt_wire.drain_packets(buf):
                    hdr = (pt & 0x0F) << 4
                    if hdr == mqtt_wire.PUBLISH:
                        parsed = mqtt_wire.parse_publish_body(hdr | fl, b)
                        if parsed and parsed[0] == reply_topic:
                            return mips_wire.unpack_mips_message(parsed[2])
                try:
                    buf.extend(s.recv(4096))
                except socket.timeout:
                    break
        return None

    def test_secondary_election_mtls_bridge_and_submaster(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rfs"
            data = Path(td) / "data"
            (rfs / "etc" / "central_service").mkdir(parents=True)
            (rfs / "etc" / "central_service" / "acl.json").write_text('{"version":1,"model":{},"template":{}}', encoding="utf-8")
            (data / "local").mkdir(parents=True)

            self_uid = "1039821910"
            homeid = "782001005070"
            self_did = "729061043"
            pri_did = "864676799"
            ca_crt, srv_crt, srv_key, _dev_crt, _dev_key = _generate_test_mtls_certs(
                data / "local" / "central_service",
                mcs.compute_cert_cn(self_uid, pri_did, 14),
                mcs.compute_cert_cn(self_uid, self_did, 14),
            )
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.verify_mode = ssl.CERT_REQUIRED
            srv_ctx.load_verify_locations(cafile=str(ca_crt))
            srv_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))

            local_broker = _MiniBroker()
            remote_broker = _MiniBroker(ssl_ctx=srv_ctx)
            self.addCleanup(local_broker.close)
            self.addCleanup(remote_broker.close)

            # Live primary peer matching same mid
            mid = mcs.compute_mid(self_uid, homeid)
            pri_prof = base64.b64encode(
                mcs.CentralProfile(online=1, did=int(pri_did), mid=mid, priority=(192, 0, 0), role=mcs.ROLE_PRIMARY).pack()
            ).decode("ascii")
            (data / "local" / "live-peers.json").write_text(
                json.dumps(
                    {"peers": [{"did": int(pri_did), "instance": "pri", "ip": "127.0.0.1", "port": remote_broker.port, "profile": pri_prof}]}
                ),
                encoding="utf-8",
            )

            svc = mcs.MipsCentralService(
                rootfs=rfs,
                data_dir=data,
                mqtt_port=remote_broker.port,
                lan_ip="192.168.1.206",
                did=self_did,
                unix_sock=Path(td) / "missing.sock",
                tcp_endpoint=("127.0.0.1", local_broker.port),
                bind_udp=False,
            )
            # Bypass 127.0.0.1 filter in unit test so test peer connects to loopback mock mTLS broker
            svc._valid_peer_for_home = lambda prof, _ip: str(prof.did) != self_did and prof.mid == svc.self_mid  # type: ignore[method-assign]
            svc._uid = self_uid
            svc._homeid = homeid
            svc._online = True
            svc._certs_ready = True

            stop = threading.Event()
            th = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
            th.start()
            svc.set_enabled(True)
            try:
                self.assertTrue(remote_broker.client_connected.wait(5.0), "secondary failed to connect over mTLS")
                deadline = time.monotonic() + 3.0
                while svc._role != mcs.ROLE_SECONDARY and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(svc._role, mcs.ROLE_SECONDARY)

                r_role = self._mqtt_call(local_broker, "local/central/getRole", '{"self":true}')
                self.assertIsNotNone(r_role)
                assert r_role is not None
                self.assertEqual(json.loads(r_role.payload), {"result": 2})

                r_master = self._mqtt_call(local_broker, "local/central/getMasterInfo", "{}")
                self.assertIsNotNone(r_master)
                assert r_master is not None
                self.assertEqual(json.loads(r_master.payload), {"did": pri_did})

                # subMaster refcounting -> remote subscribes master/foo/bar, unsubMaster removes it
                self._mqtt_call(local_broker, "local/central/subMaster", '{"topic":"foo/bar"}', version="appA")
                self._mqtt_call(local_broker, "local/central/subMaster", '{"topic":"foo/bar"}', version="appB")
                deadline = time.monotonic() + 2.0
                while "master/foo/bar" not in remote_broker.subscribed and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertIn("master/foo/bar", remote_broker.subscribed)

                # Remote -> local topic & reply_topic rewriting
                remote_pkt = mips_wire.pack_mips_message(
                    77,
                    '{"data":{"cfg":{"replace":{"x":1}}}}',
                    reply_topic=f"{pri_did}/hotDataSync/reply/1",
                    version="primary",
                )
                remote_broker.publish_from_server(f"{self_did}/hotDataSync/sync2", remote_pkt)
                deadline = time.monotonic() + 2.0
                fwd = None
                while time.monotonic() < deadline:
                    for t, p in list(local_broker.published):
                        if t == "local/hotDataSync/sync2":
                            fwd = mips_wire.unpack_mips_message(p)
                            break
                    if fwd is not None:
                        break
                    time.sleep(0.02)
                self.assertIsNotNone(fwd)
                assert fwd is not None
                self.assertEqual(fwd.version, "master")
                self.assertEqual(fwd.reply_topic, "master/hotDataSync/reply/1")
            finally:
                stop.set()
                svc.close()
                th.join(5.0)

    def test_primary_election_auth_getgwlist_and_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rfs"
            data = Path(td) / "data"
            (rfs / "etc" / "central_service").mkdir(parents=True)
            (rfs / "etc" / "central_service" / "acl.json").write_text(
                json.dumps(
                    {
                        "version": 53,
                        "model": {
                            "xiaomi.phone.controller": {"role": 4, "acl": [1]},
                            "xiaomi.router.rd08": {"role": 2, "acl": [1]},
                        },
                        "template": {"1": {"pub_topic": ["master/x"], "sub_topic": ["<did>/x"]}},
                    }
                ),
                encoding="utf-8",
            )
            (data / "local").mkdir(parents=True)
            broker = _MiniBroker()
            self.addCleanup(broker.close)

            with mock.patch.object(mcs, "_OFFLINE_ELECTION_TIMEOUT_S", 0.15):
                svc = mcs.MipsCentralService(
                    rootfs=rfs,
                    data_dir=data,
                    mqtt_port=18883,
                    lan_ip="192.168.1.206",
                    did="800000002",
                    unix_sock=Path(td) / "missing.sock",
                    tcp_endpoint=("127.0.0.1", broker.port),
                    bind_udp=False,
                )
                stop = threading.Event()
                th = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
                th.start()
                svc.set_enabled(True, offline_primary=True)
                try:
                    deadline = time.monotonic() + 3.0
                    while svc._role != mcs.ROLE_PRIMARY and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertEqual(svc._role, mcs.ROLE_PRIMARY)
                    self.assertTrue((data / "local" / "central-register.json").is_file())

                    # Phone controller auth + clientJoin + getGwList
                    auth_rep = self._mqtt_call(broker, "local/central/auth", '{"did":"900000001","type":1}')
                    self.assertIsNotNone(auth_rep)
                    assert auth_rep is not None
                    self.assertEqual(
                        json.loads(auth_rep.payload),
                        {"acl": {"pub": ["master/x"], "sub": ["<did>/x"]}, "data": {"role": 4}},
                    )
                    with svc._lock:
                        svc._clients["729061043"] = {"ip": "192.168.1.50", "role": 2}
                    gw_rep = self._mqtt_call(broker, "local/central/getGwList", "{}")
                    assert gw_rep is not None
                    self.assertEqual(
                        json.loads(gw_rep.payload),
                        {"result": {"list": [{"did": "729061043", "ip": "192.168.1.50", "role": 2}]}},
                    )

                    # Weaker peer challenge -> rejected
                    weak_b64 = base64.b64encode(
                        mcs.CentralProfile(online=0, did=729061043, priority=(100, 0, 0), role=mcs.ROLE_SECONDARY).pack()
                    ).decode("ascii")
                    ch_weak = self._mqtt_call(broker, "local/central/challenge", json.dumps({"profile": weak_b64}))
                    assert ch_weak is not None
                    self.assertEqual(json.loads(ch_weak.payload), {"result": False})
                finally:
                    stop.set()
                    svc.close()
                    th.join(5.0)
                self.assertFalse((data / "local" / "central-register.json").exists())

    def test_client_rejoin_preserves_remembered_identity_on_failover(self) -> None:
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as td:
            svc = mcs.MipsCentralService(data_dir=Path(td))
            svc._role = mcs.ROLE_PRIMARY
            svc._local_svc = SimpleNamespace(is_ready=False, publish=lambda *_a, **_k: None, publish_mips=lambda *_a, **_k: None)  # type: ignore[assignment]
            svc._executor = SimpleNamespace(submit=lambda *_a, **_k: None)  # type: ignore[assignment]

            # Initial join with IP + metadata
            svc._on_svc_publish(
                "local/mqttServer/clientJoin",
                mips_wire.pack_mips_message(1, '{"did":"gw_sub1","ip":"192.168.1.88","model":"lumi.gateway.mcn001"}'),
            )
            with svc._lock:
                self.assertEqual(svc._clients["gw_sub1"]["ip"], "192.168.1.88")
                self.assertEqual(svc._clients["gw_sub1"]["role"], mcs.ROLE_SECONDARY)

            # Client leaves (disconnect), then rejoins without IP after primary/backup auth
            svc._on_svc_publish("local/mqttServer/clientLeave", mips_wire.pack_mips_message(2, '{"did":"gw_sub1"}'))
            with svc._lock:
                self.assertNotIn("gw_sub1", svc._clients)
                svc._auth_roles["gw_sub1"] = mcs.ROLE_PRIMARY
            svc._on_svc_publish("local/mqttServer/clientJoin", mips_wire.pack_mips_message(3, '{"did":"gw_sub1","ip":""}'))
            with svc._lock:
                self.assertEqual(svc._clients["gw_sub1"]["ip"], "192.168.1.88")
                self.assertEqual(svc._clients["gw_sub1"]["role"], mcs.ROLE_PRIMARY)
                self.assertEqual(svc._clients["gw_sub1"]["model"], "lumi.gateway.mcn001")

            # Explicit deauth removes both active client and remembered identity
            svc._on_svc_publish("local/devInfo/devDel/gw_sub1", mips_wire.pack_mips_message(4, "{}"))
            with svc._lock:
                self.assertNotIn("gw_sub1", svc._clients)
                self.assertNotIn("gw_sub1", svc._client_identities)

    def test_beacon_hmac_replay_and_no_demote_on_unsigned_beacon(self) -> None:
        from wire.central_profile import (
            BeaconReplayGuard,
            derive_beacon_key,
            parse_ot_beacon_ex,
        )

        mid = mcs.compute_mid("1039821910", "782001005070")
        key = derive_beacon_key("home-secret", mid)
        other_key = derive_beacon_key("wrong-secret", mid)
        prof = mcs.CentralProfile(online=1, did=864676799, mid=mid, priority=(192, 0, 0), role=mcs.ROLE_PRIMARY)

        signed = mcs.pack_ot_beacon(prof, 18883, auth_key=key, counter=10)
        parsed = parse_ot_beacon_ex(signed, auth_key=key)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[0].pack(), prof.pack())
        self.assertEqual(parsed[1], 18883)
        self.assertTrue(parsed[2])
        self.assertEqual(parsed[3], 10)

        # Wrong key and tampered packet fail auth
        bad_key = parse_ot_beacon_ex(signed, auth_key=other_key)
        assert bad_key is not None
        self.assertFalse(bad_key[2])
        tampered = bytearray(signed)
        tampered[10] ^= 0x01
        bad_mac = parse_ot_beacon_ex(bytes(tampered), auth_key=key)
        assert bad_mac is not None
        self.assertFalse(bad_mac[2])

        # Trailing unauthenticated TLV after HMAC is rejected
        with_trailing = signed[:1] + (int.from_bytes(signed[1:3], "big") + 4).to_bytes(2, "big") + signed[3:] + b"\x11\x02\x00\x50"
        self.assertIsNone(parse_ot_beacon_ex(with_trailing, auth_key=key))

        # Replay guard rejects duplicate/older counter
        guard = BeaconReplayGuard()
        self.assertTrue(guard.check_and_record(864676799, 10))
        self.assertFalse(guard.check_and_record(864676799, 10))
        self.assertFalse(guard.check_and_record(864676799, 9))
        self.assertTrue(guard.check_and_record(864676799, 11))

        # Unsigned beacon never demotes UNKNOWN->SECONDARY or PRIMARY->UNKNOWN before mTLS verification
        with tempfile.TemporaryDirectory() as td:
            svc = mcs.MipsCentralService(
                rootfs=Path(td) / "rfs",
                data_dir=Path(td) / "data",
                did="729061043",
                lan_ip="192.168.1.206",
                bind_udp=False,
                beacon_key="home-secret",
            )
            svc._uid = "1039821910"
            svc._homeid = "782001005070"
            svc._certs_ready = True
            with mock.patch.object(svc._remote_mtls, "open_mtls", return_value=False) as m_open:
                svc._on_peer_signal(prof, "192.168.1.99", 18883, authenticated=False)
                self.assertEqual(svc._role, mcs.ROLE_UNKNOWN)
                m_open.assert_called_once()

                svc._role = mcs.ROLE_PRIMARY
                svc._on_peer_signal(prof, "192.168.1.99", 18883, authenticated=False)
                self.assertEqual(svc._role, mcs.ROLE_PRIMARY)

    def test_acl_update_persists_with_fsync_before_swap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "etc" / "central_service").mkdir(parents=True)
            (rfs / "etc" / "central_service" / "acl.json").write_text(
                json.dumps({"version": 10, "model": {"old": {"role": 1, "acl": []}}, "template": {}}),
                encoding="utf-8",
            )
            store = mcs.CentralAclStore(rfs, data)
            self.assertEqual(store.version, 10)
            cand = json.dumps({"version": 11, "model": {"new": {"role": 2, "acl": []}}, "template": {}}).encode()

            # Persistence failure must preserve old ACL and allow retrying v11
            with mock.patch.object(mcs.safeio, "atomic_write_bytes", side_effect=OSError("no space")):
                self.assertFalse(store.try_update_from_json(cand))
            self.assertEqual(store.version, 10)
            self.assertIsNotNone(store.build_auth_response("old"))
            self.assertIsNone(store.build_auth_response("new"))

            # Retry succeeds with sync=True and fsync_parent=True
            with mock.patch.object(mcs.safeio, "atomic_write_bytes", wraps=mcs.safeio.atomic_write_bytes) as m_write:
                self.assertTrue(store.try_update_from_json(cand))
            self.assertEqual(store.version, 11)
            self.assertIsNotNone(store.build_auth_response("new"))
            self.assertIs(m_write.call_args.kwargs.get("sync"), True)
            self.assertIs(m_write.call_args.kwargs.get("fsync_parent"), True)


if __name__ == "__main__":
    unittest.main()
