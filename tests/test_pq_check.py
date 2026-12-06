"""Offline tests for scripts/pq_check.py (no network, no openssl needed).

Run:  python -m unittest discover -s tests -v
"""
import os
import socket
import struct
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import pq_check as pq  # noqa: E402


def server_hello(group, retry=False, version=0x0304, with_share=True):
    """Build a minimal TLS 1.3 ServerHello / HelloRetryRequest handshake message."""
    random = pq.HRR_RANDOM if retry else os.urandom(32)
    exts = struct.pack("!HHH", 43, 2, version)
    if group is not None:
        data = b"" if retry or not with_share else os.urandom(32)
        body = struct.pack("!H", group) + ((struct.pack("!H", len(data)) + data) if not retry else b"")
        exts += struct.pack("!HH", 51, len(body)) + body
    msg = (b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts)
    return b"\x02" + struct.pack("!I", len(msg))[1:] + msg


def tls_record(typ, payload):
    return struct.pack("!BHH", typ, 0x0303, len(payload)) + payload


class EncapsulationKey(unittest.TestCase):
    def test_length_and_modulus_check(self):
        for _ in range(20):
            ek = pq._mlkem768_encapsulation_key()
            self.assertEqual(len(ek), 1184)
            poly = ek[:1152]
            for i in range(0, len(poly), 3):
                b0, b1, b2 = poly[i:i + 3]
                a = b0 | ((b1 & 0x0F) << 8)
                b = (b1 >> 4) | (b2 << 4)
                self.assertLess(a, 3329)
                self.assertLess(b, 3329)


class ClientHello(unittest.TestCase):
    def parse(self, rec):
        self.assertEqual(rec[0], 0x16)
        (rlen,) = struct.unpack("!H", rec[3:5])
        self.assertEqual(rlen, len(rec) - 5)
        hs = rec[5:]
        self.assertEqual(hs[0], 1)
        self.assertEqual(int.from_bytes(hs[1:4], "big"), len(hs) - 4)
        p = 4 + 2 + 32
        p += 1 + hs[p]
        (cs,) = struct.unpack("!H", hs[p:p + 2])
        p += 2 + cs
        p += 1 + hs[p]
        (el,) = struct.unpack("!H", hs[p:p + 2])
        p += 2
        self.assertEqual(p + el, len(hs))
        exts = {}
        end = p + el
        while p < end:
            t, l = struct.unpack("!HH", hs[p:p + 4])
            exts[t] = hs[p + 4:p + 4 + l]
            p += 4 + l
        self.assertEqual(p, end)
        return exts

    def test_hybrid_hello(self):
        exts = self.parse(pq._client_hello("example.com", [0x11EC, 0x001D], [0x11EC, 0x001D]))
        groups = struct.unpack("!%dH" % (len(exts[10]) // 2 - 1), exts[10][2:])
        self.assertEqual(groups, (0x11EC, 0x001D))
        ks = exts[51]
        (total,) = struct.unpack("!H", ks[:2])
        self.assertEqual(total, len(ks) - 2)
        group, klen = struct.unpack("!HH", ks[2:6])          # first share: hybrid, ML-KEM key + X25519
        self.assertEqual((group, klen), (0x11EC, 1184 + 32))
        off = 6 + klen
        group2, klen2 = struct.unpack("!HH", ks[off:off + 4])  # second share: plain X25519 (like Chrome)
        self.assertEqual((group2, klen2), (0x001D, 32))
        self.assertEqual(off + 4 + klen2, len(ks))
        self.assertEqual(exts[43], b"\x02\x03\x04")          # TLS 1.3 only
        self.assertIn(b"example.com", exts[0])

    def test_classic_hello(self):
        exts = self.parse(pq._client_hello("example.com", [0x001D], [0x001D]))
        self.assertEqual(struct.unpack("!HH", exts[51][2:6]), (0x001D, 32))


class ServerHelloParsing(unittest.TestCase):
    def test_selected_hybrid(self):
        r = pq._parse_server_hello(server_hello(0x11EC))
        self.assertEqual((r["result"], r["group"]), ("selected", 0x11EC))

    def test_retry_to_x25519(self):
        r = pq._parse_server_hello(server_hello(0x001D, retry=True))
        self.assertEqual((r["result"], r["group"]), ("retry", 0x001D))

    def test_tls12_is_error(self):
        r = pq._parse_server_hello(server_hello(None, version=0x0303))
        self.assertEqual(r["result"], "error")


class FakeServer:
    """One-shot TCP server that answers a ClientHello with canned bytes."""

    def __init__(self, reply):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.reply = reply
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                c.recv(65535)
                c.sendall(self.reply)
            finally:
                c.close()

    def close(self):
        self.sock.close()


class EndToEnd(unittest.TestCase):
    def check(self, reply):
        srv = FakeServer(reply)
        try:
            return pq.check_key_exchange("127.0.0.1", srv.port)
        finally:
            srv.close()

    def test_pq_on(self):
        r = self.check(tls_record(0x16, server_hello(0x11EC)))
        self.assertEqual(r["status"], "PQ_ON")

    def test_pq_off_via_hello_retry(self):
        r = self.check(tls_record(0x16, server_hello(0x001D, retry=True)))
        self.assertEqual(r["status"], "PQ_OFF")

    def test_pq_off_when_server_prefers_x25519_over_offered_hybrid(self):
        r = self.check(tls_record(0x16, server_hello(0x001D)))   # plain ServerHello choosing X25519
        self.assertEqual(r["status"], "PQ_OFF")
        self.assertIn("offered first", r["detail"])

    def test_pq_off_via_alert(self):
        r = self.check(tls_record(0x15, b"\x02\x28"))      # fatal handshake_failure
        self.assertEqual(r["status"], "PQ_OFF")
        self.assertFalse(r["classic_ok"])

    def test_no_tls13(self):
        r = self.check(tls_record(0x15, b"\x02\x46"))      # fatal protocol_version
        self.assertEqual(r["status"], "NO_TLS13")

    def test_unreachable_is_not_a_fail(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()                                           # nothing listening
        r = pq.check_key_exchange("127.0.0.1", port)
        self.assertEqual(r["status"], "UNREACHABLE")


class ExitCodes(unittest.TestCase):
    def test_codes(self):
        ok = {"key_exchange": {"status": "PQ_ON"}, "chain": {"status": "CLEAN"}}
        bad = {"key_exchange": {"status": "PQ_OFF"}, "chain": {"status": "CLEAN"}}
        unk = {"key_exchange": {"status": "UNREACHABLE"}}
        self.assertEqual(pq.exit_code([ok]), 0)
        self.assertEqual(pq.exit_code([ok, bad]), 1)
        self.assertEqual(pq.exit_code([bad, unk]), 2)
        self.assertEqual(pq.exit_code([{"key_exchange": {"status": "PQ_ON"}, "chain": {"status": "ROOT_UNRESOLVED"}}]), 1)


if __name__ == "__main__":
    unittest.main()
