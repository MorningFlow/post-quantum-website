#!/usr/bin/env python3
"""pq_check.py - read-only post-quantum readiness probe for a TLS endpoint.

Answers two questions about https://<host>:

  1. KEY EXCHANGE: does the server select the hybrid X25519MLKEM768 group?
     Done with a hand-built TLS 1.3 ClientHello, so it works with ANY local
     OpenSSL (or none) and never confuses "my tool is too old" with "the
     server does not offer it". No handshake is completed, no data is sent.
  2. CERTIFICATE CHAIN: does any CA certificate on the path to the root carry
     a P-256 key? (Chrome stops trusting such chains on the date in CUTOFF.)
     Uses the `openssl` CLI (any version >= 1.1.1) only to read certificates.

Python 3.11+ (CI-tested 3.11-3.13), standard library only. Never prints private material. Makes only
outbound TLS connections to the host you name.

Exit codes: 0 = all checks pass, 1 = at least one finding, 2 = could not test.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile

# Chrome Root Program announcement (CCADB public list, 2026-12-03). Re-verify
# before quoting: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
CUTOFF = dt.datetime(2027, 3, 15, tzinfo=dt.timezone.utc)

GROUP_NAMES = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00 (obsolete pre-standard draft)",
    0x001D: "X25519",
    0x0017: "secp256r1 (P-256)",
    0x0018: "secp384r1 (P-384)",
    0x0019: "secp521r1 (P-521)",
}
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version",
          71: "insufficient_security", 80: "internal_error", 112: "unrecognized_name"}
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


# --------------------------------------------------------------------------
# 1. Key-exchange probe (raw TLS 1.3 ClientHello)
# --------------------------------------------------------------------------
def _mlkem768_encapsulation_key():
    """1184 random bytes that pass ML-KEM's encapsulation-key modulus check
    (every 12-bit coefficient < 3329), so a server cannot reject it as malformed."""
    out = bytearray()
    for _ in range(768 // 2):
        a = int.from_bytes(os.urandom(2), "big") % 3329
        b = int.from_bytes(os.urandom(2), "big") % 3329
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0xF) << 4), b >> 4])
    return bytes(out) + os.urandom(32)  # 1152 + rho(32)


def _ext(t, body):
    return struct.pack("!HH", t, len(body)) + body


def _key_share_entry(group):
    if group == 0x11EC:
        share = _mlkem768_encapsulation_key() + os.urandom(32)  # ML-KEM first, then X25519
    else:
        share = os.urandom(32)  # x25519 public value (any 32 bytes is acceptable)
    return struct.pack("!HH", group, len(share)) + share


def _client_hello(host, offer, share_groups):
    """offer: group ids for supported_groups; share_groups: groups to send key shares for, in order.
    Chrome sends a hybrid share *and* an X25519 share, so the main probe does too."""
    shares = b"".join(_key_share_entry(g) for g in share_groups)
    name = host.encode("idna")
    exts = b"".join([
        _ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name),
        _ext(10, struct.pack("!H", 2 * len(offer)) + b"".join(struct.pack("!H", g) for g in offer)),
        _ext(13, struct.pack("!H", 16) + b"".join(struct.pack("!H", s) for s in (
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601))),
        _ext(43, b"\x02\x03\x04"),
        _ext(45, b"\x01\x01"),
        _ext(51, struct.pack("!H", len(shares)) + shares),
    ])
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + struct.pack("!H", 6) + b"\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def probe_group(host, port, offer, share_groups, timeout=10, sni=None):
    """Returns dict: result in {selected, retry, alert, error}; group = id the server picked."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(_client_hello(sni or host, offer, share_groups))
            typ, _, length = struct.unpack("!BHH", _read_exact(s, 5))
            data = _read_exact(s, length)
            if typ == 0x15:
                return {"result": "alert", "alert": ALERTS.get(data[1], data[1]) if len(data) > 1 else "?"}
            if typ != 0x16 or data[0] != 2:
                return {"result": "error", "error": "unexpected reply (record type %d)" % typ}
            need = 4 + int.from_bytes(data[1:4], "big")
            while len(data) < need:  # ServerHello split across records
                typ, _, length = struct.unpack("!BHH", _read_exact(s, 5))
                data += _read_exact(s, length)
            return _parse_server_hello(data)
    except (OSError, ConnectionError, struct.error) as e:
        return {"result": "error", "error": "%s: %s" % (type(e).__name__, e)}


def _parse_server_hello(m):
    p = 4 + 2
    random = m[p:p + 32]
    p += 32
    p += 1 + m[p]                       # session id
    p += 2 + 1                          # cipher suite, compression
    elen = int.from_bytes(m[p:p + 2], "big")
    p += 2
    end = p + elen
    version = group = None
    while p + 4 <= end:
        et, el = struct.unpack("!HH", m[p:p + 4])
        body = m[p + 4:p + 4 + el]
        if et == 43:
            version = int.from_bytes(body[:2], "big")
        elif et == 51 and len(body) >= 2:
            group = int.from_bytes(body[:2], "big")
        p += 4 + el
    if version != 0x0304 or group is None:
        return {"result": "error", "error": "server did not negotiate TLS 1.3"}
    return {"result": "retry" if random == HRR_RANDOM else "selected", "group": group}


def check_key_exchange(host, port, sni=None):
    # Chrome-like hello: hybrid listed first with key shares for BOTH hybrid and X25519.
    hybrid = probe_group(host, port, [0x11EC, 0x001D, 0x0017], [0x11EC, 0x001D], sni=sni)
    classic = probe_group(host, port, [0x001D, 0x0017], [0x001D], sni=sni)
    r = {"hybrid_probe": hybrid, "classic_probe": classic}
    if hybrid["result"] == "error" and classic["result"] == "error":
        r.update(status="UNREACHABLE", detail=hybrid.get("error"))
        return r
    if classic["result"] == "alert" and classic["alert"] == "protocol_version":
        r.update(status="NO_TLS13", detail="server does not speak TLS 1.3, so it cannot do ML-KEM")
    elif hybrid["result"] == "selected" and hybrid["group"] == 0x11EC:
        r.update(status="PQ_ON", group="X25519MLKEM768",
                 detail="server selected X25519MLKEM768 on the first flight")
    elif hybrid["result"] == "retry":
        g = GROUP_NAMES.get(hybrid["group"], hex(hybrid["group"]))
        r.update(status="PQ_OFF", group=g,
                 detail="server asked to retry with %s: it does not select the hybrid group" % g)
    elif hybrid["result"] == "selected":
        g = GROUP_NAMES.get(hybrid["group"], hex(hybrid["group"]))
        r.update(status="PQ_OFF", group=g,
                 detail="server selected %s although the hybrid was offered first (as Chrome does)" % g)
    elif hybrid["result"] == "alert":
        r.update(status="PQ_OFF", detail="server aborted the hybrid hello with alert %s" % hybrid["alert"])
    else:
        r.update(status="INCONCLUSIVE", detail=hybrid.get("error"))
    r["classic_ok"] = classic["result"] in ("selected", "retry")
    return r


# --------------------------------------------------------------------------
# 2. Certificate chain (served chain + resolved path to a root)
# --------------------------------------------------------------------------
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def _openssl():
    exe = shutil.which("openssl")
    if not exe:
        return None, None
    try:
        v = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        return None, None
    return exe, v


def _run(cmd, stdin=b"", timeout=20):
    return subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout)


def fetch_chain(exe, host, port, sni, sigalgs=None):
    cmd = [exe, "s_client", "-connect", "%s:%d" % (host, port), "-servername", sni, "-showcerts"]
    if sigalgs:
        cmd += ["-sigalgs", sigalgs]
    try:
        out = _run(cmd).stdout.decode("utf-8", "replace")
    except Exception:
        return []
    return PEM_RE.findall(out)


def describe_cert(exe, pem):
    txt = _run([exe, "x509", "-noout", "-text"], pem.encode()).stdout.decode("utf-8", "replace")
    subj = _run([exe, "x509", "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"],
                pem.encode()).stdout.decode("utf-8", "replace")
    d = {"fingerprint": hashlib.sha256(pem.encode()).hexdigest()[:12]}
    m = re.search(r"subject=(.*)", subj)
    d["subject"] = m.group(1).strip() if m else "?"
    m = re.search(r"issuer=(.*)", subj)
    d["issuer"] = m.group(1).strip() if m else "?"
    d["is_ca"] = "CA:TRUE" in txt
    d["self_signed"] = d["subject"] == d["issuer"]
    m = re.search(r"Not After\s*:\s*(.+)", txt)
    d["not_after"] = m.group(1).strip() if m else None
    if d["not_after"]:
        try:
            d["expires"] = dt.datetime.strptime(d["not_after"].replace(" GMT", ""), "%b %d %H:%M:%S %Y").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            d["expires"] = None
    else:
        d["expires"] = None
    if "id-ecPublicKey" in txt or "ASN1 OID" in txt:
        m = re.search(r"ASN1 OID:\s*(\S+)", txt)
        oid = m.group(1) if m else "?"
        d["key"] = {"prime256v1": "EC P-256", "secp384r1": "EC P-384", "secp521r1": "EC P-521"}.get(oid, "EC " + oid)
    elif "rsaEncryption" in txt:
        m = re.search(r"Public-Key:\s*\((\d+) bit\)", txt)
        d["key"] = "RSA %s" % (m.group(1) if m else "?")
    elif "ED25519" in txt.upper():
        d["key"] = "Ed25519"
    else:
        d["key"] = "unknown"
    d["p256"] = d["key"] == "EC P-256"
    return d


_TRUST = {}


def _trust_pems(exe):
    """PEM text of every root in the best local trust store we can find."""
    pems = []
    p = ssl.get_default_verify_paths()
    cands = [p.cafile, p.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
             "/etc/ssl/cert.pem", "/etc/ssl/ca-bundle.pem"]
    try:  # the directory this openssl was built to use (covers Git-for-Windows, Homebrew, ...)
        d = _run([exe, "version", "-d"]).stdout.decode().split('"')[1]
        cands += [os.path.join(d, "certs", "ca-bundle.crt"), os.path.join(d, "cert.pem"), os.path.join(d, "certs", "ca-certificates.crt")]
    except Exception:
        pass
    try:
        import certifi  # type: ignore
        cands.append(certifi.where())
    except Exception:
        pass
    for c in cands:
        if c and os.path.isfile(c):
            try:
                pems = PEM_RE.findall(open(c, encoding="utf-8", errors="replace").read())
            except OSError:
                continue
            if pems:
                return pems
    if hasattr(ssl, "enum_certificates"):  # Windows system store
        try:
            return [ssl.DER_cert_to_PEM_cert(der).strip() for der, enc, _ in ssl.enum_certificates("ROOT") if enc == "x509_asn"]
        except OSError:
            pass
    return []


def _trust_index(exe):
    """subject (RFC2253) -> PEM for the local trust store, built once with two openssl calls."""
    if _TRUST:
        return _TRUST
    pems = _trust_pems(exe)
    if not pems:
        _TRUST["__empty__"] = ""
        return _TRUST
    with tempfile.TemporaryDirectory() as td:
        bundle = os.path.join(td, "b.pem")
        with open(bundle, "w") as fh:
            fh.write("\n".join(pems) + "\n")
        p7 = _run([exe, "crl2pkcs7", "-nocrl", "-certfile", bundle], timeout=60).stdout
        names = _run([exe, "pkcs7", "-print_certs", "-noout", "-nameopt", "RFC2253"], p7, timeout=60).stdout.decode("utf-8", "replace")
    subjects = re.findall(r"^subject=\s*(.*)$", names, re.M)
    if len(subjects) == len(pems):
        for s_, pem in zip(subjects, pems):
            _TRUST.setdefault(s_.strip(), pem)
    else:  # order/count mismatch: fall back to per-certificate inspection
        for pem in pems:
            o = _run([exe, "x509", "-noout", "-subject", "-nameopt", "RFC2253"], pem.encode()).stdout.decode("utf-8", "replace")
            m = re.search(r"subject=\s*(.*)", o)
            if m:
                _TRUST.setdefault(m.group(1).strip(), pem)
    return _TRUST


def root_from_store(exe, issuer_subject):
    """Root certificate (described) whose subject equals issuer_subject, from the local trust store, else None."""
    pem = _trust_index(exe).get(issuer_subject)
    return describe_cert(exe, pem) if pem else None


def analyse_chain(exe, host, port, sni, sigalgs=None):
    pems = fetch_chain(exe, host, port, sni, sigalgs)
    if not pems:
        return {"served": False}
    certs = [describe_cert(exe, p) for p in pems]
    res = {"served": True, "certs": certs, "id": hashlib.sha256("".join(c["fingerprint"] for c in certs).encode()).hexdigest()[:8]}
    res["incomplete"] = len(certs) == 1 and not certs[0]["self_signed"]
    # Root: if the last cert sent is not self-signed, look its issuer up in local trust stores.
    last = certs[-1]
    root = last if last["self_signed"] else root_from_store(exe, last["issuer"])
    res["root"] = root
    res["root_sent"] = bool(last["self_signed"])
    ca_certs = [c for c in certs[1:]] + ([root] if root and not last["self_signed"] else [])
    res["p256_cas"] = [c["subject"] for c in ca_certs if c["p256"]]
    res["root_known"] = root is not None
    return res


def check_chain(host, port, sni):
    exe, ver = _openssl()
    if not exe:
        return {"status": "CANNOT_TEST", "detail": "no `openssl` on PATH; install it or inspect the chain in a browser (padlock > certificate)"}
    families = [("default", None), ("ecdsa-only", "ECDSA+SHA256:ECDSA+SHA384"), ("rsa-only", "RSA-PSS+SHA256:RSA+SHA256")]
    chains, seen = [], {}
    for name, sa in families:
        c = analyse_chain(exe, host, port, sni, sa)
        if not c["served"]:
            chains.append({"family": name, "served": False})
            continue
        if c["id"] in seen:
            seen[c["id"]]["also"].append(name)
            continue
        c["family"] = name
        c["also"] = []
        seen[c["id"]] = c
        chains.append(c)
    served = [c for c in chains if c.get("served")]
    if not served:
        return {"status": "CANNOT_TEST", "detail": "openssl s_client could not fetch a chain (%s)" % ver, "openssl": ver}
    bad = [c for c in served if c["p256_cas"]]
    unknown = [c for c in served if not c["root_known"]]
    status = "P256_CA_FOUND" if bad else ("ROOT_UNRESOLVED" if unknown else "CLEAN")
    leaf = served[0]["certs"][0]
    days = None
    if leaf["expires"]:
        days = (leaf["expires"] - dt.datetime.now(dt.timezone.utc)).days
    return {"status": status, "openssl": ver, "chains": chains, "leaf_expires_after_cutoff": bool(leaf["expires"] and leaf["expires"] > CUTOFF),
            "leaf_days_left": days}


# --------------------------------------------------------------------------
# 3. Who terminates TLS? (hints only; confirm with the user)
# --------------------------------------------------------------------------
HINTS = [("cf-ray", "Cloudflare"), ("x-vercel-id", "Vercel"), ("x-nf-request-id", "Netlify"),
         ("x-amz-cf-id", "Amazon CloudFront"), ("x-github-request-id", "GitHub Pages"),
         ("x-served-by", "Fastly or similar CDN"), ("x-azure-ref", "Azure Front Door"),
         ("fly-request-id", "Fly.io"), ("x-render-origin-server", "Render"),
         ("x-akamai-transformed", "Akamai"), ("x-sucuri-id", "Sucuri"), ("x-wix-request-id", "Wix"),
         ("x-shopify-stage", "Shopify"), ("x-wp-super-cache", "WordPress"), ("x-ms-request-id", "Azure")]


def fingerprint_host(host, port, sni):
    try:  # raw HEAD so the TLS SNI is the hostname even when we connect to a specific IP (--connect)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                s.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: pq-check/1\r\nConnection: close\r\n\r\n"
                           % sni.encode("idna").decode("ascii")).encode("ascii"))
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
        head = buf.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        h = {}
        for line in head[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                h[k.strip().lower()] = v.strip()
        status = int(head[0].split()[1]) if head and len(head[0].split()) > 1 else None
    except Exception as e:
        return {"error": "%s" % e}
    out = {"server": h.get("server"), "via": h.get("via"), "status": status}
    out["platform_hints"] = [name for key, name in HINTS if key in h]
    if h.get("alt-svc"):
        out["http3"] = True
    if "cloudflare" in (h.get("server") or "").lower() and "Cloudflare" not in out["platform_hints"]:
        out["platform_hints"].append("Cloudflare")
    if "amazons3" in (h.get("server") or "").lower():
        out["platform_hints"].append("Amazon S3 (usually behind CloudFront)")
    if "awselb" in (h.get("server") or "").lower():
        out["platform_hints"].append("AWS load balancer")
    try:
        out["ips"] = sorted({a[4][0] for a in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)})[:4]
    except OSError:
        pass
    return out


# --------------------------------------------------------------------------
def report(host, port, sni, do_chain, do_fp):
    res = {"host": host, "port": port, "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    res["key_exchange"] = check_key_exchange(host, port, sni)
    if do_chain and res["key_exchange"]["status"] != "UNREACHABLE":
        res["chain"] = check_chain(host, port, sni)
    if do_fp and res["key_exchange"]["status"] != "UNREACHABLE":
        res["platform"] = fingerprint_host(host, port, sni)
    res["days_to_chrome_cutoff"] = (CUTOFF - dt.datetime.now(dt.timezone.utc)).days
    return res


def print_human(r):
    ke = r["key_exchange"]
    print("== %s:%d   (%s)" % (r["host"], r["port"], r["checked_at"]))
    labels = {"PQ_ON": "PASS", "PQ_OFF": "FAIL", "PQ_OTHER": "FAIL", "NO_TLS13": "FAIL",
              "UNREACHABLE": "ERROR", "INCONCLUSIVE": "ERROR"}
    print("  hybrid ML-KEM   [%s] %s" % (labels.get(ke["status"], "?"), ke.get("detail", "")))
    if ke["status"] in ("PQ_OFF", "PQ_OTHER") and not ke.get("classic_ok", True):
        print("                  note: classic-only hello also failed; server may be rejecting probes, so treat as inconclusive")
    if "chain" in r:
        ch = r["chain"]
        if ch["status"] == "CANNOT_TEST":
            print("  cert chain      [ERROR] %s" % ch["detail"])
        else:
            tag = {"CLEAN": "PASS", "P256_CA_FOUND": "FAIL", "ROOT_UNRESOLVED": "UNKNOWN"}[ch["status"]]
            msg = {"CLEAN": "no P-256 CA key on the path to the root",
                   "P256_CA_FOUND": "P-256 CA key on the path: Chrome will distrust this chain from 2027-03-15 (verify the date)",
                   "ROOT_UNRESOLVED": "could not find the root in a local trust store; root key unchecked (not a pass)"}[ch["status"]]
            print("  cert chain      [%s] %s" % (tag, msg))
            for c in ch["chains"]:
                if not c.get("served"):
                    print("    - %-10s not served (server has no cert of this type)" % c["family"])
                    continue
                names = ",".join([c["family"]] + c["also"])
                print("    - chain served for: %s%s" % (names, "   [INCOMPLETE: intermediates not sent]" if c["incomplete"] else ""))
                for i, x in enumerate(c["certs"]):
                    role = "leaf" if i == 0 else ("root" if x["self_signed"] else "CA  ")
                    flag = "  <== P-256 CA" if (x["p256"] and i > 0) else ""
                    print("        %s %-9s %s   expires %s%s" % (role, x["key"], x["subject"][:70],
                          x["expires"].strftime("%Y-%m-%d") if x["expires"] else "?", flag))
                if not c["root_sent"]:
                    rt = c["root"]
                    if rt:
                        flag = "  <== P-256 CA" if rt["p256"] else ""
                        print("        root %-9s %s   (not sent; found in local trust store)%s" % (rt["key"], rt["subject"][:70], flag))
                    else:
                        print("        root ???       issuer %s   (not sent; NOT found locally: UNKNOWN)" % c["certs"][-1]["issuer"][:70])
            if ch.get("leaf_days_left") is not None:
                after = "after" if ch["leaf_expires_after_cutoff"] else "before"
                print("  leaf expires in %d days (%s the Chrome cutoff); cutoff is in %d days" % (
                    ch["leaf_days_left"], after, r["days_to_chrome_cutoff"]))
    if "platform" in r:
        p = r["platform"]
        if "error" in p:
            print("  platform        (HTTP fingerprint failed: %s)" % p["error"])
        else:
            print("  platform hints  %s | server: %s | ips: %s" % (
                ", ".join(p["platform_hints"]) or "none", p.get("server") or "-", ", ".join(p.get("ips", [])) or "-"))
    print()


def exit_code(results):
    code = 0
    for r in results:
        ke = r["key_exchange"]["status"]
        if ke in ("UNREACHABLE", "INCONCLUSIVE"):
            code = max(code, 2)
        elif ke != "PQ_ON":
            code = max(code, 1)
        ch = r.get("chain", {}).get("status")
        if ch in ("P256_CA_FOUND", "ROOT_UNRESOLVED"):
            code = max(code, 1)
        elif ch == "CANNOT_TEST":
            code = max(code, 2)
    return code


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("hosts", nargs="+", help="hostnames (apex, www, api ... check each; they may terminate TLS differently)")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--connect", help="connect to this IP/host but still send the hostname as SNI (test one origin / one backend)")
    ap.add_argument("--no-chain", action="store_true", help="skip the certificate-chain check")
    ap.add_argument("--no-fingerprint", action="store_true", help="skip the HTTP platform fingerprint")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args()
    results = []
    for h in a.hosts:
        h = re.sub(r"^https?://", "", h).split("/")[0]
        results.append(report(a.connect or h, a.port, h, not a.no_chain, not a.no_fingerprint))
        results[-1]["host"] = h
    if a.json:
        def default(o):
            return o.isoformat() if isinstance(o, dt.datetime) else str(o)
        print(json.dumps(results, indent=2, default=default))
    else:
        for r in results:
            print_human(r)
    sys.exit(exit_code(results))


if __name__ == "__main__":
    main()
