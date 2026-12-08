import argparse
import hashlib
import os
import socket
import struct
import threading

import pytest

from sshaudit import _core as core
from sshaudit import _ssh as ssh
from sshaudit import cli

MODERN = {"kex": ["curve25519-sha256", "diffie-hellman-group16-sha512", "kex-strict-s-v00@openssh.com"],
          "hostkey": ["ssh-ed25519", "rsa-sha2-512"], "enc": ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-gcm@openssh.com"],
          "mac": ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]}
LEGACY = {"kex": ["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"], "hostkey": ["ssh-rsa", "ssh-dss"],
          "enc": ["aes128-ctr", "aes128-cbc", "3des-cbc", "arcfour"], "mac": ["hmac-sha1", "hmac-md5", "hmac-sha1-96"]}


def rsa_blob(bits):
    n = (1 << (bits - 1)) | 1
    return ssh.string("ssh-rsa") + ssh.mpint(65537) + ssh.mpint(n)


def ed_blob(seed=b"A"):
    return ssh.string("ssh-ed25519") + ssh.string(hashlib.sha256(seed).digest())


def dss_blob():
    return ssh.string("ssh-dss") + ssh.mpint((1 << 1023) | 1) + ssh.mpint(3) + ssh.mpint(2) + ssh.mpint(5)


class FakeSSH:
    """Server side of the same transport: banner, KEXINIT, curve25519 / DH reply, NEWKEYS, user-auth answer."""

    def __init__(self, algs=MODERN, banner=b"SSH-2.0-OpenSSH_9.9", keys=None, methods=("publickey", "password"), none_ok=False,
                 auth_banner="", pre_banner=()):
        self.algs, self.banner, self.methods, self.none_ok, self.auth_banner, self.pre = algs, banner, methods, none_ok, auth_banner, pre_banner
        self.keys = keys or {"ssh-ed25519": ed_blob(), "rsa-sha2-512": rsa_blob(3072), "ssh-rsa": rsa_blob(3072), "ssh-dss": dss_blob()}
        self.users = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def close(self):
        self.sock.close()

    def handle(self, c):
        t = object.__new__(ssh.Transport)
        t.sock, t.buf, t.seq_out, t.seq_in, t.enc_out, t.enc_in = c, b"", 0, 0, None, None
        t.info = ssh.ServerInfo()
        c.settimeout(5)
        try:
            for line in self.pre:
                c.sendall(line + b"\r\n")
            c.sendall(self.banner + b"\r\n")
            if not self.banner.startswith(b"SSH-2") and not self.banner.startswith(b"SSH-1.99"):
                return
            v_c = t._line().rstrip(b"\r\n")
            a = self.algs
            i_s = ssh.build_kexinit(a["kex"], a["hostkey"], a["enc"], a["mac"])
            t.send(i_s)
            i_c = t.recv()
            ck = ssh.parse_kexinit(i_c)
            kex_alg = next(k for k in ck["kex"] if k in a["kex"])
            hk_alg = next(h for h in ck["hostkey"] if h in a["hostkey"])
            k_s = self.keys[hk_alg]
            msg = t.recv()
            kind, group, hfn = ssh.KEX_METHODS[kex_alg]
            if kind == "x25519":
                q_c = ssh.Reader(msg, 1).string()
                priv = os.urandom(32)
                q_s = ssh.x25519(priv)
                k = int.from_bytes(ssh.x25519(priv, q_c), "big")
                mid = ssh.string(q_c) + ssh.string(q_s)
                reply_mid = ssh.string(q_s)
            else:
                e = ssh.Reader(msg, 1).mpint()
                p = ssh.prime(group)
                y = int.from_bytes(os.urandom(32), "big")
                f = pow(2, y, p)
                k = pow(e, y, p)
                mid = ssh.mpint(e) + ssh.mpint(f)
                reply_mid = ssh.mpint(f)
            t.send(bytes([31]) + ssh.string(k_s) + reply_mid + ssh.string(ssh.string(hk_alg) + ssh.string(bytes(64))))
            nk = t.recv()
            if nk[0] != 21:
                return
            h = hfn(ssh.string(v_c) + ssh.string(self.banner) + ssh.string(i_c) + ssh.string(i_s) + ssh.string(k_s) + mid + ssh.mpint(k)).digest()
            t.send(bytes([21]))
            kb = ssh.mpint(k)

            def derive(letter, n):
                out = hfn(kb + h + letter + h).digest()
                while len(out) < n:
                    out += hfn(kb + h + out).digest()
                return out[:n]

            mac = next(m for m in ck["mac_sc"] if m in a["mac"])
            mh, ml = ssh.MACS[mac]
            t.enc_in = [derive(b"C", 16), int.from_bytes(derive(b"A", 16), "big"), derive(b"E", ml), mh, ml]
            t.enc_out = [derive(b"D", 16), int.from_bytes(derive(b"B", 16), "big"), derive(b"F", ml), mh, ml]
            sr = t.recv()
            assert sr[0] == 5
            t.send(bytes([6]) + ssh.string("ssh-userauth"))
            ua = ssh.Reader(t.recv(), 1)
            self.users.append((ua.string().decode(), ua.string().decode(), ua.string().decode()))
            if self.auth_banner:
                t.send(bytes([53]) + ssh.string(self.auth_banner) + ssh.string(""))
            if self.none_ok:
                t.send(bytes([52]))
            else:
                t.send(bytes([51]) + ssh.string(",".join(self.methods)) + b"\x00")
            t.recv()  # wait for the client to go away
        except (OSError, ssh.SSHError, StopIteration, AssertionError):
            pass
        finally:
            c.close()


def args(**kw):
    a = argparse.Namespace(timeout=5.0, no_auth=False, auth_user=None, no_host_keys=False, no_password_finding=False, min_algo_severity="low", auth_users=[])
    a.__dict__.update(kw)
    return a


def audit(srv, **kw):
    return cli.audit(core.Target("127.0.0.1", srv.port), args(**kw))


def checks(res):
    return {f.check: f for f in res[1]}


# --- primitives ---------------------------------------------------------------------------------------------------------

def test_mpint_encoding_rfc4251():
    assert ssh.mpint(0) == b"\x00\x00\x00\x00"
    assert ssh.mpint(0x9A378F9B2E332A7) == bytes.fromhex("0000000809a378f9b2e332a7")
    assert ssh.mpint(0x80) == bytes.fromhex("000000020080")


def test_modp_primes_match_rfc3526():
    p14 = ssh.prime("group14")
    assert hex(p14).startswith("0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd1")
    assert p14.bit_length() == 2048 and pow(2, p14 - 1, p14) == 1
    assert ssh.prime("group1").bit_length() == 1024 and hex(ssh.prime("group1")).endswith("ffffffffffffffff")


def test_x25519_rfc7748_vectors():
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    assert ssh.x25519(k, u).hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    assert ssh.x25519(alice).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"


def test_kexinit_roundtrip():
    p = ssh.build_kexinit(["a", "b"], ["ssh-ed25519"], ["aes128-ctr"], ["hmac-sha1"])
    k = ssh.parse_kexinit(p)
    assert k["kex"] == ["a", "b"] and k["enc_sc"] == ["aes128-ctr"] and k["comp_cs"] == ["none"] and k["lang_cs"] == []


def test_parse_host_key():
    assert (ssh.parse_host_key(rsa_blob(1024)).type, ssh.parse_host_key(rsa_blob(1024)).bits) == ("ssh-rsa", 1024)
    assert ssh.parse_host_key(dss_blob()).bits == 1024
    k = ssh.parse_host_key(ed_blob())
    assert k.type == "ssh-ed25519" and k.bits == 256 and k.fingerprint.startswith("SHA256:") and "=" not in k.fingerprint
    e = ssh.parse_host_key(ssh.string("ecdsa-sha2-nistp384") + ssh.string("nistp384") + ssh.string(b"\x04" + bytes(96)))
    assert e.bits == 384


def test_terrapin_rules():
    assert cli.terrapin({"kex": ["curve25519-sha256"], "enc_sc": ["chacha20-poly1305@openssh.com"]})["chacha20-poly1305"]
    assert cli.terrapin({"kex": ["curve25519-sha256", "kex-strict-s-v00@openssh.com"], "enc_sc": ["chacha20-poly1305@openssh.com"]}) is None
    assert cli.terrapin({"kex": ["x"], "enc_sc": ["aes128-cbc"], "mac_sc": ["hmac-sha2-256-etm@openssh.com"]})["cbc_with_etm"]
    assert cli.terrapin({"kex": ["x"], "enc_sc": ["aes128-ctr"], "mac_sc": ["hmac-sha2-256-etm@openssh.com"]}) is None


def test_lookup_gss_prefix():
    assert cli.lookup(cli.KEX_WEAK, "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==")[0] == "medium"
    assert cli.lookup(cli.KEX_WEAK, "curve25519-sha256") is None


# --- end to end ---------------------------------------------------------------------------------------------------------

def test_modern_server():
    srv = FakeSSH()
    try:
        res = audit(srv)
        row = res[0][0]
        assert row["software"] == "OpenSSH 9.9" and row["auth_methods"] == "publickey,password"
        assert row["host_keys"] == "ed25519-256 rsa-3072"
        assert set(checks(res)) == {"ssh-password-auth"}
        assert srv.users[0][0].startswith("sshaudit-") and srv.users[0][1:] == ("ssh-connection", "none")
    finally:
        srv.close()


def test_legacy_server_dh_group14_sha1_and_hmac_sha1_transport():
    srv = FakeSSH(LEGACY, banner=b"SSH-2.0-OpenSSH_7.4", keys={"ssh-rsa": rsa_blob(1024), "ssh-dss": dss_blob()}, methods=("password",))
    try:
        res = audit(srv)
        c = checks(res)
        assert c["ssh-weak-kex"].severity == "medium" and "diffie-hellman-group1-sha1" in c["ssh-weak-kex"].evidence["algorithms"]
        assert c["ssh-weak-cipher"].severity == "medium" and set(c["ssh-weak-cipher"].evidence["algorithms"]) == {"aes128-cbc", "3des-cbc", "arcfour"}
        assert c["ssh-weak-mac"].severity == "medium"
        assert c["ssh-weak-hostkey-alg"].severity == "medium"
        assert c["ssh-dsa-host-key"].evidence["bits"] == 1024
        assert c["ssh-weak-host-key"].severity == "high"
        assert c["ssh-eol"].severity == "medium"
        assert "ssh-cve-2018-15473" in c
        assert "ssh-terrapin" not in c  # CBC but no -etm MAC
        assert res[0][0]["auth_methods"] == "password"
    finally:
        srv.close()


def test_terrapin_and_backport_lowered_cve():
    algs = dict(MODERN, kex=["curve25519-sha256"])
    srv = FakeSSH(algs, banner=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
    try:
        c = checks(audit(srv))
        assert c["ssh-terrapin"].severity == "medium" and c["ssh-terrapin"].evidence["chacha20-poly1305"]
        assert c["ssh-cve-2024-6387"].severity == "medium" and c["ssh-cve-2024-6387"].evidence["backport_possible"]
    finally:
        srv.close()


def test_none_auth_accepted_and_banner():
    srv = FakeSSH(none_ok=True, auth_banner="Authorized use only\n", pre_banner=(b"Welcome to router",))
    try:
        res = audit(srv, auth_user="admin")
        c = checks(res)
        assert c["ssh-no-auth"].severity == "critical" and c["ssh-no-auth"].evidence["user"] == "admin"
        assert res[0][0]["auth_banner"].startswith("Authorized") and res[0][0]["pre_banner"] == "Welcome to router"
    finally:
        srv.close()


def test_ssh1_only_server():
    srv = FakeSSH(banner=b"SSH-1.5-Cisco-1.25")
    try:
        res = audit(srv)
        assert checks(res)["ssh-protocol-1"].title.endswith("only")
    finally:
        srv.close()


def test_options_skip_work():
    srv = FakeSSH()
    try:
        res = audit(srv, no_auth=True, no_host_keys=True, no_password_finding=True)
        assert res[0][0]["auth_methods"] == "" and res[0][0]["host_keys"] == "" and res[1] == []
        assert srv.users == []
    finally:
        srv.close()


def test_min_algo_severity_medium_hides_low_only_lists():
    algs = dict(MODERN, enc=["aes128-ctr", "aes256-cbc"], kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"])
    srv = FakeSSH(algs)
    try:
        assert "ssh-weak-cipher" in checks(audit(srv))
        assert "ssh-weak-cipher" not in checks(audit(srv, min_algo_severity="medium"))
    finally:
        srv.close()


def test_shared_host_keys():
    rows = [{"host": "10.0.0.1", "fingerprints": ["SHA256:a", "SHA256:b"]}, {"host": "10.0.0.2", "fingerprints": ["SHA256:a"]},
            {"host": "10.0.0.3", "fingerprints": ["SHA256:c"]}]
    f = cli.shared_keys(rows)
    assert len(f) == 1 and f[0].evidence == {"fingerprint": "SHA256:a", "hosts": ["10.0.0.1", "10.0.0.2"]}


def test_not_ssh_and_closed():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args(timeout=1)) is None


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "-p", "22,2222"])
    assert a.ports == [22, 2222] and a.timeout == 5.0 and not a.no_auth


# -- final pass: per-user authentication methods ----------------------------------------
def test_per_user_methods(monkeypatch):
    base = {"banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "pre_banner": [], "kexinit": {"kex": ["curve25519-sha256"],
            "hostkey": ["ssh-ed25519"], "enc_sc": ["aes128-ctr"], "mac_sc": ["hmac-sha2-256"], "enc_cs": [], "mac_cs": []},
            "host_keys": [], "errors": []}
    per = {None: ["publickey"], "root": ["publickey", "password"], "deploy": ["publickey"]}

    def fake_scan(host, port, timeout, host_keys, user):
        u = None if user.startswith("sshaudit-") else user
        return dict(base, auth={"user": user, "methods": per[u], "none_accepted": False, "banner": ""})
    monkeypatch.setattr(cli.ssh, "scan", fake_scan)
    res = cli.audit(core.Target("10.0.0.5", 22), args(auth_users=["root", "deploy"]))
    f = [x for x in res[1] if x.check == "ssh-per-user-methods"]
    assert len(f) == 1 and f[0].severity == "medium" and f[0].evidence["user"] == "root" and "password" in f[0].title
    assert "root: publickey,password" in res[0][0]["per_user"]
