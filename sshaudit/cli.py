"""SSHAudit — SSH servers on the internal network: SSH protocol 1, weak key exchange / cipher / MAC / host-key
algorithms, the Terrapin prefix-truncation attack (CVE-2023-48795), small or DSA host keys, host keys shared between
machines (cloned images), password / keyboard-interactive authentication, servers that accept 'none' authentication,
and the server software against known CVEs and end-of-life releases. A real key exchange is run in pure Python to read
every host key and to ask the user-auth service which methods it allows — no password or key is ever sent."""
from __future__ import annotations

import functools
import os

from . import __version__
from . import _core as core
from . import _eol as eol
from . import _services as services
from . import _ssh as ssh

KEX_WEAK = {
    "diffie-hellman-group1-sha1": ("medium", "1024-bit MODP group with SHA-1"),
    "gss-group1-sha1-": ("medium", "GSSAPI with the 1024-bit group and SHA-1"),
    "rsa1024-sha1": ("medium", "1024-bit RSA key transport with SHA-1"),
    "diffie-hellman-group-exchange-sha1": ("low", "SHA-1 exchange hash"),
    "diffie-hellman-group14-sha1": ("low", "SHA-1 exchange hash"),
    "gss-gex-sha1-": ("low", "SHA-1 exchange hash"),
    "gss-group14-sha1-": ("low", "SHA-1 exchange hash"),
}
CIPHER_WEAK = {
    "none": ("high", "no encryption"),
    "des-cbc": ("high", "56-bit DES"), "des-cbc@ssh.com": ("high", "56-bit DES"),
    "arcfour": ("medium", "RC4"), "arcfour128": ("medium", "RC4"), "arcfour256": ("medium", "RC4"),
    "3des-cbc": ("medium", "64-bit block cipher (SWEET32), CBC"), "blowfish-cbc": ("medium", "64-bit block cipher, CBC"),
    "cast128-cbc": ("medium", "64-bit block cipher, CBC"), "idea-cbc": ("medium", "64-bit block cipher, CBC"),
    "aes128-cbc": ("low", "CBC mode (plaintext recovery, CVE-2008-5161)"), "aes192-cbc": ("low", "CBC mode"),
    "aes256-cbc": ("low", "CBC mode"), "rijndael-cbc@lysator.liu.se": ("low", "CBC mode"),
}
MAC_WEAK = {
    "none": ("high", "no integrity protection"),
    "hmac-md5": ("medium", "MD5"), "hmac-md5-etm@openssh.com": ("medium", "MD5"), "hmac-md5-96": ("medium", "MD5, 96-bit tag"),
    "hmac-md5-96-etm@openssh.com": ("medium", "MD5, 96-bit tag"),
    "hmac-sha1-96": ("low", "96-bit tag"), "hmac-sha1-96-etm@openssh.com": ("low", "96-bit tag"),
    "umac-64@openssh.com": ("low", "64-bit tag"), "umac-64-etm@openssh.com": ("low", "64-bit tag"),
    "hmac-ripemd160": ("low", "RIPEMD-160"), "hmac-ripemd160@openssh.com": ("low", "RIPEMD-160"),
}
HOSTKEY_ALG_WEAK = {"ssh-dss": ("medium", "DSA (1024-bit, SHA-1)"), "ssh-rsa": ("low", "RSA signatures with SHA-1"),
                    "x509v3-sign-dss": ("medium", "DSA"), "x509v3-sign-rsa": ("low", "SHA-1")}
SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def lookup(table: dict, alg: str):
    if alg in table:
        return table[alg]
    for k, v in table.items():
        if k.endswith("-") and alg.startswith(k):  # GSSAPI names carry a mechanism suffix
            return v
    return None


def worst(sevs) -> str:
    return max(sevs, key=SEV_ORDER.index)


def lower(sev: str) -> str:
    return SEV_ORDER[max(1, SEV_ORDER.index(sev) - 1)]


def terrapin(kx: dict) -> dict | None:
    """CVE-2023-48795: vulnerable when ChaCha20-Poly1305 or a CBC cipher with an encrypt-then-MAC MAC can be negotiated
    and the server does not offer strict key exchange."""
    enc = set(kx.get("enc_cs", [])) | set(kx.get("enc_sc", []))
    macs = set(kx.get("mac_cs", [])) | set(kx.get("mac_sc", []))
    if "kex-strict-s-v00@openssh.com" in kx.get("kex", []):
        return None
    chacha = "chacha20-poly1305@openssh.com" in enc
    cbc_etm = any(e.endswith("-cbc") or "cbc@" in e for e in enc) and any("-etm@" in m for m in macs)
    if not (chacha or cbc_etm):
        return None
    return {"chacha20-poly1305": chacha, "cbc_with_etm": cbc_etm}


def audit(target, args):
    host, port = target.host, target.port
    hp = core.hostport(host, port)
    user = None if args.no_auth else (args.auth_user or "sshaudit-" + os.urandom(3).hex())
    try:
        res = ssh.scan(host, port, args.timeout, not args.no_host_keys, user)
    except (OSError, ssh.SSHError) as e:
        core.debug("%s: %s" % (hp, e))
        return None
    banner = res["banner"]
    if not banner:
        return None
    for err in res["errors"]:
        core.debug("%s: %s" % (hp, err))
    F = []

    def add(check, sev, title, detail, evidence, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, evidence, fix))

    svc = services.parse_ssh(banner)
    kx = res["kexinit"]
    auth = res["auth"] or {}
    keys = res["host_keys"]
    row = {"host": host, "port": port, "banner": banner, "software": ("%s %s" % (svc.get("product", ""), svc.get("version", ""))).strip(),
           "protocol": svc.get("protocol", ""), "kex": ",".join(kx.get("kex", [])), "hostkey_algs": ",".join(kx.get("hostkey", [])),
           "ciphers": ",".join(kx.get("enc_sc", [])), "macs": ",".join(kx.get("mac_sc", [])),
           "host_keys": " ".join("%s-%d" % (k.type.replace("ssh-", "").replace("ecdsa-sha2-", ""), k.bits) for k in keys),
           "fingerprints": [k.fingerprint for k in keys], "auth_methods": ",".join(auth.get("methods", [])),
           "auth_banner": (auth.get("banner") or "")[:300], "weak": "", "pre_banner": " | ".join(res["pre_banner"])[:300]}

    if banner.startswith(("SSH-1.", "SSH-1-")):
        v1_only = not banner.startswith("SSH-1.99")
        add("ssh-protocol-1", "high", "SSH protocol version 1 %s" % ("only" if v1_only else "enabled"),
            "%s announces %s: SSH-1 has a CRC-32 integrity check that allows session hijacking and insertion attacks and is "
            "unmaintained since 2001." % (hp, banner.split("-", 2)[1] if banner.count("-") >= 2 else banner),
            {"banner": banner}, "Disable protocol 1 (OpenSSH: Protocol 2) or replace the device's SSH stack.")
        if v1_only:
            return [row], F

    weak_tags = []
    for field_names, table, check, label, fix in (
            (("kex",), KEX_WEAK, "ssh-weak-kex", "key exchange", "Remove them from KexAlgorithms (prefer sntrup761x25519-sha512, "
             "curve25519-sha256, diffie-hellman-group16/18-sha512)."),
            (("enc_cs", "enc_sc"), CIPHER_WEAK, "ssh-weak-cipher", "ciphers", "Remove them from Ciphers (keep chacha20-poly1305, "
             "aes*-gcm, aes*-ctr)."),
            (("mac_cs", "mac_sc"), MAC_WEAK, "ssh-weak-mac", "MACs", "Remove them from MACs (keep hmac-sha2-256/512-etm, umac-128-etm)."),
            (("hostkey",), HOSTKEY_ALG_WEAK, "ssh-weak-hostkey-alg", "host-key signature algorithms",
             "Remove them from HostKeyAlgorithms (ssh-rsa: use rsa-sha2-256/512; drop DSA host keys).")):
        offered = list(dict.fromkeys(a for f in field_names for a in kx.get(f, [])))
        bad = [(a, lookup(table, a)) for a in offered if lookup(table, a)]
        if not bad:
            continue
        sev = worst(s for _, (s, _) in bad)
        if sev == "low" and args.min_algo_severity == "medium":
            continue
        weak_tags.append(check.replace("ssh-weak-", ""))
        add(check, sev, "Weak SSH %s offered" % label, "%s offers %s." % (hp, "; ".join("%s (%s)" % (a, why) for a, (_, why) in bad)),
            {"algorithms": [a for a, _ in bad]}, fix)
    row["weak"] = " ".join(weak_tags)

    t = terrapin(kx)
    if t:
        add("ssh-terrapin", "medium", "Terrapin prefix truncation (CVE-2023-48795)", "%s offers %s without strict key exchange "
            "(kex-strict-s-v00@openssh.com): a man-in-the-middle can drop messages at the start of the secure channel, e.g. "
            "the extension negotiation that enables keystroke-timing countermeasures." % (hp, " and ".join(
                n for n, on in (("chacha20-poly1305@openssh.com", t["chacha20-poly1305"]), ("a CBC cipher with an -etm MAC", t["cbc_with_etm"])) if on)),
            t, "Update the SSH server to a release with strict key exchange (OpenSSH 9.6+, or the vendor fix) or disable "
            "chacha20-poly1305@openssh.com and the *-etm@openssh.com MACs.")

    for k in keys:
        if k.type == "ssh-dss":
            add("ssh-dsa-host-key", "medium", "DSA host key", "%s still has a DSA host key (%d-bit, SHA-1 signatures)." % (hp, k.bits),
                {"type": k.type, "bits": k.bits, "fingerprint": k.fingerprint}, "Remove the DSA host key and HostKey line.")
        elif k.type == "ssh-rsa" and k.bits and k.bits < 2048:
            add("ssh-weak-host-key", "high" if k.bits <= 1024 else "medium", "Weak RSA host key (%d-bit)" % k.bits,
                "%s's RSA host key is %d bits." % (hp, k.bits), {"type": k.type, "bits": k.bits, "fingerprint": k.fingerprint},
                "Generate a new RSA host key of at least 3072 bits (ssh-keygen -t rsa -b 3072) or use Ed25519.")

    if auth.get("none_accepted"):
        add("ssh-no-auth", "critical", "SSH login without authentication", "%s accepted the 'none' authentication method for user "
            "'%s': a session opens without any password or key." % (hp, auth.get("user")), {"user": auth.get("user")},
            "Require authentication (PermitEmptyPasswords no; check PAM and the device's SSH settings).")
    pw = [m for m in auth.get("methods", []) if m in ("password", "keyboard-interactive")]
    if pw and not args.no_password_finding:
        add("ssh-password-auth", "low", "SSH password authentication enabled", "%s allows %s: accounts on it can be guessed or "
            "sprayed, and stolen passwords work from anywhere on the network." % (hp, " and ".join(pw)),
            {"methods": auth.get("methods")}, "Use public-key (or certificate / GSSAPI) authentication only: PasswordAuthentication no, "
            "KbdInteractiveAuthentication no.")

    per_user = {}
    if auth.get("methods") is not None and not args.no_auth:
        base = set(auth.get("methods") or [])
        for u in args.auth_users or []:
            try:
                r2 = ssh.scan(host, port, args.timeout, False, u)
            except (OSError, ssh.SSHError) as e:
                core.debug("%s auth for %s: %s" % (hp, u, e))
                continue
            a2 = r2.get("auth") or {}
            if a2.get("none_accepted"):
                per_user[u] = ["(none accepted)"]
            elif a2.get("methods") is not None:
                per_user[u] = a2["methods"]
        differ = {u: m for u, m in per_user.items() if set(m) != base}
        if per_user:
            row["per_user"] = "; ".join("%s: %s" % (u, ",".join(m)) for u, m in per_user.items())
        for u, m in differ.items():
            extra = [x for x in m if x in ("password", "keyboard-interactive", "(none accepted)") and x not in base]
            add("ssh-per-user-methods", "medium" if extra else "info",
                "SSH offers %s different methods than other users%s" % (u, " (%s)" % ", ".join(extra) if extra else ""),
                "%s answers the 'none' request for '%s' with %s, but with %s for a random name: a Match block treats this "
                "account differently%s. The difference also confirms the account exists." % (
                    hp, u, ",".join(m) or "-", ",".join(sorted(base)) or "-",
                    ", and lets it log in with a password where others cannot" if extra else ""),
                {"user": u, "methods": m, "baseline": sorted(base)},
                "Review Match User / Match Group blocks in sshd_config; do not allow password logins for privileged accounts "
                "(PermitRootLogin prohibit-password).")

    if svc.get("product") and svc.get("version"):
        a = eol.assess(svc["product"], svc["version"], banner=banner)
        if a:
            caveat = (" The banner comes from a distribution package; distributions backport fixes, so confirm with the "
                      "package version.") if a.backport_possible else ""
            if a.status == "end-of-life":
                add("ssh-eol", "medium", "End-of-life SSH server: %s %s" % (a.product, svc["version"]), a.reason + "." + caveat,
                    {"product": a.product, "version": svc["version"], "banner": banner}, "Upgrade to a supported release.")
            for v in a.vulns:
                sev = lower(v.severity) if a.backport_possible else v.severity
                add("ssh-" + v.cve.lower(), sev, "%s %s: %s (%s)" % (a.product, svc["version"], v.title, v.cve),
                    "%s is in the affected range of %s.%s%s" % (banner, v.cve, " Condition: " + v.note + "." if v.note else "", caveat),
                    {"cve": v.cve, "banner": banner, "backport_possible": a.backport_possible},
                    "Update %s to a fixed release." % a.product)
    return [row], F


def shared_keys(rows: list) -> list:
    """Host keys seen on more than one host: cloned images, so one stolen key impersonates them all."""
    seen: dict = {}
    for r in rows:
        for fp in r.get("fingerprints", []):
            seen.setdefault(fp, set()).add(r["host"])
    out = []
    for fp, hosts in seen.items():
        if len(hosts) > 1:
            hs = sorted(hosts)
            out.append(core.Finding(hs[0], 22, "ssh-shared-host-key", "Same SSH host key on %d hosts" % len(hs), "medium",
                                    "Host key %s is used by %s: the machines were cloned without regenerating keys, so the private "
                                    "key from any of them lets an attacker impersonate all of them." % (fp, ", ".join(hs[:20])),
                                    {"fingerprint": fp, "hosts": hs}, "Regenerate host keys on every clone (rm /etc/ssh/ssh_host_*; "
                                    "ssh-keygen -A) and make it part of the image's first-boot step."))
    return out


async def run(args) -> int:
    targets = core.build_targets(args, services=("ssh",), ports=tuple(args.ports))
    targets = core.with_ports(targets, args.ports)
    report = core.Report("sshaudit", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "services")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    report.findings += shared_keys(report.results)
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("software", "SOFTWARE"), ("host_keys", "HOST KEYS"), ("auth_methods", "AUTH METHODS"),
           ("weak", "WEAK ALGORITHMS")]


def parser():
    p = core.base_parser("sshaudit", "SSH server audit: protocol 1, weak algorithms, Terrapin, host keys (size, DSA, reuse across "
                         "hosts), password / none authentication, versions with known CVEs. No password or key is sent.", __version__,
                         epilog="examples:\n  sshaudit 10.0.0.0/24\n  sshaudit --from portprobe.json -o ssh.json\n"
                                "  sshaudit 10.0.0.5 -p 22,2222 --no-auth")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, default=[22], help="ports for targets without one (default 22)")
    g.add_argument("--auth-user", help="user name for the 'none' authentication query (default: a random, non-existent name)")
    g.add_argument("--auth-users", type=lambda v: [x.strip() for x in v.split(",") if x.strip()], default=[], metavar="LIST",
                   help="also ask the methods for these user names (e.g. root,admin) and report differences from a random name")
    g.add_argument("--no-auth", action="store_true", help="do not query authentication methods (no encrypted session is set up)")
    g.add_argument("--no-host-keys", action="store_true", help="skip the per-type host-key exchanges")
    g.add_argument("--no-password-finding", action="store_true", help="do not report password authentication as a finding")
    g.add_argument("--min-algo-severity", choices=("low", "medium"), default="low",
                   help="medium = do not report algorithm lists whose worst entry is only low (CBC, SHA-1 KEX, ssh-rsa)")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
