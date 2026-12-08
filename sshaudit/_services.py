"""Service identification for open TCP ports: banners, protocol probes and product / version extraction.
Every probe is a harmless request a normal client would send first (no logins, no writes)."""
from __future__ import annotations

import asyncio
import re
import ssl
import struct
from typing import Optional

from . import _core as core

# Curated list of the TCP ports that matter in internal and external network tests (~250 ports).
TOP_PORTS = sorted(set([
    7, 9, 13, 21, 22, 23, 25, 26, 37, 49, 53, 69, 79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106, 110, 111, 113, 119,
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 593, 623, 631, 636,
    646, 873, 902, 990, 993, 995, 1025, 1026, 1027, 1080, 1099, 1110, 1158, 1194, 1214, 1241, 1311, 1352, 1433, 1434, 1494,
    1521, 1522, 1583, 1720, 1723, 1741, 1755, 1830, 1883, 1900, 2000, 2001, 2049, 2082, 2083, 2086, 2087, 2100, 2121, 2179,
    2222, 2301, 2375, 2376, 2379, 2380, 2381, 2483, 2484, 2601, 2604, 3000, 3001, 3128, 3260, 3268, 3269, 3306, 3389, 3478,
    3632, 3690, 3780, 4000, 4040, 4369, 4443, 4444, 4505, 4506, 4567, 4646, 4786, 4848, 5000, 5001, 5005, 5038, 5060, 5061,
    5080, 5222, 5269, 5353, 5432, 5433, 5555, 5560, 5601, 5631, 5632, 5666, 5672, 5800, 5801, 5900, 5901, 5902, 5984, 5985,
    5986, 6000, 6001, 6080, 6082, 6379, 6443, 6543, 6660, 6667, 6697, 7000, 7001, 7002, 7070, 7071, 7077, 7199, 7443, 7474,
    7547, 7777, 8000, 8001, 8008, 8009, 8010, 8042, 8060, 8069, 8080, 8081, 8082, 8083, 8086, 8088, 8089, 8090, 8091, 8095,
    8161, 8180, 8181, 8200, 8222, 8243, 8280, 8281, 8300, 8333, 8443, 8444, 8500, 8530, 8531, 8834, 8880, 8888, 8983, 9000,
    9001, 9042, 9043, 9060, 9080, 9090, 9091, 9092, 9100, 9160, 9200, 9300, 9389, 9418, 9443, 9500, 9800, 9990, 9999, 10000,
    10001, 10050, 10051, 10250, 10255, 10443, 11211, 11214, 12000, 15672, 16010, 18080, 19000, 20000, 25565, 27017, 27018,
    28017, 32400, 47001, 49152, 50000, 50070, 61616,

    102, 502, 1280, 1414, 1911, 2404, 4243, 5480, 5701, 5989, 6160, 8006, 8014, 8015, 8111, 8123, 8793, 9102, 9392, 9401, 9419, 9440, 34567, 44818,
]))

QUICK_PORTS = [21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 636, 993, 995, 1433, 1521, 2049, 3306,
               3389, 5432, 5900, 5985, 5986, 6379, 8080, 8443, 9200, 11211, 27017]

PORT_HINTS = {
    102: "iso-tsap", 427: "svrloc", 502: "modbus", 548: "afp", 554: "rtsp", 1414: "ibm-mq", 1911: "niagara-fox", 2179: "vmrdp", 2404: "iec-104", 3260: "iscsi", 4243: "docker", 5480: "vami", 5701: "hazelcast", 5989: "wbem-https", 6160: "veeam", 8006: "proxmox", 8111: "teamcity", 8554: "rtsp", 8793: "airflow", 9392: "veeam", 9401: "veeam", 9419: "veeam", 10000: "ndmp", 20000: "dnp", 34567: "dvrip", 44818: "EtherNetIP-2",
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http", 88: "kerberos", 110: "pop3",
    111: "rpcbind", 199: "smux", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "smtp", 636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1099: "java-rmi",
    1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker", 2379: "etcd", 3268: "ldap-gc",
    3269: "ldaps-gc", 3306: "mysql", 3389: "rdp", 4369: "epmd", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 5901: "vnc",
    5984: "couchdb", 5985: "winrm", 5986: "winrm-https", 6379: "redis", 6443: "kubernetes", 8009: "ajp", 8080: "http",
    8443: "https", 9042: "cassandra", 9092: "kafka", 9200: "elasticsearch", 9389: "adws", 10250: "kubelet", 11211: "memcached",
    15672: "rabbitmq-mgmt", 27017: "mongodb", 50070: "hadoop",
}

TLS_FIRST = {443, 465, 636, 990, 993, 995, 2376, 3269, 5986, 6443, 7443, 8443, 9443, 10250, 10443}


def _svc(service: str = "", product: str = "", version: str = "", tls: bool = False, banner: str = "", **extra) -> dict:
    d = {"service": service, "product": product, "version": version, "tls": tls, "banner": banner}
    d.update({k: v for k, v in extra.items() if v not in (None, "", [], {})})
    return d


# --------------------------------------------------------------------------- banner parsing

_SSH = re.compile(r"^SSH-([\d.]+)-([^\s\r\n]+)(?:\s+([^\r\n]*))?")
_SSH_SOFT = [(re.compile(r"^OpenSSH_([\w.]+)", re.I), "OpenSSH"), (re.compile(r"^dropbear_([\w.]+)", re.I), "Dropbear"),
             (re.compile(r"^Cisco-([\w.]+)"), "Cisco SSH"), (re.compile(r"^ROSSSH"), "MikroTik RouterOS SSH"),
             (re.compile(r"^libssh[-_]([\w.]+)", re.I), "libssh"), (re.compile(r"^WeOnlyDo"), "WeOnlyDo SSH"),
             (re.compile(r"^mod_sftp"), "ProFTPD mod_sftp"), (re.compile(r"^Serv-U"), "Serv-U"),
             (re.compile(r"^paramiko_([\w.]+)", re.I), "Paramiko"), (re.compile(r"^Go"), "Go x/crypto/ssh")]
_FTP = [(re.compile(r"vsFTPd ([\d.]+)", re.I), "vsftpd"), (re.compile(r"ProFTPD ([\d.]+\w*)", re.I), "ProFTPD"),
        (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd"), (re.compile(r"FileZilla Server(?: version)? ([\d.]+\w*)", re.I), "FileZilla Server"),
        (re.compile(r"Microsoft FTP Service", re.I), "Microsoft IIS FTP"), (re.compile(r"Serv-U FTP Server v([\d.]+)", re.I), "Serv-U"),
        (re.compile(r"wu-([\d.]+)", re.I), "WU-FTPD")]
_SMTP = [(re.compile(r"Postfix", re.I), "Postfix"), (re.compile(r"Exim ([\d.]+)", re.I), "Exim"),
         (re.compile(r"Microsoft ESMTP MAIL Service, Version: ([\d.]+)", re.I), "Microsoft Exchange / IIS SMTP"),
         (re.compile(r"Sendmail ([\d.]+)", re.I), "Sendmail"), (re.compile(r"hMailServer", re.I), "hMailServer"),
         (re.compile(r"MailEnable", re.I), "MailEnable"), (re.compile(r"Zimbra", re.I), "Zimbra")]
_HTTP_SERVER = [(re.compile(r"Apache/([\d.]+)"), "Apache httpd"), (re.compile(r"nginx/([\d.]+)"), "nginx"),
                (re.compile(r"Microsoft-IIS/([\d.]+)"), "Microsoft IIS"), (re.compile(r"lighttpd/([\d.]+)"), "lighttpd"),
                (re.compile(r"openresty/([\d.]+)"), "OpenResty"), (re.compile(r"Jetty\(([\d.]+[\w.-]*)\)"), "Jetty"),
                (re.compile(r"Apache-Coyote/([\d.]+)"), "Apache Tomcat (Coyote)"), (re.compile(r"Microsoft-HTTPAPI/([\d.]+)"), "Microsoft HTTPAPI"),
                (re.compile(r"Boa/([\w.]+)"), "Boa"), (re.compile(r"GoAhead-Webs"), "GoAhead"), (re.compile(r"Caddy"), "Caddy"),
                (re.compile(r"LiteSpeed"), "LiteSpeed"), (re.compile(r"Kestrel"), "Kestrel"), (re.compile(r"gunicorn/([\d.]+)"), "gunicorn"),
                (re.compile(r"Werkzeug/([\d.]+)"), "Werkzeug"), (re.compile(r"WebLogic"), "Oracle WebLogic"),
                (re.compile(r"IBM_HTTP_Server"), "IBM HTTP Server"), (re.compile(r"Oracle-HTTP-Server"), "Oracle HTTP Server"),
                (re.compile(r"mini_httpd/([\d.]+)"), "mini_httpd"), (re.compile(r"Zope/"), "Zope"), (re.compile(r"squid/([\d.]+)"), "Squid")]
_POWERED = [(re.compile(r"PHP/([\d.]+)"), "PHP"), (re.compile(r"ASP\.NET"), "ASP.NET"), (re.compile(r"Servlet/([\d.]+)"), "Java Servlet"),
            (re.compile(r"Express"), "Express")]


def parse_ssh(banner: str) -> dict:
    m = _SSH.match(banner)
    if not m:
        return _svc("ssh", banner=banner)
    soft = m.group(2)
    product, version = soft, ""
    for rx, name in _SSH_SOFT:
        mm = rx.match(soft)
        if mm:
            product = name
            version = mm.group(1) if mm.groups() else ""
            break
    return _svc("ssh", product, version, banner=banner.strip(), protocol=m.group(1), comment=(m.group(3) or "").strip())


def _match(rules, text: str) -> tuple[str, str]:
    for rx, name in rules:
        m = rx.search(text)
        if m:
            return name, (m.group(1) if m.groups() else "")
    return "", ""


def parse_banner(data: bytes, port: int) -> Optional[dict]:
    """Identifies server-first protocols from the greeting; None when the banner is not recognised."""
    if not data:
        return None
    text = core.printable(data, 400)
    if data.startswith(b"SSH-"):
        return parse_ssh(data.split(b"\n")[0].decode("latin-1").strip())
    if data[:1] == b"\xff" and len(data) >= 3 and data[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return _svc("telnet", banner="option negotiation (IAC)")
    if data.startswith(b"RFB "):
        return _svc("vnc", "VNC (RFB)", data[4:11].decode("latin-1"), banner=text)
    if len(data) > 5 and data[4] == 0x0A and data[3] == 0 and b"\x00" in data[5:60]:  # MySQL protocol 10 greeting
        ver = data[5:data.index(b"\x00", 5)].decode("latin-1")
        product = "MariaDB" if "mariadb" in ver.lower() else "MySQL"
        m = re.match(r"(?:5\.5\.5-)?([\d.]+)", ver)
        return _svc("mysql", product, m.group(1) if m else ver, banner=ver)
    if len(data) > 7 and data[4] == 0xFF and data[3] == 0:  # MySQL error packet (host not allowed …)
        return _svc("mysql", "MySQL / MariaDB", banner=core.printable(data[7:], 200))
    if text.startswith("220"):
        low = text.lower()
        if "ftp" in low or port in (21, 2121, 990):
            p, v = _match(_FTP, text)
            return _svc("ftp", p, v, banner=text.strip())
        if "smtp" in low or "mail" in low or port in (25, 465, 587, 26):
            p, v = _match(_SMTP, text)
            return _svc("smtp", p, v, banner=text.strip())
        p, v = _match(_FTP, text)
        if p:
            return _svc("ftp", p, v, banner=text.strip())
        return _svc("ftp" if port in (21, 2121) else "smtp" if port in (25, 587) else "unknown-220", banner=text.strip())
    if text.startswith("+OK"):
        return _svc("pop3", banner=text.strip())
    if text.startswith("* OK") or text.startswith("* PREAUTH"):
        return _svc("imap", banner=text.strip())
    if text.startswith("-ERR") or text.startswith("-NOAUTH"):
        return _svc("redis", "Redis", banner=text.strip())
    if text.startswith("AMQP"):
        return _svc("amqp", banner=text)
    if data[:4] == b"\xfeSMB" or data[:4] == b"\xffSMB":
        return _svc("smb")
    if text.startswith("@RSYNCD:"):
        return _svc("rsync", "rsync", text.split()[1] if len(text.split()) > 1 else "", banner=text.strip())
    if text.startswith("HTTP/"):
        return parse_http(data, False)
    return None


_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


def parse_http(data: bytes, tls: bool) -> dict:
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    status = lines[0].split(" ")[1] if len(lines[0].split(" ")) > 1 else ""
    headers: dict = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.setdefault(k.strip().lower(), v.strip())
    server = headers.get("server", "")
    product, version = _match(_HTTP_SERVER, server)
    mt = _TITLE.search(body[:20000])
    title = re.sub(r"\s+", " ", mt.group(1).decode("utf-8", "replace")).strip()[:120] if mt else ""
    powered = headers.get("x-powered-by", "")
    extra = {}
    pp, pv = _match(_POWERED, powered)
    if pp:
        extra["powered_by"] = (pp + " " + pv).strip()
    m = re.search(rb"Apache Tomcat/([\d.]+)", body[:50000])
    if m and (not product or "Coyote" in product):
        product, version = "Apache Tomcat", m.group(1).decode()
    if b'"cluster_name"' in body and b'"number"' in body:
        mv = re.search(rb'"number"\s*:\s*"([\d.]+)"', body)
        return _svc("elasticsearch", "Elasticsearch", mv.group(1).decode() if mv else "", tls, server, status=status, title=title)
    svc = "https" if tls else "http"
    if "microsoft-httpapi" in server.lower() and status in ("404", "405") and not body.strip():
        svc = "winrm-https" if tls else "winrm"
    jenkins = headers.get("x-jenkins")
    if jenkins:
        extra["app"] = "Jenkins " + jenkins
    return _svc(svc, product, version, tls, server, status=status, title=title, auth=headers.get("www-authenticate", "")[:80],
                location=headers.get("location", "")[:200], **extra)


# --------------------------------------------------------------------------- probes


async def _talk(host: str, port: int, payload: bytes, timeout: float, tls: bool = False, read_all: bool = False) -> bytes:
    r, w = await core.tcp_open(host, port, timeout, tls)
    try:
        if payload:
            w.write(payload)
            await w.drain()
        if not read_all:
            return await core.read_some(r, timeout)
        buf = b""
        while len(buf) < 200_000:
            chunk = await core.read_some(r, timeout)
            if not chunk:
                break
            buf += chunk
        return buf
    finally:
        await core.close(w)


async def probe_http(host: str, port: int, timeout: float, tls: bool) -> Optional[dict]:
    hosthdr = host if ":" not in host else "[%s]" % host
    req = ("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (compatible; portprobe)\r\nAccept: */*\r\nConnection: close\r\n\r\n" % hosthdr).encode()
    try:
        data = await _talk(host, port, req, timeout, tls, read_all=True)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    if data.startswith(b"HTTP/"):
        return parse_http(data, tls)
    return None


async def probe_tls(host: str, port: int, timeout: float) -> Optional[dict]:
    try:
        r, w = await core.tcp_open(host, port, timeout, tls=True)
    except (OSError, asyncio.TimeoutError, ssl.SSLError, ConnectionError):
        return None
    try:
        sslobj = w.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        return {"tls_version": sslobj.version() if sslobj else "", "cipher": sslobj.cipher()[0] if sslobj and sslobj.cipher() else "",
                "cert_subject": cert_cn(der) if der else ""}
    finally:
        await core.close(w)


def cert_cn(der: bytes) -> str:
    """Common name from a DER certificate (subject CN, best effort, no external libraries)."""
    oid = b"\x06\x03\x55\x04\x03"
    idx = der.rfind(oid)  # subject comes after issuer
    if idx < 0:
        return ""
    p = idx + len(oid)
    ln = der[p + 1]
    return der[p + 2:p + 2 + ln].decode("utf-8", "replace")


async def probe_redis(host: str, port: int, timeout: float) -> Optional[dict]:
    try:
        data = await _talk(host, port, b"*1\r\n$4\r\nINFO\r\n", timeout, read_all=False)
    except (OSError, asyncio.TimeoutError):
        return None
    if data.startswith(b"$") or b"redis_version" in data:
        m = re.search(rb"redis_version:([\d.]+)", data)
        return _svc("redis", "Redis", m.group(1).decode() if m else "", auth_required=False)
    if data.startswith(b"-NOAUTH") or b"Authentication required" in data or data.startswith(b"-ERR"):
        return _svc("redis", "Redis", auth_required=True, banner=core.printable(data, 80))
    return None


async def probe_memcached(host: str, port: int, timeout: float) -> Optional[dict]:
    try:
        data = await _talk(host, port, b"version\r\n", timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    if data.startswith(b"VERSION "):
        return _svc("memcached", "Memcached", data[8:].strip().decode("latin-1"))
    return None


# Minimal BSON for MongoDB's hello / buildInfo commands.
def bson_encode(doc: dict) -> bytes:
    out = b""
    for k, v in doc.items():
        key = k.encode() + b"\x00"
        if isinstance(v, bool):
            out += b"\x08" + key + (b"\x01" if v else b"\x00")
        elif isinstance(v, int) and -2 ** 31 <= v < 2 ** 31:
            out += b"\x10" + key + struct.pack("<i", v)
        elif isinstance(v, int):
            out += b"\x12" + key + struct.pack("<q", v)
        elif isinstance(v, str):
            s = v.encode() + b"\x00"
            out += b"\x02" + key + struct.pack("<i", len(s)) + s
        elif isinstance(v, dict):
            out += b"\x03" + key + bson_encode(v)
    return struct.pack("<i", len(out) + 5) + out + b"\x00"


def bson_decode(b: bytes) -> dict:
    out: dict = {}
    p, end = 4, struct.unpack("<i", b[:4])[0] - 1
    while p < end:
        t = b[p]
        k_end = b.index(b"\x00", p + 1)
        key = b[p + 1:k_end].decode("utf-8", "replace")
        p = k_end + 1
        if t == 0x01:
            out[key] = struct.unpack("<d", b[p:p + 8])[0]
            p += 8
        elif t == 0x02:
            ln = struct.unpack("<i", b[p:p + 4])[0]
            out[key] = b[p + 4:p + 3 + ln].decode("utf-8", "replace")
            p += 4 + ln
        elif t in (0x03, 0x04):
            ln = struct.unpack("<i", b[p:p + 4])[0]
            sub = bson_decode(b[p:p + ln])
            out[key] = list(sub.values()) if t == 0x04 else sub
            p += ln
        elif t == 0x05:
            ln = struct.unpack("<i", b[p:p + 4])[0]
            p += 5 + ln
        elif t == 0x07:
            p += 12
        elif t == 0x08:
            out[key] = b[p] == 1
            p += 1
        elif t in (0x09, 0x11, 0x12):
            out[key] = struct.unpack("<q", b[p:p + 8])[0]
            p += 8
        elif t == 0x0A:
            out[key] = None
        elif t == 0x10:
            out[key] = struct.unpack("<i", b[p:p + 4])[0]
            p += 4
        elif t == 0x13:
            p += 16
        else:
            break
    return out


def mongo_msg(cmd: dict, request_id: int = 1) -> bytes:
    body = struct.pack("<I", 0) + b"\x00" + bson_encode(cmd)
    return struct.pack("<iiii", 16 + len(body), request_id, 0, 2013) + body


def mongo_query(cmd: dict, request_id: int = 1) -> bytes:
    """Legacy OP_QUERY on admin.$cmd (understood by MongoDB 2.x – 5.x; 6.0+ still accepts it for hello/isMaster)."""
    body = struct.pack("<i", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1) + bson_encode(cmd)
    return struct.pack("<iiii", 16 + len(body), request_id, 0, 2004) + body


def mongo_reply(data: bytes) -> Optional[dict]:
    if len(data) < 21:
        return None
    opcode = struct.unpack("<i", data[12:16])[0]
    try:
        if opcode == 2013:
            return bson_decode(data[21:])
        if opcode == 1:
            return bson_decode(data[36:])
    except (struct.error, ValueError, IndexError):
        return None
    return None


async def mongo_command(host: str, port: int, timeout: float, cmd: dict) -> Optional[dict]:
    for pkt in (mongo_msg(dict(cmd, **{"$db": "admin"})), mongo_query(cmd)):
        try:
            r, w = await core.tcp_open(host, port, timeout)
        except (OSError, asyncio.TimeoutError):
            return None
        try:
            w.write(pkt)
            await w.drain()
            hdr = await core.read_exact(r, 4, timeout)
            ln = struct.unpack("<i", hdr)[0]
            if not 16 < ln < 16_000_000:
                return None
            rest = await core.read_exact(r, ln - 4, timeout)
            doc = mongo_reply(hdr + rest)
            if doc is not None:
                return doc
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            continue
        finally:
            await core.close(w)
    return None


async def probe_mongo(host: str, port: int, timeout: float) -> Optional[dict]:
    hello = await mongo_command(host, port, timeout, {"isMaster": 1})
    if hello is None:
        return None
    info = await mongo_command(host, port, timeout, {"buildInfo": 1}) or {}
    return _svc("mongodb", "MongoDB", str(info.get("version", "")), max_wire=hello.get("maxWireVersion"))


async def probe_postgres(host: str, port: int, timeout: float) -> Optional[dict]:
    try:
        data = await _talk(host, port, struct.pack(">II", 8, 80877103), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    if data in (b"S", b"N"):
        return _svc("postgresql", "PostgreSQL", ssl_supported=data == b"S")
    return None


def mssql_prelogin() -> bytes:
    opts = [(0, struct.pack(">IH", 0x0F000000, 0)), (1, b"\x00"), (2, b"\x00"), (3, struct.pack(">I", 0)), (4, b"\x00")]
    off = 5 * len(opts) + 1
    hdr, data = b"", b""
    for t, v in opts:
        hdr += struct.pack(">BHH", t, off + len(data), len(v))
        data += v
    payload = hdr + b"\xff" + data
    return struct.pack(">BBHHBB", 0x12, 1, 8 + len(payload), 0, 0, 0) + payload


SQL_YEARS = {16: "2022", 15: "2019", 14: "2017", 13: "2016", 12: "2014", 11: "2012", 9: "2005", 8: "2000"}


def mssql_version(major: int, minor: int) -> str:
    if major == 10:
        return "2008 R2" if minor >= 50 else "2008"
    return SQL_YEARS.get(major, "")


async def probe_mssql(host: str, port: int, timeout: float) -> Optional[dict]:
    try:
        data = await _talk(host, port, mssql_prelogin(), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    if len(data) < 9 or data[0] != 0x04:
        return None
    p = 8
    while p < len(data) and data[p] != 0xFF:
        t, off, ln = struct.unpack(">BHH", data[p:p + 5])
        if t == 0 and ln >= 6:
            v = data[8 + off:8 + off + 6]
            major, minor, build = v[0], v[1], struct.unpack(">H", v[2:4])[0]
            return _svc("mssql", "Microsoft SQL Server " + mssql_version(major, minor), "%d.%d.%d" % (major, minor, build))
        p += 5
    return _svc("mssql", "Microsoft SQL Server")


def rdp_request(protocols: int = 0x0B) -> bytes:
    """X.224 Connection Request with RDP_NEG_REQ (protocols bitmask: 1 TLS, 2 CredSSP/NLA, 8 RDSTLS)."""
    cookie = b"Cookie: mstshash=probe\r\n"
    neg = struct.pack("<BBHI", 1, 0, 8, protocols)
    x224 = struct.pack(">BBHHB", 6 + len(cookie) + len(neg), 0xE0, 0, 0, 0) + cookie + neg
    return struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224


def parse_rdp_neg(data: bytes) -> Optional[dict]:
    if len(data) < 11 or data[0] != 3 or data[5] != 0xD0:
        return None
    out = {"selected": None, "failure": None}
    if len(data) >= 19:
        t = data[11]
        val = struct.unpack("<I", data[15:19])[0]
        if t == 2:
            out["selected"] = val
        elif t == 3:
            out["failure"] = val
    else:
        out["selected"] = 0  # legacy server without negotiation: standard RDP security
    return out


async def probe_rdp(host: str, port: int, timeout: float) -> Optional[dict]:
    try:
        data = await _talk(host, port, rdp_request(), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    neg = parse_rdp_neg(data)
    if neg is None:
        return None
    sec = {0: "standard RDP security", 1: "TLS", 2: "CredSSP (NLA)", 8: "RDSTLS"}.get(neg["selected"], "") if neg["selected"] is not None else ""
    return _svc("rdp", "RDP", rdp_selected=neg["selected"], rdp_failure=neg["failure"], security=sec)


async def probe_smb(host: str, port: int, timeout: float) -> Optional[dict]:
    # SMB1 negotiate offering the SMB2 wildcard dialect: every SMB server answers (SMB1 or SMB2).
    dialects = b"\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"
    smb = struct.pack("<4sBIBH12sHHHH", b"\xffSMB", 0x72, 0, 0x18, 0xC853, b"\x00" * 12, 0, 0, 0, 0) + struct.pack("<BH", 0, len(dialects)) + dialects
    try:
        data = await _talk(host, port, struct.pack(">I", len(smb)) + smb, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    if data[4:8] in (b"\xfeSMB", b"\xffSMB"):
        return _svc("smb", "SMB", "2+" if data[4:8] == b"\xfeSMB" else "1")
    return None


def ldap_rootdse_request(attrs=("defaultNamingContext", "dnsHostName", "domainFunctionality", "forestFunctionality",
                                "supportedLDAPVersion", "vendorName", "vendorVersion", "serverName", "isGlobalCatalogReady",
                                "supportedCapabilities", "rootDomainNamingContext")) -> bytes:
    def tlv(tag, v):
        return bytes([tag]) + _ber_len(len(v)) + v
    attr_seq = b"".join(tlv(0x04, a.encode()) for a in attrs)
    search = (tlv(0x04, b"") + tlv(0x0A, b"\x00") + tlv(0x0A, b"\x00") + tlv(0x02, b"\x00") + tlv(0x02, b"\x05")
              + tlv(0x01, b"\x00") + tlv(0x87, b"objectClass") + tlv(0x30, attr_seq))
    return tlv(0x30, tlv(0x02, b"\x01") + tlv(0x63, search))


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def parse_rootdse(data: bytes) -> dict:
    """Pulls attribute name/value pairs out of a SearchResultEntry with a tolerant BER walk."""
    out: dict = {}
    def walk(b: bytes, depth: int = 0):
        p = 0
        items = []
        while p < len(b):
            tag = b[p]
            ln = b[p + 1]
            hl = 2
            if ln & 0x80:
                n = ln & 0x7F
                ln = int.from_bytes(b[p + 2:p + 2 + n], "big")
                hl = 2 + n
            items.append((tag, b[p + hl:p + hl + ln]))
            p += hl + ln
        return items
    try:
        for tag, msg in walk(data):
            for t2, op in walk(msg):
                if t2 != 0x64:  # SearchResultEntry
                    continue
                parts = walk(op)
                if len(parts) < 2:
                    continue
                for _, attr in walk(parts[1][1]):
                    kv = walk(attr)
                    if len(kv) == 2:
                        name = kv[0][1].decode("utf-8", "replace")
                        vals = [v.decode("utf-8", "replace") for _, v in walk(kv[1][1])]
                        out[name] = vals if len(vals) != 1 else vals[0]
    except (IndexError, ValueError):
        pass
    return out


async def probe_ldap(host: str, port: int, timeout: float, tls: bool = False) -> Optional[dict]:
    try:
        data = await _talk(host, port, ldap_rootdse_request(), timeout, tls=tls, read_all=False)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    if not data or data[0] != 0x30:
        return None
    attrs = parse_rootdse(data)
    vendor = str(attrs.get("vendorName", ""))
    if "domainFunctionality" in attrs:
        product = "Samba AD DC" if "samba" in vendor.lower() else "Active Directory"
    else:
        product = vendor or "LDAP"
    return _svc("ldaps" if tls else "ldap", product, str(attrs.get("vendorVersion", "")), tls,
                naming_context=attrs.get("defaultNamingContext", ""), dns_host=attrs.get("dnsHostName", ""))


# --------------------------------------------------------------------------- orchestration

SPECIFIC = {
    "redis": probe_redis, "memcached": probe_memcached, "mongodb": probe_mongo, "postgresql": probe_postgres,
    "mssql": probe_mssql, "rdp": probe_rdp, "smb": probe_smb, "netbios-ssn": None, "ldap": probe_ldap, "ldap-gc": probe_ldap,
}


async def identify(host: str, port: int, timeout: float = 3.0, banner_wait: float = 1.5) -> dict:
    """Best-effort identification of the service on an open TCP port."""
    hint = PORT_HINTS.get(port, "")
    if port not in TLS_FIRST:
        try:
            r, w = await core.tcp_open(host, port, timeout)
        except (OSError, asyncio.TimeoutError):
            return _svc(hint or "unknown")
        try:
            data = await core.read_some(r, min(banner_wait, timeout))
        finally:
            await core.close(w)
        res = parse_banner(data, port)
        if res:
            return res
        if data:
            return _svc(hint or "unknown", banner=core.printable(data, 120))
        probe = SPECIFIC.get(hint)
        if probe:
            res = await probe(host, port, timeout)
            if res:
                return res
        if hint not in ("ldaps", "ldaps-gc"):
            res = await probe_http(host, port, timeout, False)
            if res:
                return res
    tls = await probe_tls(host, port, timeout)
    if tls:
        if hint in ("ldaps", "ldaps-gc"):
            res = await probe_ldap(host, port, timeout, tls=True)
            if res:
                res.update(tls)
                return res
        res = await probe_http(host, port, timeout, True)
        if res:
            res.update(tls)
            return res
        out = _svc((hint or "unknown") if hint else "ssl/unknown", tls=True)
        out.update(tls)
        return out
    for name in ("redis", "mongodb", "mssql", "rdp", "smb", "postgresql", "memcached"):
        if SPECIFIC.get(name) and name != hint and port not in PORT_HINTS:
            res = await SPECIFIC[name](host, port, timeout)
            if res:
                return res
    return _svc(hint or "unknown")
