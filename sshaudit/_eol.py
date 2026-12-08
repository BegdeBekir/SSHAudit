"""Software lifecycle (end-of-life branches) and well-known critical vulnerabilities by version.

Versions come from banners, so a Linux distribution that backports fixes (``OpenSSH_8.9p1 Ubuntu-3ubuntu0.10``) can
report an "affected" upstream version that is in fact patched: such matches are flagged ``backport_possible``.
Dates are the vendor's end of security support for the branch."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Optional

D = date


@dataclass(frozen=True)
class Vuln:
    cve: str
    severity: str
    title: str
    ranges: tuple  # ((min_inclusive or "", max_exclusive or ""), ...)
    note: str = ""


@dataclass
class Product:
    name: str
    aliases: tuple  # lowercase substrings of the detected product name
    branches: tuple = ()  # ((branch prefix "2.2", end-of-support date), ...)
    eol_below: str = ""  # every version below this is out of support (when no branch matches)
    eol_below_date: Optional[date] = None
    vulns: tuple = ()
    discontinued: str = ""  # the whole product is abandoned (reason)
    distro_backports: bool = False
    latest_hint: str = ""


def vkey(v: str) -> tuple:
    """'8.9p1' -> (8, 9, 0, 1); '1.0.1f' -> (1, 0, 1, 6); '2.4.49' -> (2, 4, 49)."""
    out: list = []
    for num, letters in re.findall(r"(\d+)|([a-zA-Z]+)", v or ""):
        if num:
            out.append(int(num))
        elif letters.lower() in ("p",):
            out.append(0)  # OpenSSH portable suffix: 8.9p1 > 8.9
        elif len(letters) == 1:
            out.append(ord(letters.lower()) - 96)
    return tuple(out)


def in_range(v: str, lo: str, hi: str) -> bool:
    k = vkey(v)
    if not k:
        return False
    if lo and k < vkey(lo):
        return False
    if hi and k >= vkey(hi):
        return False
    return True


PRODUCTS = [
    Product("OpenSSH", ("openssh",), eol_below="8.0", eol_below_date=D(2019, 4, 17), distro_backports=True, latest_hint="10.x", vulns=(
        Vuln("CVE-2024-6387", "high", "regreSSHion: unauthenticated RCE as root (signal handler race in sshd)",
             (("8.5", "9.8"), ("", "4.4")), "glibc Linux; exploitation takes hours of attempts"),
        Vuln("CVE-2018-15473", "medium", "Username enumeration", (("", "7.8"),)),
        Vuln("CVE-2016-6210", "medium", "Username enumeration via timing", (("", "7.3"),)),
    )),
    Product("Dropbear SSH", ("dropbear",), vulns=(
        Vuln("CVE-2016-7406", "critical", "Format string in dbclient / dropbear server: remote code execution", (("", "2016.74"),)),
    )),
    Product("Apache httpd", ("apache httpd",), branches=(("2.0", D(2013, 7, 10)), ("2.2", D(2017, 7, 11)), ("1.", D(2010, 1, 1))),
            distro_backports=True, latest_hint="2.4.6x", vulns=(
        Vuln("CVE-2021-41773", "critical", "Path traversal and RCE (mod_cgi) in 2.4.49", (("2.4.49", "2.4.50"),)),
        Vuln("CVE-2021-42013", "critical", "Path traversal and RCE, incomplete fix of CVE-2021-41773", (("2.4.49", "2.4.51"),)),
        Vuln("CVE-2021-44790", "critical", "mod_lua multipart parser buffer overflow", (("2.4.0", "2.4.52"),), "only with mod_lua"),
        Vuln("CVE-2023-25690", "critical", "HTTP request smuggling with mod_proxy + RewriteRule", (("2.4.0", "2.4.56"),), "only with mod_proxy rewrites"),
        Vuln("CVE-2024-38476", "critical", "Backend response headers lead to SSRF / local script execution", (("2.4.0", "2.4.60"),)),
    )),
    Product("nginx", ("nginx",), eol_below="1.20", eol_below_date=D(2022, 5, 24), distro_backports=True, latest_hint="1.28 / 1.29", vulns=(
        Vuln("CVE-2021-23017", "high", "DNS resolver off-by-one: memory corruption", (("0.6.18", "1.21.0"),),
             "only when the 'resolver' directive is configured"),
    )),
    Product("Microsoft IIS", ("microsoft iis",), branches=(("5.", D(2010, 7, 13)), ("6.", D(2015, 7, 14)), ("7.0", D(2020, 1, 14)),
                                                         ("7.5", D(2020, 1, 14)), ("8.0", D(2023, 10, 10)), ("8.5", D(2023, 10, 10))), vulns=(
        Vuln("CVE-2017-7269", "critical", "WebDAV ScStoragePathFromUrl buffer overflow: remote code execution", (("6.0", "6.1"),)),
        Vuln("MS15-034", "critical", "HTTP.sys range header RCE / DoS (CVE-2015-1635)", (("7.5", "8.6"),), "only if the April 2015 update is missing"),
    )),
    Product("PHP", ("php",), branches=(("5.", D(2018, 12, 31)), ("7.0", D(2019, 1, 10)), ("7.1", D(2019, 12, 1)), ("7.2", D(2020, 11, 30)),
                                       ("7.3", D(2021, 12, 6)), ("7.4", D(2022, 11, 28)), ("8.0", D(2023, 11, 26)), ("8.1", D(2025, 12, 31)),
                                       ("8.2", D(2026, 12, 31)), ("8.3", D(2027, 12, 31)), ("8.4", D(2028, 12, 31))),
            distro_backports=True, vulns=(
        Vuln("CVE-2024-4577", "critical", "PHP-CGI argument injection on Windows (best-fit encoding)",
             (("", "8.1.29"), ("8.2", "8.2.20"), ("8.3", "8.3.8")), "Windows with PHP-CGI and some code pages only"),
        Vuln("CVE-2019-11043", "critical", "PHP-FPM + nginx path_info underflow: RCE", (("7.1", "7.1.33"), ("7.2", "7.2.24"), ("7.3", "7.3.11")),
             "nginx with a specific fastcgi_split_path_info config"),
    )),
    Product("Apache Tomcat", ("tomcat",), branches=(("5.", D(2012, 9, 30)), ("6.", D(2016, 12, 31)), ("7.", D(2021, 3, 31)),
                                                     ("8.0", D(2018, 6, 30)), ("8.5", D(2024, 3, 31)), ("10.0", D(2022, 10, 31))), vulns=(
        Vuln("CVE-2020-1938", "critical", "Ghostcat: AJP connector file read / inclusion (port 8009)",
             (("6.0", "7.0.100"), ("8.5", "8.5.51"), ("9.0", "9.0.31")), "only if the AJP port is reachable"),
        Vuln("CVE-2025-24813", "critical", "Partial PUT: RCE / information disclosure with writable default servlet",
             (("9.0.0", "9.0.99"), ("10.1.0", "10.1.35"), ("11.0.0", "11.0.3")), "non-default: readonly=false"),
    )),
    Product("OpenSSL", ("openssl",), branches=(("0.9", D(2015, 12, 31)), ("1.0.0", D(2015, 12, 31)), ("1.0.1", D(2016, 12, 31)),
                                               ("1.0.2", D(2019, 12, 31)), ("1.1.0", D(2019, 9, 11)), ("1.1.1", D(2023, 9, 11)),
                                               ("3.0", D(2026, 9, 7)), ("3.1", D(2025, 3, 14)), ("3.2", D(2025, 11, 23)),
                                               ("3.3", D(2026, 4, 9)), ("3.4", D(2026, 10, 22))), distro_backports=True, vulns=(
        Vuln("CVE-2014-0160", "critical", "Heartbleed: server memory (keys, sessions) readable", (("1.0.1", "1.0.1g"),)),
    )),
    Product("vsftpd", ("vsftpd",), vulns=(
        Vuln("CVE-2011-2523", "critical", "Backdoored 2.3.4 release: root shell on port 6200", (("2.3.4", "2.3.5"),)),
    )),
    Product("ProFTPD", ("proftpd",), vulns=(
        Vuln("CVE-2015-3306", "critical", "mod_copy SITE CPFR/CPTO: unauthenticated file copy, RCE", (("", "1.3.5a"),), "needs mod_copy (default in many builds)"),
        Vuln("CVE-2010-4221", "critical", "Telnet IAC stack overflow: remote code execution", (("1.3.2", "1.3.3c"),)),
    )),
    Product("Exim", ("exim",), vulns=(
        Vuln("CVE-2019-10149", "critical", "'Return of the WIZard': remote command execution as root", (("4.87", "4.92"),)),
        Vuln("CVE-2023-42115", "critical", "AUTH EXTERNAL out-of-bounds write: unauthenticated RCE", (("", "4.96.1"),), "needs the EXTERNAL authenticator"),
    )),
    Product("OpenSMTPD", ("opensmtpd",), vulns=(
        Vuln("CVE-2020-7247", "critical", "MAIL FROM command injection: RCE as root", (("6.4", "6.6.2"),)),
    )),
    Product("Webmin", ("miniserv", "webmin"), vulns=(
        Vuln("CVE-2019-15107", "critical", "Backdoored password_change.cgi: unauthenticated RCE", (("1.882", "1.930"),)),
    )),
    Product("phpMyAdmin", ("phpmyadmin",), vulns=(
        Vuln("CVE-2018-12613", "high", "index.php?target= local file inclusion (leads to RCE)", (("4.8.0", "4.8.2"),),
             "needs a valid login"),
        Vuln("CVE-2016-5734", "high", "preg_replace /e code execution in table search-and-replace", (("4.0.0", "4.0.10.16"),
                                                                                                        ("4.4.0", "4.4.15.7"), ("4.6.0", "4.6.3")),
             "needs a valid login and PHP below 5.4.7"),
    )),
    Product("Adminer", ("adminer",), vulns=(
        Vuln("CVE-2021-21311", "high", "Server-side request forgery from the login form (elasticsearch / clickhouse drivers)",
             (("4.0.0", "4.7.9"),)),
    )),
    Product("Zabbix", ("zabbix",), vulns=(
        Vuln("CVE-2022-23131", "critical", "SAML SSO session forgery: authentication bypass as Admin", (("5.4.0", "5.4.9"),),
             "only when SAML SSO is enabled"),
    )),
    Product("Cacti", ("cacti",), vulns=(
        Vuln("CVE-2022-46169", "critical", "remote_agent.php authentication bypass and command injection", (("", "1.2.23"),),
             "needs a device with a 'Script / Command' poller item"),
        Vuln("CVE-2025-24367", "high", "Graph template arbitrary file write: authenticated RCE", (("", "1.2.29"),), "needs a valid login"),
    )),
    Product("Atlassian Confluence", ("confluence",), vulns=(
        Vuln("CVE-2022-26134", "critical", "OGNL injection: unauthenticated remote code execution",
             (("", "7.4.17"), ("7.5", "7.13.7"), ("7.14", "7.14.3"), ("7.15", "7.15.2"), ("7.16", "7.16.4"), ("7.17", "7.17.4"),
              ("7.18", "7.18.1"))),
        Vuln("CVE-2021-26084", "critical", "Webwork OGNL injection: unauthenticated remote code execution",
             (("", "6.13.23"), ("6.14", "7.4.11"), ("7.5", "7.11.6"), ("7.12", "7.12.5"))),
        Vuln("CVE-2023-22515", "critical", "Broken access control: create administrator accounts", (("8.0.0", "8.3.3"), ("8.4.0", "8.4.3"),
                                                                                                    ("8.5.0", "8.5.2"))),
        Vuln("CVE-2023-22527", "critical", "Template injection: unauthenticated remote code execution", (("8.0.0", "8.5.4"),)),
    )),
    Product("ConnectWise ScreenConnect", ("screenconnect",), vulns=(
        Vuln("CVE-2024-1709", "critical", "SetupWizard authentication bypass: create an administrator", (("", "23.9.8"),)),
    )),
    Product("MikroTik RouterOS", ("routeros", "mikrotik"), vulns=(
        Vuln("CVE-2018-14847", "critical", "Winbox arbitrary file read: user database and passwords", (("", "6.42.1"),),
             "exploited through Winbox (TCP 8291), not the web UI"),
    )),
    Product("Redis", ("redis",), eol_below="6.2", eol_below_date=D(2022, 4, 30), vulns=(
        Vuln("CVE-2025-49844", "critical", "RediShell: Lua use-after-free, remote code execution (needs a session that can run Lua)",
             (("", "6.2.20"), ("7.0", "7.2.11"), ("7.4", "7.4.6"), ("8.0", "8.0.4"), ("8.2", "8.2.2"))),
    )),
    Product("MongoDB", ("mongodb",), branches=(("3.", D(2021, 4, 30)), ("4.0", D(2022, 4, 30)), ("4.2", D(2023, 4, 30)), ("4.4", D(2024, 2, 29)),
                                               ("5.0", D(2024, 10, 31)), ("6.0", D(2025, 7, 31)), ("7.0", D(2027, 8, 31))), vulns=(
        Vuln("CVE-2025-14847", "high", "MongoBleed: zlib message decompression leaks uninitialised server memory, unauthenticated",
             (("", "4.4.30"), ("5.0", "5.0.32"), ("6.0", "6.0.27"), ("7.0", "7.0.28"), ("8.0", "8.0.17"), ("8.2", "8.2.3")),
             "when zlib network compression is enabled (default)"),
    )),
    Product("MySQL", ("mysql",), branches=(("5.0", D(2012, 1, 9)), ("5.1", D(2013, 12, 31)), ("5.5", D(2018, 12, 31)),
                                           ("5.6", D(2021, 2, 28)), ("5.7", D(2023, 10, 31)), ("8.0", D(2026, 4, 30)))),
    Product("MariaDB", ("mariadb",), branches=(("5.", D(2020, 4, 11)), ("10.0", D(2019, 3, 31)), ("10.1", D(2020, 10, 17)),
                                               ("10.2", D(2022, 5, 23)), ("10.3", D(2023, 5, 25)), ("10.4", D(2024, 6, 18)),
                                               ("10.5", D(2025, 6, 24)), ("10.6", D(2026, 7, 6)))),
    Product("Microsoft SQL Server", ("microsoft sql server",), branches=(("8.", D(2013, 4, 9)), ("9.", D(2016, 4, 12)), ("10.", D(2019, 7, 9)),
                                                                        ("11.", D(2022, 7, 12)), ("12.", D(2024, 7, 9)), ("13.", D(2026, 7, 14)),
                                                                        ("14.", D(2027, 10, 12)), ("15.", D(2030, 1, 8)))),
    Product("PostgreSQL", ("postgresql",), branches=(("8.", D(2014, 12, 1)), ("9.", D(2021, 11, 11)), ("10.", D(2022, 11, 10)),
                                                     ("11.", D(2023, 11, 9)), ("12.", D(2024, 11, 21)), ("13.", D(2025, 11, 13)),
                                                     ("14.", D(2026, 11, 12)), ("15.", D(2027, 11, 11)))),
    Product("Elasticsearch", ("elasticsearch",), eol_below="7.17", eol_below_date=D(2023, 8, 1), vulns=(
        Vuln("CVE-2015-1427", "critical", "Groovy scripting sandbox escape: RCE", (("1.3.0", "1.3.8"), ("1.4.0", "1.4.3"))),
        Vuln("CVE-2014-3120", "critical", "Dynamic scripting enabled by default: RCE", (("", "1.2.0"),)),
    )),
    Product("CouchDB", ("couchdb",), vulns=(
        Vuln("CVE-2017-12635", "critical", "Duplicate 'roles' key in a user document: anyone can create an admin account",
             (("", "1.7.0"), ("2.0", "2.1.1"))),
        Vuln("CVE-2022-24706", "critical", "Default Erlang cookie 'monster': remote code execution", (("", "3.2.2"),),
             "needs the Erlang distribution port (epmd 4369 + node port) reachable"),
    )),
    Product("Oracle Database", ("oracle database", "tnslsnr", "oracle tns"), branches=(
        ("8.", D(2004, 12, 31)), ("9.", D(2010, 7, 31)), ("10.", D(2013, 7, 31)), ("11.", D(2020, 12, 31)), ("12.1", D(2022, 7, 31)),
        ("12.2", D(2022, 3, 31)), ("18.", D(2021, 6, 30)), ("19.", D(2032, 12, 31))), vulns=(
        Vuln("CVE-2012-1675", "high", "TNS Poison: remote listener registration, man-in-the-middle of database sessions",
             (("", "11.2.0.4"),), "VALID_NODE_CHECKING_REGISTRATION not set (the default before 12c)"),
    )),
    Product("Jenkins", ("jenkins",), vulns=(
        Vuln("CVE-2024-23897", "critical", "CLI args4j '@file' expansion: unauthenticated arbitrary file read (leads to RCE)",
             (("", "2.426.3"), ("2.427", "2.442"))),
    )),
    Product("Samba", ("samba",), vulns=(
        Vuln("CVE-2017-7494", "critical", "SambaCry: writable share + shared library load = RCE",
             (("3.5.0", "4.4.14"), ("4.5", "4.5.10"), ("4.6", "4.6.4"))),
    )),
    Product("Grafana", ("grafana",), vulns=(
        Vuln("CVE-2021-43798", "high", "Plugin path traversal: unauthenticated file read", (("8.0.0", "8.3.1"),)),
    )),
    Product("Kibana", ("kibana",), eol_below="7.17", eol_below_date=D(2023, 8, 1), vulns=(
        Vuln("CVE-2019-7609", "critical", "Timelion prototype pollution: remote code execution", (("", "5.6.15"), ("6.0", "6.6.1"))),
        Vuln("CVE-2023-31415", "high", "Synthetics / Fleet: remote code execution by an authenticated user", (("8.0", "8.7.1"),),
             "needs a Kibana account"),
    )),
    Product("TeamCity", ("teamcity",), vulns=(
        Vuln("CVE-2023-42793", "critical", "Authentication bypass (/RPC2 token creation): unauthenticated RCE", (("", "2023.05.4"),)),
        Vuln("CVE-2024-27198", "critical", "Alternative-path authentication bypass: unauthenticated admin, RCE", (("", "2023.11.4"),)),
    )),
    Product("Nexus Repository", ("nexus",), vulns=(
        Vuln("CVE-2024-4956", "high", "Path traversal: unauthenticated arbitrary file read", (("3.0", "3.68.1"),)),
        Vuln("CVE-2020-10199", "high", "EL injection: remote code execution by any authenticated user", (("3.0", "3.21.2"),),
             "needs any account (anonymous counts when enabled)"),
    )),
    Product("ISC BIND", ("isc bind",),eol_below="9.18", eol_below_date=D(2023, 4, 30), distro_backports=True),
    Product("Boa", ("boa",), discontinued="Boa web server development stopped in 2005 (0.94.14rc21); embedded devices still ship it"),
    Product("Oracle WebLogic", ("weblogic",), branches=(("10.3", D(2021, 12, 31)), ("12.1", D(2022, 12, 31))), vulns=(
        Vuln("CVE-2020-14882", "critical", "Console authentication bypass (with CVE-2020-14883): unauthenticated RCE",
             (("10.3.6", "14.1.2"),), "fixed by the October 2020 CPU; the patch level is not visible remotely"),
        Vuln("CVE-2023-21839", "high", "T3 / IIOP JNDI lookup: unauthenticated RCE", (("12.2.1.3", "14.1.2"),),
             "fixed by the January 2023 CPU; the patch level is not visible remotely"),
    )),
    Product("Apache ActiveMQ", ("activemq",), eol_below="5.17", eol_below_date=D(2024, 3, 31), vulns=(
        Vuln("CVE-2023-46604", "critical", "OpenWire ClassInfo deserialization: unauthenticated RCE",
             (("", "5.15.16"), ("5.16.0", "5.16.7"), ("5.17.0", "5.17.6"), ("5.18.0", "5.18.3"))),
    )),
    Product("Apache Solr", ("solr",), eol_below="8.11", eol_below_date=D(2022, 11, 1), vulns=(
        Vuln("CVE-2019-17558", "critical", "Velocity template injection: RCE when the config API is reachable",
             (("5.0.0", "8.4.0"),)),
        Vuln("CVE-2019-0193", "high", "DataImportHandler dataConfig: RCE", (("", "8.2.0"),), "needs the DataImportHandler enabled on a core"),
    )),
    Product("Apache Flink", ("flink",), vulns=(
        Vuln("CVE-2020-17519", "high", "REST API path traversal: unauthenticated file read", (("1.11.0", "1.11.3"),)),
    )),
    Product("ntpd", ("ntpd",), eol_below="4.2.8", eol_below_date=D(2014, 12, 19), distro_backports=True, latest_hint="4.2.8p18", vulns=(
        Vuln("CVE-2014-9295", "critical", "Stack buffer overflows in crypto_recv / ctl_putdata / configure: remote code execution",
             (("", "4.2.8"),)),
        Vuln("CVE-2015-7871", "high", "Crypto-NAK: peer authentication bypass (time can be set by an attacker)", (("4.2.5p186", "4.2.8p4"),),
             "needs symmetric (peer) associations"),
        Vuln("CVE-2016-7434", "medium", "mrulist query NULL-pointer dereference: remote crash", (("4.2.7p22", "4.2.8p9"),)),
    )),
    Product("CUPS", ("cups",), distro_backports=True, latest_hint="2.4.x / 2.5", vulns=(
        Vuln("CVE-2023-32360", "medium", "Missing authentication on CUPS-Get-Document: other users' print jobs can be fetched",
             (("", "2.4.3"),), "default policy (no custom Limit for CUPS-Get-Document)"),
        Vuln("CVE-2023-34241", "low", "Use-after-free in cupsdAcceptClient: remote crash", (("2.0.0", "2.4.6"),)),
        Vuln("CVE-2023-4504", "medium", "libcups PostScript parsing heap overflow (raster / IPP documents)", (("", "2.4.7"),)),
        Vuln("CVE-2025-58060", "high", "Authentication bypass when AuthType is not Basic (e.g. Negotiate): admin operations without credentials",
             (("", "2.4.13"),), "a non-Basic AuthType configured in cupsd.conf"),
        Vuln("CVE-2025-58364", "medium", "Unsafe IPP attribute deserialization: remote crash of cupsd and clients", (("", "2.4.13"),)),
    )),
    Product("WU-FTPD", ("wu-ftpd",),discontinued="WU-FTPD is unmaintained since 2004 and has several remote root bugs"),
]


def find_product(name: str) -> Optional[Product]:
    low = (name or "").lower()
    if not low:
        return None
    for p in PRODUCTS:  # the exact product name wins over an alias that is a substring ("php" in "phpmyadmin")
        if p.name.lower() == low:
            return p
    for p in PRODUCTS:
        if any(a in low for a in p.aliases):
            return p
    return None


@dataclass
class Assessment:
    product: str
    version: str
    status: str  # "end-of-life" | "supported" | "unknown"
    eol_date: Optional[date] = None
    reason: str = ""
    vulns: list = field(default_factory=list)  # Vuln
    backport_possible: bool = False


def assess(product_name: str, version: str, today: Optional[date] = None, banner: str = "") -> Optional[Assessment]:
    p = find_product(product_name)
    if not p:
        return None
    today = today or date.today()
    a = Assessment(p.name, version, "unknown")
    a.backport_possible = p.distro_backports and bool(re.search(r"ubuntu|debian|deb\d|el\d|rhel|centos|red hat|suse|fedora|amzn",
                                                                   (banner or "").lower()))
    if p.discontinued:
        a.status, a.reason = "end-of-life", p.discontinued
    if version and vkey(version):
        for prefix, end in p.branches:
            if version == prefix.rstrip(".") or version.startswith(prefix if prefix.endswith(".") else prefix + ".") or version == prefix:
                a.eol_date = end
                a.status = "end-of-life" if end < today else "supported"
                a.reason = "%s %s branch: security support %s %s" % (p.name, prefix.rstrip("."), "ended" if end < today else "until", end)
                break
        else:
            if p.eol_below and vkey(version) < vkey(p.eol_below):
                a.status, a.eol_date = "end-of-life", p.eol_below_date
                a.reason = "%s releases before %s are no longer maintained" % (p.name, p.eol_below)
            elif a.status == "unknown" and (p.branches or p.eol_below):
                a.status = "supported"
        for v in p.vulns:
            if any(in_range(version, lo, hi) for lo, hi in v.ranges):
                a.vulns.append(v)
    return a
