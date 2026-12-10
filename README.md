# SSHAudit

[![CI](https://github.com/BegdeBekir/SSHAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/SSHAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Audit every SSH server on the internal network — Linux hosts, appliances, switches, storage, hypervisors — for SSH-1, weak key exchange / cipher / MAC / host-key algorithms, Terrapin (CVE-2023-48795), weak, DSA or cloned host keys, password and unauthenticated logins, and server versions with known CVEs, using a pure-Python SSH-2 client that never sends a credential.**

![SSHAudit — a real run](docs/demo.svg)

<sub>A real run, recorded for this README — where it ran is in the window title and under [Tested against](#tested-against).</sub>

SSHAudit speaks SSH-2 itself: identification exchange, KEXINIT, a real key exchange (curve25519-sha256 or the MODP
groups 14 / 16 / 1, implemented in pure Python) and the encrypted transport (aes128-ctr with hmac-sha2-256 or
hmac-sha1, AES from the toolkit's own implementation). That is enough to read **every host key** — one exchange per
key type — and to ask the user-auth service which methods it accepts, with the `none` method and a random user name:
the same first request every OpenSSH client makes. No password, key or keyboard-interactive answer is ever sent.

Per server it reports:

* **Protocol** — SSH-1 announced (`SSH-1.5`, `SSH-1.99`).
* **Algorithms** — weak key exchange (group1 / SHA-1 / RSA1024), ciphers (none, DES, RC4, 64-bit block ciphers, CBC),
  MACs (none, MD5, truncated tags) and host-key signature algorithms (DSA, SHA-1 `ssh-rsa`), one finding per list.
* **Terrapin** (CVE-2023-48795) — ChaCha20-Poly1305 or CBC + encrypt-then-MAC without strict key exchange.
* **Host keys** — type, size and SHA256 fingerprint (exactly as `ssh-keygen -l` prints it); DSA keys, RSA under
  2048 bits, and the **same key on several hosts** (cloned VM images: one stolen key impersonates them all).
* **Authentication** — password / keyboard-interactive enabled, and servers that accept `none` (no credential at all);
  the pre-auth banner is kept in the results.
* **Software** — OpenSSH / Dropbear versions against known CVEs (regreSSHion, user enumeration, ...) and end-of-life
  releases. Distribution builds (`Ubuntu-3ubuntu13.x`) backport fixes, so their CVE findings are one level lower and
  say so.

Everything is built in; no third-party package.

Step **32** of the pentest toolkit — see [the full list](#the-toolkit). How the tools fit together, and which steps of a pentest they deliberately leave to other tools: [Internal pentest usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/INTERNAL_PENTEST_USAGE.md) · [Wi-Fi usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WIFI_USAGE.md) · [Recon & web usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WEB_USAGE.md).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `ssh-per-user-methods` | medium / info | A user named with --auth-users gets different methods than a random name (Match blocks; medium when it adds password logins) |
| `ssh-no-auth` | critical | 'none' authentication accepted: login without a credential |
| `ssh-protocol-1` | high | SSH protocol 1 announced |
| `ssh-weak-host-key` | high / medium | RSA host key of 1024 bits or less / under 2048 bits |
| `ssh-weak-kex` | medium / low | Weak key exchange offered (group1, RSA1024 / SHA-1 exchange hash) |
| `ssh-weak-cipher` | high / medium / low | none or DES / RC4 or 64-bit block ciphers / CBC mode |
| `ssh-weak-mac` | high / medium / low | none / MD5 / truncated or 64-bit tags |
| `ssh-terrapin` | medium | Terrapin prefix truncation (CVE-2023-48795) |
| `ssh-dsa-host-key` | medium | DSA host key |
| `ssh-shared-host-key` | medium | Same host key on several hosts |
| `ssh-eol` | medium | End-of-life SSH server release |
| `ssh-cve-*` | per CVE | Server version in a known CVE's affected range |
| `ssh-weak-hostkey-alg` | medium / low | ssh-dss / ssh-rsa (SHA-1) signatures offered |
| `ssh-password-auth` | low | Password or keyboard-interactive authentication enabled |

## How it works

* Connection 1: identification and the server's KEXINIT — all algorithm lists, nothing else.
* Connections 2 - 5: one key exchange per host-key family the server offers (Ed25519, ECDSA, RSA, DSA), stopping at
  the KEX reply that carries the host key.
* Connection 6: key exchange, NEWKEYS, `ssh-userauth` service request and one `none` authentication request; the
  USERAUTH_FAILURE message lists the allowed methods (USERAUTH_SUCCESS means no authentication is needed).
* The client identifies as an ordinary OpenSSH client. The server banner is read before anything is sent, so SSH-1
  devices that hang up on SSH-2 clients are still identified.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/SSHAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/SSHAudit/releases/latest) and `pip install` it. Without installing: `python -m sshaudit …` from a checkout.

## Usage

```bash
# a subnet
sshaudit 10.0.0.0/24

# SSH services from a port scan (any port)
sshaudit --from scan.json -o ssh.json -o ssh.md

# algorithms and keys only, no auth query
sshaudit 10.0.0.0/24 --no-auth

# quieter algorithm findings
sshaudit 10.0.0.0/24 --min-algo-severity medium
```

Example output (from the [test lab](#tested-against)):

```text
HOST        PORT  SOFTWARE       HOST KEYS                          AUTH METHODS        WEAK ALGORITHMS
----------  ----  -------------  ---------------------------------  ------------------  --------------------------
10.77.0.50  22    OpenSSH 9.6p1  ed25519-256 nistp256-256 rsa-3072  publickey,password  kex cipher mac hostkey-alg

SEVERITY  TARGET         FINDING
--------  -------------  -----------------------------------------------------------------------------------------------------
MEDIUM    10.77.0.50:22  Weak SSH key exchange offered
MEDIUM    10.77.0.50:22  Weak SSH ciphers offered
MEDIUM    10.77.0.50:22  Weak SSH MACs offered
MEDIUM    10.77.0.50:22  OpenSSH 9.6p1: regreSSHion: unauthenticated RCE as root (signal handler race in sshd) (CVE-2024-6387)
LOW       10.77.0.50:22  Weak SSH host-key signature algorithms offered
LOW       10.77.0.50:22  SSH password authentication enabled
```

### Tool options

| Option | Meaning |
|---|---|
| `--auth-users LIST` | also ask the methods for these names (root, admin, service accounts), one connection each, and compare |
| `-p, --ports` | ports for targets without one (default 22) |
| `--auth-user` | user name for the 'none' query (default: random, non-existent) |
| `--no-auth` | do not query authentication methods |
| `--no-host-keys` | skip the per-type host-key exchanges |
| `--no-password-finding` | do not report password authentication |
| `--min-algo-severity` | medium = hide algorithm lists whose worst entry is low (CBC, SHA-1 KEX, ssh-rsa) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -o scan.json
sshaudit --from scan.json -o ssh.json      # every port the scan identified as SSH
versionhunter --from scan.json
```

## Safety

Up to six short connections per server. Key exchanges are real but no credential of any kind is sent: the only authentication request is 'none' for a random user name, which servers answer with their method list. Nothing is brute-forced and no exploit is attempted (regreSSHion and user enumeration are judged from the version).

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against OpenSSH 9.6p1 (Ubuntu) configured with legacy algorithms enabled — host-key fingerprints match ssh-keygen -l, and the encrypted transport works with curve25519 and the group14 / group16 / group1 exchanges — plus an in-process SSH server in the test suite for SSH-1, 'none' authentication, DSA / 1024-bit keys and Terrapin.

## The toolkit

One tool per step of a penetration test — internal network and Active Directory, Wi-Fi and BLE, external recon and web applications. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation. Workflow guides and the hub: [BegdeBekir/PentestToolkit](https://github.com/BegdeBekir/PentestToolkit).

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 3 | [SegmentCheck](https://github.com/BegdeBekir/SegmentCheck) | Does the network segmentation hold from where you stand? Zone-by-zone reachability evidence — open, reset, dropped or router-rejected per port, with sampling for large ranges, allowed flows and opt-in egress checks |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints with Extended Protection verified, SQL Server |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | **SSHAudit** | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis (incl. TLS and Sentinel) / MongoDB / Neo4j / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |
| 41 | [DevOpsExposure](https://github.com/BegdeBekir/DevOpsExposure) | DevOps exposure: open Docker API and registries, anonymous Kubernetes API / kubelet / etcd, Consul, Nomad, Vault, Jenkins, Jupyter, Portainer and more |
| 42 | [MiddlewareExposure](https://github.com/BegdeBekir/MiddlewareExposure) | Middleware exposure: Tomcat manager and AJP (Ghostcat), JBoss invokers, WebLogic T3, Actuator / Jolokia, RMI, ActiveMQ, Kafka, MQTT, ZooKeeper, Solr, YARN, Spark, Flink |
| 43 | [WebInventory](https://github.com/BegdeBekir/WebInventory) | Web inventory: status, title, server, technology, auth and favicon hash for every web port, plus versions / CVEs, NTLM name leak, WebDAV, TRACE, listings and .git / .env / server-status leaks |
| 44 | [PanelHunter](https://github.com/BegdeBekir/PanelHunter) | Find management and admin web interfaces — BMCs, hypervisors, firewalls, network and storage devices, database admin tools, app-server managers, monitoring and remote-admin consoles — with version, login type, open and clear-text logins and known critical versions |
| 45 | [DefaultLogin](https://github.com/BegdeBekir/DefaultLogin) | Opt-in check of documented vendor default credentials — Tomcat Manager, Jenkins, Grafana, Zabbix, SonarQube, Nexus, RabbitMQ, ActiveMQ, Elasticsearch, BMCs over Redfish, MySQL, PostgreSQL, SQL Server, Redis, FTP and Telnet devices — with hard caps on attempts |
| 46 | [ACLAudit](https://github.com/BegdeBekir/ACLAudit) | Active Directory ACL attack paths — DCSync rights, control of the domain, AdminSDHolder, tier-0 groups / users / DCs, writable GPOs and gPLink, broad groups with control, non-admin owners and gMSA readers — marking the ones the audit account can use now |
| 47 | [TrustAudit](https://github.com/BegdeBekir/TrustAudit) | Active Directory trusts and what crosses them — SID filtering, SID history over forest trusts, TGT delegation, selective authentication, RC4 trust keys, stale trusts, foreign principals in admin groups and SID-history backdoors |
| 48 | [Pre2kAudit](https://github.com/BegdeBekir/Pre2kAudit) | Pre-Windows 2000 computer accounts whose password is their own name, computers still flagged PASSWD_NOTREQD, and the Pre-Windows 2000 Compatible Access group — with optional one-shot Kerberos verification |
| 49 | [DCVulnCheck](https://github.com/BegdeBekir/DCVulnCheck) | Domain controller weaknesses in one pass — noPac, BadSuccessor, end-of-life DCs, RODC credential caching, fake or leftover DCs, and the security policy that really applies to the DCs (ZeroLogon exemptions, NTLMv1, LM hashes, anonymous access, dangerous user rights) |
| 50 | [ADIDNSAudit](https://github.com/BegdeBekir/ADIDNSAudit) | Active Directory-integrated DNS as an attack surface — non-secure dynamic updates, who may add records (wildcard / WPAD spoofing over LDAP), existing wildcard and WPAD records and their owners, records ordinary accounts can repoint, DnsUpdateProxy and zone permissions |
| 51 | [SCCMAudit](https://github.com/BegdeBekir/SCCMAudit) | Configuration Manager (SCCM / MECM) attack surface — AD publication and who can write it, management point version and CVE-2024-43468, anonymous distribution points, the AdminService relay target, PXE, SMB signing on site systems and SCCM accounts that are domain admins |
| 52 | [UserEnum](https://github.com/BegdeBekir/UserEnum) | What a domain controller reveals about its accounts to someone without credentials — SAMR null sessions, LSA RID cycling, anonymous LDAP, the password / lockout policy, quiet name checks with CLDAP pings, and AS-REP roastable accounts — plus a clean user list for the next tool |
| 53 | [SMBVulnCheck](https://github.com/BegdeBekir/SMBVulnCheck) | The well-known unauthenticated SMB server bugs — MS17-010, a DoublePulsar implant already in place, SMBGhost / SMBleed exposure and vulnerable or unsupported Samba releases — tested the read-only way |
| 54 | [ExchangeAudit](https://github.com/BegdeBekir/ExchangeAudit) | On-premises Exchange from the inside, without credentials — the exact build, end of support, the ProxyLogon / ProxyShell / ProxyNotShell fix level, Extended Protection, Basic authentication left on and what Exchange leaks |
| 55 | [L2Audit](https://github.com/BegdeBekir/L2Audit) | What the switch port gives away, by listening only — DTP trunk negotiation (VLAN hopping), voice VLANs, VTP, spanning-tree root priority, HSRP / VRRP / GLBP without real authentication, OSPF / EIGRP / RIP open to route injection, and CDP / LLDP device disclosure |
| 56 | [VirtAudit](https://github.com/BegdeBekir/VirtAudit) | The hypervisor layer without credentials — exact ESXi / vCenter builds from the vSphere API, end of support, OpenSLP (ESXiArgs), the vCenter DCERPC overflow, the 'ESX Admins' bypass, ESXi services that should be off, and Proxmox VE, Hyper-V, XenServer and Nutanix |
| 57 | [BackupExposure](https://github.com/BegdeBekir/BackupExposure) | The backup infrastructure as the user network sees it, without credentials — rsync modules anyone can download, Veeam service ports, NDMP agents, backup consoles with known pre-auth bugs and agent / media-server ports |
| 58 | [StorageAudit](https://github.com/BegdeBekir/StorageAudit) | Storage reachable from a normal host, without credentials — iSCSI targets that accept logins without CHAP (whole disks, often VM datastores), targets protected only by an initiator name, AFP servers with guest or clear-text logins, and NAS management interfaces with what they leak |
| 59 | [CameraAudit](https://github.com/BegdeBekir/CameraAudit) | IP cameras, NVRs and DVRs on the internal network, without credentials — RTSP streams and snapshots anyone can view, ONVIF with authentication off (user list readable), Basic auth on RTSP, XiongMai DVRIP, old Hikvision firmware |
| 60 | [ICSAudit](https://github.com/BegdeBekir/ICSAudit) | PLCs, RTUs and building-automation controllers reachable from the IT network, identified read-only — Modbus, Siemens S7, EtherNet/IP, BACnet, Omron FINS, IEC 104, DNP3, Niagara Fox |
| 61 | [HostConfigAudit](https://github.com/BegdeBekir/HostConfigAudit) | Credentialed Windows host review over SMB — LSA protection, WDigest, NTLMv1, LLMNR, SMB1 / signing, UAC, RDP NLA, auto-logon password, unquoted service paths, local admins |
| 62 | [LinuxAudit](https://github.com/BegdeBekir/LinuxAudit) | Credentialed, read-only Linux review over SSH — sudo rules, SUID / capabilities, root-equivalent groups, shadow / passwd permissions, cron, NFS, sshd, EOL distribution, pending updates |
| 63 | [HybridIdentityAudit](https://github.com/BegdeBekir/HybridIdentityAudit) | On-premises side of hybrid AD / Microsoft Entra ID — Entra Connect sync accounts and DCSync, Seamless SSO key age, cloud Kerberos trust, AD FS, hybrid-join tenant |
| 64 | [ConfigAudit](https://github.com/BegdeBekir/ConfigAudit) | Offline review of switch, router and firewall configurations — Cisco IOS / NX-OS / ASA, Junos, FortiGate, PAN-OS, MikroTik, ProCurve |
| 65 | [CleartextSniff](https://github.com/BegdeBekir/CleartextSniff) | Credentials and sessions that cross the network in clear text — FTP, Telnet, HTTP Basic and login forms, POP3, IMAP, SMTP AUTH, LDAP simple binds, SNMP communities, TFTP — from a live capture or a pcap, passively |
| 66 | [WiFiSurvey](https://github.com/BegdeBekir/WiFiSurvey) | Every wireless network in range — band, channel, width, 802.11a/b/g/n/ac/ax/be generation, security, PMF, WPS, roaming, vendor, clients |
| 67 | [WiFiCrypto](https://github.com/BegdeBekir/WiFiCrypto) | Wireless encryption judged from beacons — WEP, open, WPA1 / TKIP, WPA2-PSK, PMF off / optional, WPA3 transition mode, SAE without H2E, OWE |
| 68 | [WPSAudit](https://github.com/BegdeBekir/WPSAudit) | Wi-Fi Protected Setup as announced — PIN methods open to brute force / Pixie-Dust, WPS 1.0, unconfigured devices, open push-button windows, device disclosure |
| 69 | [EnterpriseWiFiAudit](https://github.com/BegdeBekir/EnterpriseWiFiAudit) | WPA2/WPA3-Enterprise (802.1X) — cleartext outer identities, EAP-MD5 / LEAP, the RADIUS certificate (self-signed, default, expired, weak, public CA), legacy TLS; optional RADIUS probe |
| 70 | [RogueAPDetect](https://github.com/BegdeBekir/RogueAPDetect) | Rogue access points — evil twins of corporate SSIDs, unknown BSSIDs / vendors against an allowlist, look-alike names, karma / MANA devices, hotspots, ad-hoc networks |
| 71 | [ClientProbeAudit](https://github.com/BegdeBekir/ClientProbeAudit) | What wireless clients give away — remembered networks, probes for open networks (karma / evil-twin bait), hidden SSIDs revealed, real MAC addresses, clients on open / WEP networks |
| 72 | [WiFiAttackDetect](https://github.com/BegdeBekir/WiFiAttackDetect) | Passive wireless intrusion detection — deauthentication floods, spoofed deauth on PMF networks, auth / association floods, beacon floods, cloned BSSIDs, karma, channel-switch abuse |
| 73 | [WLANProfileAudit](https://github.com/BegdeBekir/WLANProfileAudit) | Client Wi-Fi profile review — Windows netsh XML, NetworkManager, wpa_supplicant, Apple mobileconfig: 802.1X server validation, weak EAP, open auto-join, WEP / TKIP, hidden networks, keys in clear text |
| 74 | [WiFiPolicy](https://github.com/BegdeBekir/WiFiPolicy) | Checks the wireless networks in the air against your Wi-Fi policy — allowed security per SSID, PMF, bands, hidden, WPS, allowed access points, forbidden names |
| 75 | [WiFiBaseline](https://github.com/BegdeBekir/WiFiBaseline) | Saves a baseline of the access points in range and reports what changed since — new APs announcing your SSIDs, new / vanished networks, weaker security, WPS switched on, renamed BSSIDs |
| 76 | [WiFiMap](https://github.com/BegdeBekir/WiFiMap) | Joins captures from several locations into one map — where each access point is heard and how strongly: leakage outside the premises, coverage gaps, APs heard only outside |
| 77 | [WiFiTimeline](https://github.com/BegdeBekir/WiFiTimeline) | Time-ordered events from a wireless capture — APs appearing / going silent, SSID / security / channel changes, client auth, association, roaming, deauthentication reasons, handshake starts |
| 78 | [NACAudit](https://github.com/BegdeBekir/NACAudit) | Wired port access control — no 802.1X, network access before authentication (fail-open), weak EAP methods, no MACsec |
| 79 | [VoIPAudit](https://github.com/BegdeBekir/VoIPAudit) | VoIP / SIP — clear-text SIP, registration without authentication, readable IP-phone provisioning files with passwords, unencrypted RTP |
| 80 | [GuestNetAudit](https://github.com/BegdeBekir/GuestNetAudit) | Guest / visitor network separation — client isolation, internal hosts reachable, gateway management, internal DNS, captive portal bypass |
| 81 | [BLEAudit](https://github.com/BegdeBekir/BLEAudit) | Passive Bluetooth Low Energy inventory — factory-named modules, DFU mode, locks / medical / building devices, trackable fixed addresses, trackers, Eddystone URLs, HID devices |
| 82 | [SubdomainHunt](https://github.com/BegdeBekir/SubdomainHunt) | Subdomain discovery without API keys — certificate transparency, web archives, passive DNS, zone transfer, NSEC walking, brute force and permutations, wildcard-aware, with a web probe |
| 83 | [TakeoverCheck](https://github.com/BegdeBekir/TakeoverCheck) | Subdomain takeover — dangling CNAMEs to 50+ cloud / SaaS services, CNAMEs and name servers on unregistered domains, NS delegations nobody serves, dangling MX, SPF includes of unregistered domains |
| 84 | [AssetDiscovery](https://github.com/BegdeBekir/AssetDiscovery) | Organisation footprint — ASNs and announced prefixes, who hosts every address (own range, AWS, Azure, Google, Cloudflare…), related domains from certificates, reverse DNS of own ranges |
| 85 | [URLHarvest](https://github.com/BegdeBekir/URLHarvest) | Every URL the internet remembers for a domain (Wayback, Common Crawl, OTX, urlscan) — secrets in URLs, archived backups and dumps, API versions, admin paths, parameters by vulnerability class |
| 86 | [CloudBucketHunt](https://github.com/BegdeBekir/CloudBucketHunt) | Storage buckets of an organisation on AWS S3, Google Cloud Storage and Azure Blob — which exist, which list publicly, what sensitive objects they expose; opt-in write test |
| 87 | [CodeLeakHunt](https://github.com/BegdeBekir/CodeLeakHunt) | An organisation's secrets in public GitHub code — code search for its domains and internal host names with credential keywords, secret patterns in the matches (masked), its public repositories |
| 88 | [WebPosture](https://github.com/BegdeBekir/WebPosture) | Security posture of many web sites at once — HTTPS / HSTS, certificate and legacy TLS, security headers, cookie flags, CORS, HTTP methods, Host-header injection, verbose errors, version disclosure — one graded row per site |
| 89 | [ContentHunter](https://github.com/BegdeBekir/ContentHunter) | Web content discovery and client-side analysis — crawl, JavaScript endpoints / secrets / internal hosts / source maps, 90 high-value files with soft-404 calibration (.git, .env, dumps, backups, actuator, debug pages, listings) |
| 90 | [APIAuthz](https://github.com/BegdeBekir/APIAuthz) | REST API authorisation tests — unauthenticated access, BOLA / IDOR across users, admin functions for ordinary users, JWT alg none / unverified signatures, sensitive response fields, SQL errors; read-only unless asked |
| 91 | [FindingsCorrelate](https://github.com/BegdeBekir/FindingsCorrelate) | Joins the toolkit's JSON reports — deduplicates, scores every host and finds attack chains that need several findings together (NTLM relay, ESC8, unconstrained delegation + coercion, credential reuse …) |
| 92 | [PentestRunner](https://github.com/BegdeBekir/PentestRunner) | Runs the whole toolkit in pentest order with one command — discovery, every network / AD tool, credentialed host reviews, listeners, Wi-Fi, BLE, offline files, guest, external recon and web — then correlates the results |

## License

MIT — see [LICENSE](LICENSE).
