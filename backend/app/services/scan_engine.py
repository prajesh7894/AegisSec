import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import ipaddress
import logging
import re
import socket
import ssl
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.finding import Finding
from app.models.scan import Scan, ScanLog, ScanStatus
from app.models.target import Target
from app.services.target_validation import is_restricted_ip

try:
    import certifi
except ImportError:
    certifi = None

logger = logging.getLogger(__name__)

QUICK_PORTS: dict[int, str] = {
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

DEEP_EXTRA_PORTS: dict[int, str] = {
    389: "LDAP",
    465: "SMTPS",
    587: "SMTP-Submission",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle-DB",
    2181: "ZooKeeper",
    3000: "App-3000",
    5000: "App-5000",
    5672: "RabbitMQ",
    5900: "VNC",
    8000: "App-8000",
    8888: "App-8888",
    9000: "App-9000",
    9090: "Prometheus",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

BANNER_PORTS = {21, 22, 25, 110, 143, 587, 3306, 5900, 6379}


@dataclass(frozen=True)
class PortRiskSpec:
    title: str
    severity: str
    cvss: float
    description: str
    recommendation: str
    owasp: str
    mitre_attack: str
    cwe: str
    remediation_priority: str


PORT_RISK_SPECS: dict[int, PortRiskSpec] = {
    21: PortRiskSpec(
        title="Cleartext FTP service exposed",
        severity="high",
        cvss=7.5,
        description="FTP (port 21) is accessible and transmits authentication credentials and file transfers without encryption.",
        recommendation="Disable plain FTP and migrate to SFTP (over SSH) or FTPS with TLS enforced.",
        owasp="A02:2021-Cryptographic Failures",
        mitre_attack="T1040: Network Sniffing",
        cwe="CWE-319",
        remediation_priority="P2 - High",
    ),
    22: PortRiskSpec(
        title="SSH administrative interface exposed",
        severity="low",
        cvss=2.5,
        description="SSH (port 22) is reachable from the network and may be targeted by credential stuffing or brute-force attempts.",
        recommendation="Restrict SSH access via firewall/VPN allowlists, enforce key-based authentication, and disable password login.",
        owasp="A07:2021-Identification and Authentication Failures",
        mitre_attack="T1110: Brute Force",
        cwe="CWE-287",
        remediation_priority="P3 - Medium",
    ),
    23: PortRiskSpec(
        title="Insecure Telnet service enabled",
        severity="critical",
        cvss=9.8,
        description="Telnet (port 23) transmits interactive sessions and credentials in plaintext, exposing them to interception.",
        recommendation="Disable Telnet immediately and replace remote administration with SSH.",
        owasp="A02:2021-Cryptographic Failures",
        mitre_attack="T1552.004: Cleartext Transmission",
        cwe="CWE-319",
        remediation_priority="P1 - Critical",
    ),
    25: PortRiskSpec(
        title="SMTP mail transfer service exposed",
        severity="low",
        cvss=3.1,
        description="SMTP (port 25) is exposed. Misconfigured relays can enable email spoofing or spam abuse.",
        recommendation="Confirm open-relay restrictions are enforced, require STARTTLS, and publish SPF/DKIM/DMARC records.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1566: Phishing",
        cwe="CWE-284",
        remediation_priority="P3 - Medium",
    ),
    110: PortRiskSpec(
        title="Unencrypted POP3 mail service exposed",
        severity="medium",
        cvss=5.9,
        description="POP3 (port 110) exposes mailbox authentication and email retrieval over unencrypted channels.",
        recommendation="Disable plaintext POP3 (port 110) and require POP3S (port 995) with TLS.",
        owasp="A02:2021-Cryptographic Failures",
        mitre_attack="T1040: Network Sniffing",
        cwe="CWE-319",
        remediation_priority="P2 - High",
    ),
    143: PortRiskSpec(
        title="Unencrypted IMAP mail service exposed",
        severity="medium",
        cvss=5.9,
        description="IMAP (port 143) permits unencrypted credential and message exchange unless TLS is enforced.",
        recommendation="Disable plaintext IMAP and enforce IMAPS (port 993) over TLS 1.2+.",
        owasp="A02:2021-Cryptographic Failures",
        mitre_attack="T1040: Network Sniffing",
        cwe="CWE-319",
        remediation_priority="P2 - High",
    ),
    389: PortRiskSpec(
        title="Unencrypted LDAP directory port exposed",
        severity="high",
        cvss=7.4,
        description="LDAP (port 389) is exposed externally, risking directory enumeration and plaintext credential binds.",
        recommendation="Restrict directory access to internal networks and enforce LDAPS (port 636) with TLS.",
        owasp="A02:2021-Cryptographic Failures",
        mitre_attack="T1087: Account Discovery",
        cwe="CWE-319",
        remediation_priority="P2 - High",
    ),
    445: PortRiskSpec(
        title="SMB file sharing port publicly exposed",
        severity="critical",
        cvss=9.3,
        description="SMB (port 445) is reachable externally, creating high exposure to lateral movement, ransomware, and relay attacks.",
        recommendation="Block port 445 at the perimeter firewall and restrict SMB exclusively to internal VPN/segmented networks.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1021.002: SMB/Windows Admin Shares",
        cwe="CWE-284",
        remediation_priority="P1 - Critical",
    ),
    1433: PortRiskSpec(
        title="Microsoft SQL Server port publicly accessible",
        severity="high",
        cvss=7.8,
        description="MSSQL (port 1433) accepts external connections, exposing database authentication and stored procedures.",
        recommendation="Isolate MSSQL behind internal subnets/VPN and block port 1433 from the public internet.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1190: Exploit Public-Facing Application",
        cwe="CWE-284",
        remediation_priority="P1 - Critical",
    ),
    3306: PortRiskSpec(
        title="MySQL database port publicly accessible",
        severity="high",
        cvss=7.5,
        description="MySQL (port 3306) accepts external TCP connections, expanding the attack surface for credential attacks and DB exploits.",
        recommendation="Bind MySQL to localhost or private subnets and enforce firewall allowlists plus TLS client connections.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1190: Exploit Public-Facing Application",
        cwe="CWE-284",
        remediation_priority="P2 - High",
    ),
    3389: PortRiskSpec(
        title="Remote Desktop Protocol (RDP) exposed",
        severity="high",
        cvss=8.1,
        description="RDP (port 3389) is exposed externally, making the host a prime target for brute-force and credential-stuffing attacks.",
        recommendation="Place RDP behind a VPN or Zero Trust gateway, enforce Network Level Authentication (NLA), and require MFA.",
        owasp="A07:2021-Identification and Authentication Failures",
        mitre_attack="T1021.001: Remote Desktop Protocol",
        cwe="CWE-284",
        remediation_priority="P1 - Critical",
    ),
    5432: PortRiskSpec(
        title="PostgreSQL database port publicly accessible",
        severity="high",
        cvss=7.5,
        description="PostgreSQL (port 5432) accepts external TCP connections, exposing database authentication to brute-force attempts.",
        recommendation="Restrict PostgreSQL access via pg_hba.conf and perimeter firewall rules to trusted application servers only.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1190: Exploit Public-Facing Application",
        cwe="CWE-284",
        remediation_priority="P2 - High",
    ),
    5900: PortRiskSpec(
        title="VNC remote desktop service exposed",
        severity="high",
        cvss=8.0,
        description="VNC (port 5900) is reachable externally and often relies on weak password limits or unencrypted sessions.",
        recommendation="Tunnel VNC over SSH or VPN and restrict port 5900 at the firewall.",
        owasp="A07:2021-Identification and Authentication Failures",
        mitre_attack="T1021: Remote Services",
        cwe="CWE-284",
        remediation_priority="P1 - Critical",
    ),
    6379: PortRiskSpec(
        title="Redis in-memory store port exposed",
        severity="critical",
        cvss=9.1,
        description="Redis (port 6379) is externally reachable. Exposed Redis instances frequently lack authentication and allow arbitrary data/RCE abuse.",
        recommendation="Bind Redis to private interfaces only, enable ACL/AUTH passwords, and block port 6379 externally.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1190: Exploit Public-Facing Application",
        cwe="CWE-306",
        remediation_priority="P1 - Critical",
    ),
    8080: PortRiskSpec(
        title="Alternate HTTP service / proxy port open",
        severity="low",
        cvss=3.5,
        description="Port 8080 is open and commonly hosts development servers, admin consoles, or unencrypted reverse proxies.",
        recommendation="Verify that no unintended admin panels or unauthenticated proxy endpoints are exposed on port 8080.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1190: Exploit Public-Facing Application",
        cwe="CWE-200",
        remediation_priority="P3 - Medium",
    ),
    9200: PortRiskSpec(
        title="Elasticsearch HTTP API port exposed",
        severity="critical",
        cvss=9.0,
        description="Elasticsearch (port 9200) is reachable externally, risking unauthorized index enumeration or data exfiltration.",
        recommendation="Require authentication/TLS on Elasticsearch and block port 9200 at the perimeter firewall.",
        owasp="A01:2021-Broken Access Control",
        mitre_attack="T1530: Data from Cloud Storage",
        cwe="CWE-306",
        remediation_priority="P1 - Critical",
    ),
    11211: PortRiskSpec(
        title="Memcached service port publicly exposed",
        severity="high",
        cvss=7.5,
        description="Memcached (port 11211) is exposed externally, permitting unauthenticated cache dumping and amplification abuse.",
        recommendation="Bind Memcached to localhost/private interfaces and block port 11211 at the perimeter.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1498: Network Denial of Service",
        cwe="CWE-306",
        remediation_priority="P2 - High",
    ),
    27017: PortRiskSpec(
        title="MongoDB database port publicly exposed",
        severity="critical",
        cvss=9.1,
        description="MongoDB (port 27017) accepts external connections, posing severe risk if authentication is misconfigured.",
        recommendation="Bind MongoDB to private interfaces, enable SCRAM authentication, and restrict network access.",
        owasp="A05:2021-Security Misconfiguration",
        mitre_attack="T1190: Exploit Public-Facing Application",
        cwe="CWE-284",
        remediation_priority="P1 - Critical",
    ),
}


@dataclass(frozen=True)
class ParsedTarget:
    raw: str
    host: str
    scheme: str | None
    explicit_port: int | None
    is_ip: bool


def parse_target(target_value: str) -> ParsedTarget:
    """Normalize a target domain, IP address, or HTTP(S) URL into host/scheme/port."""
    cleaned = target_value.strip()
    parsed = urlparse(cleaned if "://" in cleaned else f"//{cleaned}")
    host = parsed.hostname or cleaned.split("/")[0]
    scheme = urlparse(cleaned).scheme.lower() if "://" in cleaned else None
    explicit_port = parsed.port

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    return ParsedTarget(
        raw=cleaned,
        host=host,
        scheme=scheme,
        explicit_port=explicit_port,
        is_ip=is_ip,
    )


def get_ports_for_profile(profile: str, parsed: ParsedTarget) -> dict[int, str]:
    if profile == "quick":
        ports = dict(QUICK_PORTS)
    elif profile == "deep":
        ports = {**COMMON_PORTS, **DEEP_EXTRA_PORTS}
    else:
        ports = dict(COMMON_PORTS)

    if parsed.explicit_port and parsed.explicit_port not in ports:
        ports[parsed.explicit_port] = parsed.scheme.upper() if parsed.scheme else "Custom"
    return ports


async def resolve_host(host: str) -> list[str]:
    """Resolve DNS A/AAAA records asynchronously; returns empty list if unresolvable."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass

    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            timeout=3.0,
        )
        seen: list[str] = []
        for info in infos:
            addr = info[4][0]
            if addr not in seen:
                seen.append(addr)
        return seen
    except Exception:
        return []


def _extract_mysql_banner(raw: bytes) -> str | None:
    """Extract server version string from a MySQL initial handshake packet."""
    if len(raw) < 6 or raw[4] != 10:
        return None
    end_idx = raw.find(b"\x00", 5)
    if end_idx > 5:
        ver = raw[5:end_idx].decode("utf-8", errors="replace").strip()
        return f"MySQL {ver}" if ver else None
    return None


async def probe_port(host: str, port: int, timeout: float = 1.2) -> tuple[int, bool, str | None]:
    """Attempt an async TCP connect, optional banner grab, and active service probe."""
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        banner: str | None = None

        if port == 6379:
            try:
                writer.write(b"PING\r\n")
                await writer.drain()
                raw = await asyncio.wait_for(reader.read(128), timeout=0.6)
                text = raw.decode("utf-8", errors="replace").strip()
                if text.startswith("+PONG"):
                    banner = "UNAUTH_PONG (+PONG without AUTH)"
                elif text:
                    banner = text.splitlines()[0][:100]
            except Exception:
                pass
        elif port in BANNER_PORTS:
            try:
                raw = await asyncio.wait_for(reader.read(256), timeout=0.7)
                if port == 3306 and raw:
                    banner = _extract_mysql_banner(raw)
                elif raw:
                    banner = raw.decode("utf-8", errors="replace").strip().splitlines()[0][:120]

                # Active FTP anonymous login probe when banner looks like FTP 220
                if port == 21 and banner and banner.startswith("220"):
                    writer.write(b"USER anonymous\r\n")
                    await writer.drain()
                    u_resp = (await asyncio.wait_for(reader.read(128), timeout=0.6)).decode("utf-8", errors="replace")
                    if u_resp.startswith(("230", "331")):
                        writer.write(b"PASS audit@aegissec.local\r\n")
                        await writer.drain()
                        p_resp = (await asyncio.wait_for(reader.read(128), timeout=0.6)).decode("utf-8", errors="replace")
                        if p_resp.startswith("230"):
                            banner = f"{banner} | ANONYMOUS_LOGIN_ALLOWED (230)"
            except Exception:
                banner = banner or None

        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
        except Exception:
            pass
        return port, True, banner
    except Exception:
        return port, False, None


def _inspect_tls_sync(host: str, port: int = 443, timeout: float = 4.0) -> dict:
    """Inspect TLS protocol version, cipher, SANs, SHA-256 fingerprint, and validity."""
    result: dict = {
        "reachable": False,
        "verified": False,
        "tls_version": None,
        "cipher": None,
        "issuer": None,
        "subject": None,
        "sans": [],
        "fingerprint_sha256": None,
        "days_remaining": None,
        "not_after": None,
        "error": None,
    }

    cafile = certifi.where() if certifi is not None else None
    context = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                result["reachable"] = True
                result["verified"] = True
                result["tls_version"] = ssock.version()
                cipher = ssock.cipher()
                result["cipher"] = cipher[0] if cipher else None
                der = ssock.getpeercert(binary_form=True)
                if der:
                    result["fingerprint_sha256"] = hashlib.sha256(der).hexdigest()[:24].upper()
                cert = ssock.getpeercert()
                if cert:
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    result["subject"] = subject.get("commonName")
                    result["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                    result["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:6]
                    not_after_str = cert.get("notAfter")
                    if not_after_str:
                        exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                        result["not_after"] = exp_dt.strftime("%Y-%m-%d")
                        result["days_remaining"] = (exp_dt - datetime.now(UTC)).days
        return result
    except ssl.SSLCertVerificationError as exc:
        result["reachable"] = True
        result["verified"] = False
        result["error"] = str(exc.verify_message or exc)
        unverified_ctx = ssl._create_unverified_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["tls_version"] = ssock.version()
                    cipher = ssock.cipher()
                    result["cipher"] = cipher[0] if cipher else None
        except Exception:
            pass
        return result
    except Exception as exc:
        result["error"] = str(exc)
        return result


def build_tls_findings(scan_id: int, host: str, port: int, tls_info: dict) -> list[Finding]:
    """Generate findings from live TLS/certificate inspection results."""
    findings: list[Finding] = []
    if not tls_info.get("reachable"):
        return findings

    tls_ver = tls_info.get("tls_version") or "Unknown"
    cipher = tls_info.get("cipher") or "Unknown"
    issuer = tls_info.get("issuer") or "Unknown"
    days_left = tls_info.get("days_remaining")
    sans = ", ".join(tls_info.get("sans") or []) or (tls_info.get("subject") or host)
    fp = tls_info.get("fingerprint_sha256") or "N/A"

    if not tls_info.get("verified"):
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Untrusted or invalid TLS certificate",
                severity="high",
                cvss=7.4,
                description="The HTTPS endpoint presented a certificate that failed trust or hostname verification.",
                recommendation="Install a valid certificate issued by a trusted Certificate Authority matching all active hostnames.",
                owasp="A02:2021-Cryptographic Failures",
                mitre_attack="T1557: Adversary-in-the-Middle",
                cwe="CWE-295",
                evidence=f"Host: {host}:{port} | Protocol: {tls_ver} | Error: {tls_info.get('error')}",
                remediation_priority="P1 - Critical",
            )
        )
    elif days_left is not None and days_left < 0:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Expired TLS certificate detected",
                severity="critical",
                cvss=9.1,
                description="The server's TLS certificate has expired, causing browsers and API clients to reject secure connections.",
                recommendation="Renew and deploy a valid TLS certificate immediately and automate renewal monitoring.",
                owasp="A02:2021-Cryptographic Failures",
                mitre_attack="T1557: Adversary-in-the-Middle",
                cwe="CWE-298",
                evidence=f"Expired on {tls_info.get('not_after')} ({abs(days_left)} days ago) | Issuer: {issuer}",
                remediation_priority="P1 - Critical",
            )
        )
    elif days_left is not None and days_left <= 30:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="TLS certificate expiring within 30 days",
                severity="medium",
                cvss=5.3,
                description=f"The TLS certificate expires in {days_left} day(s) on {tls_info.get('not_after')}.",
                recommendation="Renew the TLS certificate before expiration and configure automated ACME/certbot renewal.",
                owasp="A02:2021-Cryptographic Failures",
                mitre_attack="T1557: Adversary-in-the-Middle",
                cwe="CWE-298",
                evidence=f"Expires: {tls_info.get('not_after')} ({days_left} days remaining) | Issuer: {issuer} | SANs: {sans}",
                remediation_priority="P2 - High",
            )
        )
    else:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="TLS certificate & transport verified",
                severity="info",
                cvss=0.0,
                description=f"Valid HTTPS transport negotiated over {tls_ver} with cipher suite {cipher}.",
                recommendation="Continue monitoring certificate expiration and maintain TLS 1.2+ enforcement.",
                owasp="A02:2021-Cryptographic Failures",
                mitre_attack=None,
                cwe=None,
                evidence=(
                    f"Protocol: {tls_ver} | Cipher: {cipher} | Issuer: {issuer} | "
                    f"Expires: {tls_info.get('not_after', 'N/A')} ({days_left if days_left is not None else '?'}d) | "
                    f"SANs: {sans} | SHA256: {fp}..."
                ),
                remediation_priority="P4 - Low",
            )
        )

    if tls_ver in {"SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                scan_id=scan_id,
                title=f"Deprecated TLS protocol supported ({tls_ver})",
                severity="high",
                cvss=7.5,
                description=f"The server negotiated legacy protocol {tls_ver}, which contains known cryptographic weaknesses.",
                recommendation="Disable TLS 1.0 and 1.1 on the web server/load balancer and allow only TLS 1.2 and TLS 1.3.",
                owasp="A02:2021-Cryptographic Failures",
                mitre_attack="T1040: Network Sniffing",
                cwe="CWE-326",
                evidence=f"Negotiated {tls_ver} with {cipher} on {host}:{port}",
                remediation_priority="P2 - High",
            )
        )

    return findings


def _extract_root_domain(host: str) -> str | None:
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    parts = host.lower().strip(".").split(".")
    if len(parts) < 2:
        return None
    return ".".join(parts[-2:]) if len(parts[-1]) > 2 or len(parts) == 2 else ".".join(parts[-3:])


async def inspect_dns_security(scan_id: int, host: str) -> tuple[list[Finding], list[str]]:
    """Query live A/MX/NS/TXT(SPF/DMARC)/CAA records via DNS-over-HTTPS."""
    findings: list[Finding] = []
    notes: list[str] = []

    root_domain = _extract_root_domain(host)
    if not root_domain:
        return findings, notes

    async def query_dns(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
        resp = await client.get(
            "https://dns.google/resolve",
            params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        values: list[str] = []
        for ans in data.get("Answer", []):
            raw_val = str(ans.get("data", "")).strip()
            if len(raw_val) >= 2 and raw_val.startswith('"') and raw_val.endswith('"'):
                raw_val = raw_val[1:-1]
            values.append(raw_val)
        return values

    try:
        async with httpx.AsyncClient(timeout=3.5) as client:
            spf_records, dmarc_records, mx_records, ns_records, caa_records = await asyncio.gather(
                query_dns(client, root_domain, "TXT"),
                query_dns(client, f"_dmarc.{root_domain}", "TXT"),
                query_dns(client, root_domain, "MX"),
                query_dns(client, root_domain, "NS"),
                query_dns(client, root_domain, "CAA"),
            )
    except Exception:
        return findings, ["DNS reconnaissance lookup timed out"]

    spf_txt = [r for r in spf_records if r.lower().startswith("v=spf1")]
    if not spf_txt:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Missing SPF email authentication record",
                severity="low",
                cvss=3.1,
                description=f"No SPF TXT record ('v=spf1') was found for {root_domain}, increasing domain spoofing susceptibility.",
                recommendation="Publish an explicit SPF TXT record authorizing only legitimate mail senders with '-all' or '~all'.",
                owasp="A05:2021-Security Misconfiguration",
                mitre_attack="T1566: Phishing",
                cwe="CWE-346",
                evidence=f"DNS TXT query for {root_domain} returned no v=spf1 record",
                remediation_priority="P3 - Medium",
            )
        )
    else:
        notes.append(f"SPF verified ({root_domain}): {spf_txt[0][:90]}")

    dmarc_txt = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
    if not dmarc_txt:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Missing DMARC email protection policy",
                severity="low",
                cvss=3.5,
                description=f"No DMARC policy was published at _dmarc.{root_domain}, leaving receivers without spoofing enforcement.",
                recommendation="Add a _dmarc TXT record starting with 'v=DMARC1; p=quarantine;' (moving toward 'p=reject').",
                owasp="A05:2021-Security Misconfiguration",
                mitre_attack="T1566: Phishing",
                cwe="CWE-346",
                evidence=f"DNS TXT query for _dmarc.{root_domain} returned no v=DMARC1 record",
                remediation_priority="P3 - Medium",
            )
        )
    elif "p=none" in dmarc_txt[0].lower():
        findings.append(
            Finding(
                scan_id=scan_id,
                title="DMARC policy is in monitor-only mode (p=none)",
                severity="info",
                cvss=0.0,
                description=f"DMARC is configured on _dmarc.{root_domain} with p=none, which reports failures without blocking spoofed mail.",
                recommendation="Transition the DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject' after reviewing alignment reports.",
                owasp="A05:2021-Security Misconfiguration",
                mitre_attack="T1566: Phishing",
                cwe="CWE-346",
                evidence=f"_dmarc.{root_domain}: {dmarc_txt[0]}",
                remediation_priority="P4 - Low",
            )
        )
    else:
        notes.append(f"DMARC active (_dmarc.{root_domain}): {dmarc_txt[0][:90]}")

    findings.append(
        Finding(
            scan_id=scan_id,
            title="DNS infrastructure & authority records collected",
            severity="info",
            cvss=0.0,
            description=f"Live DNS authority, mail routing, and certificate-issuance records enumerated for {root_domain}.",
            recommendation="Verify NS, MX, and CAA records match approved cloud/DNS providers.",
            owasp=None,
            mitre_attack="T1590.002: Gather Victim Network Information: DNS",
            cwe=None,
            evidence=(
                f"NS: {', '.join(ns_records[:3]) or 'none'} | "
                f"MX: {', '.join(mx_records[:3]) or 'none'} | "
                f"CAA: {', '.join(caa_records[:2]) or 'none'} | "
                f"SPF: {spf_txt[0] if spf_txt else 'absent'}"
            ),
            remediation_priority="P4 - Low",
        )
    )

    return findings, notes


async def inspect_subdomains(scan_id: int, host: str) -> tuple[list[Finding], list[str]]:
    """Discover subdomains via Certificate Transparency logs (crt.sh) and verify live DNS."""
    findings: list[Finding] = []
    notes: list[str] = []
    root_domain = _extract_root_domain(host)
    if not root_domain:
        return findings, notes

    candidates: list[str] = []
    try:
        async with httpx.AsyncClient(timeout=4.5) as client:
            resp = await client.get(f"https://crt.sh/?q=%25.{root_domain}&output=json")
            if resp.status_code == 200 and resp.headers.get("content-type", "").startswith("application/json"):
                rows = resp.json()
                seen: set[str] = set()
                for row in rows[:200]:
                    for name in str(row.get("name_value", "")).splitlines():
                        cleaned = name.strip().lower().lstrip("*.")
                        if cleaned.endswith(f".{root_domain}") and cleaned != host.lower() and cleaned not in seen:
                            seen.add(cleaned)
                            candidates.append(cleaned)
                            if len(candidates) >= 12:
                                break
                    if len(candidates) >= 12:
                        break
    except Exception:
        return findings, ["Certificate Transparency subdomain lookup timed out"]

    if not candidates:
        return findings, notes

    resolved_pairs = await asyncio.gather(*(resolve_host(sub) for sub in candidates))
    live_subs = [f"{sub} ({ips[0]})" for sub, ips in zip(candidates, resolved_pairs) if ips]
    if live_subs:
        notes.append(f"CT logs revealed {len(live_subs)} live subdomain(s) under {root_domain}")
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Attack surface subdomain enumeration (Certificate Transparency)",
                severity="info",
                cvss=0.0,
                description=f"Certificate Transparency records exposed {len(live_subs)} active subdomain(s) under {root_domain}.",
                recommendation="Ensure staging, dev, or administrative subdomains are protected behind VPN/auth and decommissioned when unused.",
                owasp="A05:2021-Security Misconfiguration",
                mitre_attack="T1596.003: Digital Certificates",
                cwe="CWE-200",
                evidence=f"Live subdomains: {', '.join(live_subs[:8])}",
                remediation_priority="P4 - Low",
            )
        )
    return findings, notes


async def inspect_rdap_domain(scan_id: int, host: str) -> tuple[list[Finding], list[str]]:
    """Query live RDAP WHOIS metadata (registrar, domain expiry, DNSSEC)."""
    findings: list[Finding] = []
    notes: list[str] = []
    root_domain = _extract_root_domain(host)
    if not root_domain:
        return findings, notes

    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
            resp = await client.get(f"https://rdap.org/domain/{root_domain}")
            if resp.status_code != 200:
                return findings, notes
            data = resp.json()
    except Exception:
        return findings, notes

    registrar = "Unknown"
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            vcard = entity.get("vcardArray", [])
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for entry in vcard[1]:
                    if isinstance(entry, list) and len(entry) >= 4 and entry[0] == "fn":
                        registrar = str(entry[3])
                        break

    reg_date = "N/A"
    exp_date = "N/A"
    days_to_expiry: int | None = None
    for ev in data.get("events", []):
        action = ev.get("eventAction")
        dt_str = ev.get("eventDate", "")
        if action == "registration" and dt_str:
            reg_date = dt_str[:10]
        elif action == "expiration" and dt_str:
            exp_date = dt_str[:10]
            try:
                exp_dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
                days_to_expiry = (exp_dt - datetime.now(UTC)).days
            except ValueError:
                pass

    dnssec = "Signed" if data.get("secureDNS", {}).get("delegationSigned") else "Unsigned"
    notes.append(f"RDAP verified ({root_domain} | Registrar: {registrar} | Expires: {exp_date})")

    if days_to_expiry is not None and days_to_expiry <= 30:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Domain registration expiring within 30 days",
                severity="medium",
                cvss=5.3,
                description=f"Domain {root_domain} expires in {days_to_expiry} day(s) ({exp_date}), creating domain-hijacking or outage risk.",
                recommendation="Enable auto-renew and registrar lock immediately on the domain.",
                owasp="A05:2021-Security Misconfiguration",
                mitre_attack="T1584.001: Domains",
                cwe=None,
                evidence=f"Domain: {root_domain} | Registrar: {registrar} | Expires: {exp_date} ({days_to_expiry}d) | DNSSEC: {dnssec}",
                remediation_priority="P2 - High",
            )
        )
    else:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Domain registration & ownership intelligence (RDAP)",
                severity="info",
                cvss=0.0,
                description=f"Verified live registration metadata for {root_domain} via RDAP.",
                recommendation="Keep registrar lock enabled, monitor expiration dates, and enable DNSSEC where supported.",
                owasp=None,
                mitre_attack="T1590: Gather Victim Network Information",
                cwe=None,
                evidence=(
                    f"Domain: {root_domain} | Registrar: {registrar} | Registered: {reg_date} | "
                    f"Expires: {exp_date} ({days_to_expiry if days_to_expiry is not None else '?'}d) | DNSSEC: {dnssec}"
                ),
                remediation_priority="P4 - Low",
            )
        )

    return findings, notes


def inspect_html_body(scan_id: int, page_url: str, html_text: str) -> list[Finding]:
    """Audit live HTML source for mixed content, missing SRI, and leaked key patterns."""
    findings: list[Finding] = []
    is_https = page_url.startswith("https://")
    sample = html_text[:200_000]

    # 1. Mixed content on HTTPS page
    if is_https:
        mixed = re.findall(r"""(?:src|action)=["'](http://[^"'\s>]+)["']""", sample, re.IGNORECASE)
        if mixed:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Mixed active/passive HTTP content loaded on HTTPS page",
                    severity="medium",
                    cvss=5.3,
                    description="An HTTPS page references insecure http:// scripts, media, or form actions that can be tampered with in transit.",
                    recommendation="Update all embedded resource and form URLs to HTTPS or protocol-neutral relative paths.",
                    owasp="A02:2021-Cryptographic Failures",
                    mitre_attack="T1557: Adversary-in-the-Middle",
                    cwe="CWE-311",
                    evidence=f"Found {len(mixed)} http:// reference(s), e.g. {mixed[0]}",
                    remediation_priority="P2 - High",
                )
            )

    # 2. External third-party scripts missing Subresource Integrity (SRI)
    script_tags = re.findall(r"<script\b[^>]*>", sample, re.IGNORECASE)
    page_host = urlparse(page_url).hostname or ""
    no_sri_srcs: list[str] = []
    for tag in script_tags:
        src_match = re.search(r"""src=["'](https?://[^"']+)["']""", tag, re.IGNORECASE)
        if not src_match:
            continue
        script_url = src_match.group(1)
        script_host = urlparse(script_url).hostname or ""
        if script_host and script_host != page_host and "integrity=" not in tag.lower():
            no_sri_srcs.append(script_url)

    if no_sri_srcs:
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Third-party scripts loaded without Subresource Integrity (SRI)",
                severity="low",
                cvss=3.5,
                description="External JavaScript bundles are loaded without cryptographic integrity hashes, exposing the app if a CDN is compromised.",
                recommendation="Add SHA-384/SHA-512 'integrity' and 'crossorigin=\"anonymous\"' attributes to external script tags.",
                owasp="A08:2021-Software and Data Integrity Failures",
                mitre_attack="T1195: Supply Chain Compromise",
                cwe="CWE-353",
                evidence=f"Missing integrity= on: {', '.join(no_sri_srcs[:3])}",
                remediation_priority="P3 - Medium",
            )
        )

    # 3. Exposed private key / cloud secret markers in HTML response
    secret_patterns = [
        ("Private Key Material", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        ("AWS Access Key ID", r"\bAKIA[0-9A-Z]{16}\b"),
        ("Stripe Live Secret Key", r"\bsk_live_[0-9a-zA-Z]{16,}\b"),
    ]
    for label, pattern in secret_patterns:
        if re.search(pattern, sample):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title=f"Potential credential / key exposure in HTTP response ({label})",
                    severity="critical",
                    cvss=9.4,
                    description=f"Live response content matched a sensitive {label} signature.",
                    recommendation="Revoke/rotate the exposed key immediately and remove secrets from client-served templates.",
                    owasp="A02:2021-Cryptographic Failures",
                    mitre_attack="T1552.001: Credentials In Files",
                    cwe="CWE-798",
                    evidence=f"Matched {label} pattern in response from {page_url}",
                    remediation_priority="P1 - Critical",
                )
            )

    return findings


def _is_spa_html_fallback(resp: httpx.Response) -> bool:
    ctype = resp.headers.get("content-type", "").lower()
    snippet = resp.text[:400].lstrip().lower()
    return "text/html" in ctype or snippet.startswith("<!doctype html") or snippet.startswith("<html")


async def probe_sensitive_paths(
    client: httpx.AsyncClient,
    scan_id: int,
    base_url: str,
    deep: bool = False,
) -> tuple[list[Finding], list[str]]:
    """Probe standard exposed files/endpoints using strict signature checks (SPA-safe)."""
    findings: list[Finding] = []
    notes: list[str] = []

    probes: list[tuple[str, str, str, float, str, str, callable]] = [
        (
            "/.git/HEAD",
            "Exposed Git repository metadata (/.git/HEAD)",
            "critical",
            9.3,
            "A05:2021-Security Misconfiguration",
            "CWE-200",
            lambda r: r.status_code == 200 and not _is_spa_html_fallback(r) and r.text.lstrip().startswith("ref: refs/"),
        ),
        (
            "/.env",
            "Exposed environment configuration file (/.env)",
            "critical",
            9.8,
            "A05:2021-Security Misconfiguration",
            "CWE-200",
            lambda r: r.status_code == 200
            and not _is_spa_html_fallback(r)
            and bool(re.search(r"^(?:DB_|APP_|JWT_|SECRET|API_KEY|DATABASE_URL)=", r.text, re.MULTILINE)),
        ),
        (
            "/openapi.json",
            "Publicly accessible OpenAPI specification (/openapi.json)",
            "info",
            0.0,
            "A05:2021-Security Misconfiguration",
            "CWE-200",
            lambda r: r.status_code == 200 and "application/json" in r.headers.get("content-type", "").lower() and '"openapi"' in r.text[:500],
        ),
        (
            "/swagger.json",
            "Publicly accessible Swagger API schema (/swagger.json)",
            "info",
            0.0,
            "A05:2021-Security Misconfiguration",
            "CWE-200",
            lambda r: r.status_code == 200 and "application/json" in r.headers.get("content-type", "").lower() and '"swagger"' in r.text[:500],
        ),
    ]

    if deep:
        probes.extend(
            [
                (
                    "/actuator/env",
                    "Exposed Spring Boot Actuator environment endpoint",
                    "high",
                    7.5,
                    "A05:2021-Security Misconfiguration",
                    "CWE-200",
                    lambda r: r.status_code == 200 and '"propertySources"' in r.text[:800],
                ),
                (
                    "/phpinfo.php",
                    "Exposed PHP diagnostics page (/phpinfo.php)",
                    "medium",
                    5.3,
                    "A05:2021-Security Misconfiguration",
                    "CWE-200",
                    lambda r: r.status_code == 200 and "PHP Version" in r.text[:2000],
                ),
            ]
        )

    async def run_one(path: str):
        try:
            return path, await client.get(f"{base_url}{path}", follow_redirects=False)
        except Exception:
            return path, None

    results = await asyncio.gather(*(run_one(p[0]) for p in probes))
    for (path, title, severity, cvss, owasp, cwe, matcher), (_, resp) in zip(probes, results):
        if resp is not None and matcher(resp):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title=title,
                    severity=severity,
                    cvss=cvss,
                    description=f"Live probe to {base_url}{path} returned HTTP {resp.status_code} matching an exposed artifact signature.",
                    recommendation=f"Restrict external access to {path} in web server/reverse proxy rules or remove it from public docroots.",
                    owasp=owasp,
                    mitre_attack="T1592: Gather Victim Host Information",
                    cwe=cwe,
                    evidence=f"GET {base_url}{path} -> HTTP {resp.status_code} | Content-Type: {resp.headers.get('content-type', 'unknown')} | Snippet: {resp.text[:120].strip()}",
                    remediation_priority="P1 - Critical" if severity == "critical" else "P3 - Medium",
                )
            )

    # Check robots.txt & security.txt
    try:
        rob = await client.get(f"{base_url}/robots.txt", follow_redirects=True)
        if rob.status_code == 200 and not _is_spa_html_fallback(rob) and "disallow:" in rob.text.lower():
            disallowed = [ln.strip() for ln in rob.text.splitlines() if ln.lower().startswith("disallow:")][:4]
            notes.append(f"robots.txt parsed ({'; '.join(disallowed)})")
    except Exception:
        pass

    try:
        sec = await client.get(f"{base_url}/.well-known/security.txt", follow_redirects=True)
        if sec.status_code == 200 and "contact:" in sec.text.lower():
            notes.append("Found /.well-known/security.txt vulnerability disclosure policy")
    except Exception:
        pass

    return findings, notes


def _detect_stack_fingerprint(hdrs: dict[str, str]) -> list[str]:
    tech: list[str] = []
    if hdrs.get("server"):
        tech.append(f"Server={hdrs['server']}")
    if hdrs.get("x-powered-by"):
        tech.append(f"PoweredBy={hdrs['x-powered-by']}")
    if "cf-ray" in hdrs:
        tech.append("CDN/WAF=Cloudflare")
    if "x-vercel-id" in hdrs:
        tech.append("Platform=Vercel Edge")
    if "x-amz-cf-id" in hdrs:
        tech.append("CDN=AWS CloudFront")
    if "x-github-request-id" in hdrs:
        tech.append("Platform=GitHub Pages")
    return tech


async def inspect_http_surface(
    scan_id: int,
    parsed: ParsedTarget,
    open_ports: list[int],
    deep: bool = False,
) -> tuple[list[Finding], list[str]]:
    """Inspect HTTP->HTTPS redirects, header strength, CORS, cookies, HTML, and exposed paths."""
    findings: list[Finding] = []
    notes: list[str] = []
    headers_to_use = {"User-Agent": "AegisSec-Security-Assessment/1.0"}

    http_url = f"http://{parsed.host}"
    https_url = f"https://{parsed.host}"
    if parsed.explicit_port:
        if parsed.scheme == "http":
            http_url = f"http://{parsed.host}:{parsed.explicit_port}"
        elif parsed.scheme == "https":
            https_url = f"https://{parsed.host}:{parsed.explicit_port}"

    async with httpx.AsyncClient(timeout=5.5, headers=headers_to_use, verify=False) as client:
        if 80 in open_ports or parsed.scheme == "http":
            try:
                resp = await client.get(http_url, follow_redirects=False)
                location = resp.headers.get("location", "")
                if resp.status_code in {301, 302, 307, 308} and location.lower().startswith("https://"):
                    notes.append(f"HTTP redirects cleanly to HTTPS ({resp.status_code} -> {location})")
                else:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            title="Unencrypted HTTP serves content without HTTPS redirect",
                            severity="medium",
                            cvss=5.3,
                            description="Requests to plain HTTP (port 80) did not enforce a permanent redirect to HTTPS, allowing cleartext traffic.",
                            recommendation="Configure a 301/308 redirect from HTTP to HTTPS across all virtual hosts and enable HSTS.",
                            owasp="A02:2021-Cryptographic Failures",
                            mitre_attack="T1040: Network Sniffing",
                            cwe="CWE-319",
                            evidence=f"GET {http_url} returned HTTP {resp.status_code} (Location: {location or 'none'})",
                            remediation_priority="P2 - High",
                        )
                    )
            except Exception as exc:
                notes.append(f"HTTP redirect check skipped: {type(exc).__name__}")

        target_resp: httpx.Response | None = None
        probed_url = https_url if (443 in open_ports or parsed.scheme == "https" or 80 not in open_ports) else http_url
        for candidate_url in dict.fromkeys([probed_url, http_url]):
            try:
                target_resp = await client.get(
                    candidate_url,
                    follow_redirects=True,
                    headers={"Origin": "https://untrusted-audit.example"},
                )
                elapsed_ms = int(target_resp.elapsed.total_seconds() * 1000) if target_resp.elapsed else 0
                notes.append(f"HTTP audit completed on {target_resp.url} (HTTP {target_resp.status_code} in {elapsed_ms}ms)")
                break
            except Exception:
                continue

        if target_resp is None:
            return findings, notes

        hdrs = {k.lower(): v for k, v in target_resp.headers.items()}
        final_url = str(target_resp.url)
        final_is_https = final_url.startswith("https://")
        base_origin = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"

        # Live technology / platform fingerprint (info)
        stack_tags = _detect_stack_fingerprint(hdrs)
        title_match = re.search(r"<title[^>]*>(.*?)</title>", target_resp.text[:10_000], re.IGNORECASE | re.DOTALL)
        page_title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:80] if title_match else "N/A"
        findings.append(
            Finding(
                scan_id=scan_id,
                title="Web service & edge technology fingerprint",
                severity="info",
                cvss=0.0,
                description="Live HTTP response metadata and infrastructure headers captured from the target.",
                recommendation="Ensure edge headers do not expose unnecessary runtime or framework version strings.",
                owasp=None,
                mitre_attack="T1592: Gather Victim Host Information",
                cwe=None,
                evidence=f"URL: {final_url} | HTTP {target_resp.status_code} | Title: '{page_title}' | Stack: {', '.join(stack_tags) or 'Undisclosed'}",
                remediation_priority="P4 - Low",
            )
        )

        # CORS trust reflection check
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "").lower() == "true"
        if acao == "https://untrusted-audit.example" or (acao == "*" and acac):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Overly permissive CORS origin policy",
                    severity="high" if acac else "medium",
                    cvss=7.5 if acac else 5.3,
                    description="The web application reflects arbitrary Origin headers or pairs wildcard CORS with credentials.",
                    recommendation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                    owasp="A01:2021-Broken Access Control",
                    mitre_attack="T1185: Browser Session Hijacking",
                    cwe="CWE-942",
                    evidence=f"ACA-Origin: {acao} | ACA-Credentials: {hdrs.get('access-control-allow-credentials', 'absent')}",
                    remediation_priority="P1 - Critical" if acac else "P2 - High",
                )
            )

        # HSTS presence & max-age strength check
        hsts = hdrs.get("strict-transport-security", "")
        if final_is_https and not hsts:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Missing Strict-Transport-Security (HSTS) header",
                    severity="medium",
                    cvss=5.3,
                    description="The HTTPS response lacks an HSTS header, leaving users exposed to SSL stripping on initial requests.",
                    recommendation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack="T1557: Adversary-in-the-Middle",
                    cwe="CWE-319",
                    evidence=f"URL: {final_url} | Strict-Transport-Security header absent",
                    remediation_priority="P2 - High",
                )
            )
        elif final_is_https and hsts:
            age_match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
            if age_match and int(age_match.group(1)) < 15768000:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        title="Weak HSTS max-age duration (< 6 months)",
                        severity="low",
                        cvss=3.1,
                        description=f"Strict-Transport-Security max-age is {age_match.group(1)}s, below the recommended 1-year minimum (31536000s).",
                        recommendation="Increase HSTS max-age to at least 31536000 seconds and include includeSubDomains.",
                        owasp="A05:2021-Security Misconfiguration",
                        mitre_attack=None,
                        cwe="CWE-319",
                        evidence=f"Strict-Transport-Security: {hsts}",
                        remediation_priority="P3 - Medium",
                    )
                )

        # CSP presence & unsafe directive check
        csp = hdrs.get("content-security-policy", "")
        if not csp:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Missing Content-Security-Policy (CSP) header",
                    severity="medium",
                    cvss=5.4,
                    description="No Content-Security-Policy header is configured to constrain script, frame, and resource origins against XSS.",
                    recommendation="Define a restrictive Content-Security-Policy limiting script-src, object-src, and base-uri.",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack="T1059.007: JavaScript",
                    cwe="CWE-693",
                    evidence=f"URL: {final_url} | Content-Security-Policy header absent",
                    remediation_priority="P2 - High",
                )
            )
        elif "'unsafe-inline'" in csp.lower() or "'unsafe-eval'" in csp.lower():
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Permissive Content-Security-Policy directives detected",
                    severity="low",
                    cvss=3.7,
                    description="The CSP header permits 'unsafe-inline' or 'unsafe-eval', weakening XSS mitigation.",
                    recommendation="Replace 'unsafe-inline' / 'unsafe-eval' with cryptographic nonces or hashes.",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack="T1059.007: JavaScript",
                    cwe="CWE-693",
                    evidence=f"Content-Security-Policy: {csp[:220]}",
                    remediation_priority="P3 - Medium",
                )
            )

        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if "x-frame-options" not in hdrs and not has_frame_ancestors:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Missing Clickjacking protection header",
                    severity="low",
                    cvss=3.1,
                    description="Neither X-Frame-Options nor CSP frame-ancestors is set, allowing the site to be embedded in external iframes.",
                    recommendation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and include 'frame-ancestors' in your CSP.",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack="T1185: Browser Session Hijacking",
                    cwe="CWE-1021",
                    evidence=f"URL: {final_url} | X-Frame-Options and CSP frame-ancestors missing",
                    remediation_priority="P3 - Medium",
                )
            )

        if hdrs.get("x-content-type-options", "").lower() != "nosniff":
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Missing X-Content-Type-Options header",
                    severity="low",
                    cvss=3.1,
                    description="MIME-type sniffing protection ('nosniff') is not enforced on HTTP responses.",
                    recommendation="Set 'X-Content-Type-Options: nosniff' on all web responses.",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack=None,
                    cwe="CWE-16",
                    evidence=f"URL: {final_url} | X-Content-Type-Options: {hdrs.get('x-content-type-options', 'absent')}",
                    remediation_priority="P3 - Medium",
                )
            )

        if "referrer-policy" not in hdrs or "permissions-policy" not in hdrs:
            missing_hardening = [h for h in ("Referrer-Policy", "Permissions-Policy") if h.lower() not in hdrs]
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Missing browser privacy & feature policy headers",
                    severity="info",
                    cvss=0.0,
                    description="Recommended defense-in-depth browser headers are not explicitly set on the response.",
                    recommendation="Configure 'Referrer-Policy: strict-origin-when-cross-origin' and a restrictive 'Permissions-Policy'.",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack=None,
                    cwe="CWE-16",
                    evidence=f"URL: {final_url} | Missing: {', '.join(missing_hardening)}",
                    remediation_priority="P4 - Low",
                )
            )

        server_hdr = hdrs.get("server", "")
        powered_by = hdrs.get("x-powered-by", "")
        disclosures = []
        if server_hdr and re.search(r"\d+\.\d+", server_hdr):
            disclosures.append(f"Server: {server_hdr}")
        if powered_by:
            disclosures.append(f"X-Powered-By: {powered_by}")
        if disclosures:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Web server / framework version disclosure",
                    severity="low",
                    cvss=3.7,
                    description="HTTP response headers reveal exact web server or runtime version details useful for targeted exploits.",
                    recommendation="Strip X-Powered-By headers and configure Server tokens to omit version numbers (e.g., server_tokens off).",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack="T1592: Gather Victim Host Information",
                    cwe="CWE-200",
                    evidence=" | ".join(disclosures),
                    remediation_priority="P3 - Medium",
                )
            )

        set_cookies = target_resp.headers.get_list("set-cookie")
        weak_cookies: list[str] = []
        for cookie in set_cookies:
            lower = cookie.lower()
            cookie_name = cookie.split("=", 1)[0].strip()
            missing_flags = []
            if final_is_https and "secure" not in lower:
                missing_flags.append("Secure")
            if "httponly" not in lower:
                missing_flags.append("HttpOnly")
            if "samesite" not in lower:
                missing_flags.append("SameSite")
            if missing_flags:
                weak_cookies.append(f"{cookie_name} (missing {', '.join(missing_flags)})")

        if weak_cookies:
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="Cookies missing security attributes",
                    severity="medium",
                    cvss=5.0,
                    description="One or more HTTP cookies lack Secure, HttpOnly, or SameSite attributes, increasing session exposure.",
                    recommendation="Mark session cookies with Secure, HttpOnly, and SameSite=Lax/Strict attributes.",
                    owasp="A07:2021-Identification and Authentication Failures",
                    mitre_attack="T1539: Steal Web Session Cookie",
                    cwe="CWE-614",
                    evidence="; ".join(weak_cookies[:4]),
                    remediation_priority="P2 - High",
                )
            )

        # HTML body security inspection (mixed content, missing SRI, directory listing, leaked secret patterns)
        if re.search(r"<title>\s*Index of /", target_resp.text[:4000], re.IGNORECASE):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    title="HTTP directory listing enabled",
                    severity="medium",
                    cvss=5.3,
                    description="The web server exposes an automated directory index ('Index of /'), allowing file enumeration.",
                    recommendation="Disable directory indexing (Options -Indexes in Apache or autoindex off in Nginx).",
                    owasp="A05:2021-Security Misconfiguration",
                    mitre_attack="T1592: Gather Victim Host Information",
                    cwe="CWE-548",
                    evidence=f"URL: {final_url} returned 'Index of /' directory listing",
                    remediation_priority="P2 - High",
                )
            )
        findings.extend(inspect_html_body(scan_id, final_url, target_resp.text))

        # Exposed paths & endpoints probing (SPA-safe signatures)
        path_findings, path_notes = await probe_sensitive_paths(client, scan_id, base_origin, deep=deep)
        findings.extend(path_findings)
        notes.extend(path_notes)

        if deep:
            try:
                gql_resp = await client.post(
                    f"{base_origin}/graphql",
                    json={"query": "{__schema{types{name}}}"},
                )
                if (
                    gql_resp.status_code == 200
                    and "application/json" in gql_resp.headers.get("content-type", "").lower()
                    and '"__schema"' in gql_resp.text[:1000]
                ):
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            title="GraphQL introspection enabled publicly",
                            severity="medium",
                            cvss=5.3,
                            description="The /graphql endpoint allows unauthenticated schema introspection, revealing all types, queries, and mutations.",
                            recommendation="Disable GraphQL introspection in production environments.",
                            owasp="A05:2021-Security Misconfiguration",
                            mitre_attack="T1592: Gather Victim Host Information",
                            cwe="CWE-200",
                            evidence=f"POST {base_origin}/graphql returned HTTP 200 with __schema payload",
                            remediation_priority="P2 - High",
                        )
                    )
            except Exception:
                pass

            try:
                trace_resp = await client.request("TRACE", final_url)
                if trace_resp.status_code == 200:
                    findings.append(
                        Finding(
                            scan_id=scan_id,
                            title="HTTP TRACE method enabled",
                            severity="medium",
                            cvss=5.3,
                            description="The web server responds 200 OK to HTTP TRACE requests, risking Cross-Site Tracing (XST) exposure.",
                            recommendation="Disable TRACE/TRACK HTTP methods in the reverse proxy or web server configuration.",
                            owasp="A05:2021-Security Misconfiguration",
                            mitre_attack="T1185: Browser Session Hijacking",
                            cwe="CWE-693",
                            evidence=f"TRACE {final_url} returned HTTP {trace_resp.status_code}",
                            remediation_priority="P2 - High",
                        )
                    )
            except Exception:
                pass

    return findings, notes


def extract_software_versions(samples: list[str]) -> list[tuple[str, str]]:
    """Extract (product, version) pairs from captured service banners or HTTP headers."""
    patterns = [
        ("OpenSSH", r"OpenSSH[_/\s-]+(\d+\.\d+(?:p\d+)?)"),
        ("Apache HTTP Server", r"Apache(?:/|\s+)(\d+\.\d+\.\d+)"),
        ("nginx", r"nginx(?:/|\s+)(\d+\.\d+\.\d+)"),
        ("PHP", r"PHP(?:/|\s+)(\d+\.\d+\.\d+)"),
        ("MySQL", r"MySQL(?:/|\s+)(\d+\.\d+\.\d+)"),
    ]
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for text in samples:
        if not text:
            continue
        for product, pat in patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                pair = (product, m.group(1))
                if pair not in seen:
                    seen.add(pair)
                    found.append(pair)
    return found[:3]


async def lookup_banner_cves(scan_id: int, versions: list[tuple[str, str]]) -> tuple[list[Finding], list[str]]:
    """Query NIST NVD API v2 for known CVEs matching disclosed software versions."""
    findings: list[Finding] = []
    notes: list[str] = []
    if not versions:
        return findings, notes

    async with httpx.AsyncClient(timeout=3.5) as client:
        for product, version in versions:
            try:
                resp = await client.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"keywordSearch": f"{product} {version}", "resultsPerPage": 3},
                )
                if resp.status_code != 200:
                    continue
                vulns = resp.json().get("vulnerabilities", [])
                if not vulns:
                    notes.append(f"NVD CVE check: no advisories returned for {product} {version}")
                    continue

                cve_summaries: list[str] = []
                max_cvss = 0.0
                for item in vulns[:3]:
                    cve = item.get("cve", {})
                    cve_id = cve.get("id", "CVE-UNKNOWN")
                    metrics = cve.get("metrics", {})
                    score = 0.0
                    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        metric_list = metrics.get(key) or []
                        if metric_list:
                            score = float(metric_list[0].get("cvssData", {}).get("baseScore", 0.0))
                            break
                    max_cvss = max(max_cvss, score)
                    cve_summaries.append(f"{cve_id} (CVSS {score:.1f})")

                severity = (
                    "critical"
                    if max_cvss >= 9.0
                    else "high"
                    if max_cvss >= 7.0
                    else "medium"
                    if max_cvss >= 4.0
                    else "low"
                )
                notes.append(f"Matched {len(cve_summaries)} CVE(s) for {product} {version}: {', '.join(cve_summaries)}")
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        title=f"Known CVE advisories matched for {product} {version}",
                        severity=severity,
                        cvss=max_cvss or 5.0,
                        description=f"Captured banner/header version '{product} {version}' matched {len(cve_summaries)} CVE advisory record(s) in NIST NVD.",
                        recommendation=f"Upgrade {product} to a patched release and suppress detailed version banners on public endpoints.",
                        owasp="A06:2021-Vulnerable and Outdated Components",
                        mitre_attack="T1190: Exploit Public-Facing Application",
                        cwe="CWE-1104",
                        evidence=f"Detected: {product} {version} | NVD Matches: {', '.join(cve_summaries)}",
                        remediation_priority="P1 - Critical" if severity in {"critical", "high"} else "P2 - High",
                    )
                )
            except Exception:
                notes.append(f"NVD CVE lookup skipped for {product} {version} (timeout/rate-limit)")
    return findings, notes


def calculate_risk_score(findings: list[Finding]) -> int:
    """Calculate a dynamic 0-100 risk score weighted by CVSS and severity counts."""
    non_info = [f for f in findings if f.severity != "info"]
    if not non_info:
        return 5 if findings else 0

    severity_weights = {"critical": 18.0, "high": 11.0, "medium": 5.5, "low": 2.0}
    max_cvss = max(f.cvss for f in non_info)
    weighted_sum = sum(severity_weights.get(f.severity, 1.0) for f in non_info)
    raw_score = (max_cvss * 5.0) + min(50.0, weighted_sum)
    return max(10, min(100, round(raw_score)))


class ScanEngine:
    async def run(self, scan_id: int, db: Session, profile: str = "standard") -> None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.warning("Scan %s no longer exists", scan_id)
            return

        target = db.get(Target, scan.target_id)
        if not target:
            return

        parsed = parse_target(target.value)
        allow_private = settings.environment != "production"

        def update_progress(progress: int, step: str, level: str = "INFO") -> bool:
            db.refresh(scan)
            if scan.status == ScanStatus.cancelled.value:
                return False
            scan.progress = progress
            scan.current_step = step
            scan.updated_at = datetime.now(UTC)
            db.add(ScanLog(scan_id=scan.id, level=level, message=step))
            db.commit()
            return True

        try:
            scan.status = ScanStatus.running.value
            scan.current_step = f"Initializing {profile} assessment profile"
            db.commit()

            if not update_progress(10, f"Resolving target {parsed.host} (profile: {profile})"):
                return

            resolved_ips = await resolve_host(parsed.host)
            if not resolved_ips:
                update_progress(15, f"DNS resolution failed for {parsed.host}", level="ERROR")
                scan.status = ScanStatus.failed.value
                scan.current_step = f"Unresolvable target: {parsed.host}"
                scan.updated_at = datetime.now(UTC)
                db.commit()
                return

            for ip_addr in resolved_ips:
                rejection = is_restricted_ip(ip_addr, allow_private=allow_private)
                if rejection:
                    update_progress(15, rejection, level="ERROR")
                    scan.status = ScanStatus.failed.value
                    scan.current_step = "Blocked by SSRF policy"
                    scan.updated_at = datetime.now(UTC)
                    db.commit()
                    return

            if not update_progress(20, f"Resolved {parsed.host} -> {', '.join(resolved_ips[:3])}"):
                return

            ports_to_scan = get_ports_for_profile(profile, parsed)
            if not update_progress(25, f"Scanning {len(ports_to_scan)} TCP ports concurrently on {parsed.host}"):
                return

            semaphore = asyncio.Semaphore(20)

            async def _bounded_probe(p: int) -> tuple[int, bool, str | None]:
                async with semaphore:
                    return await probe_port(parsed.host, p)

            probe_results = await asyncio.gather(*(_bounded_probe(p) for p in ports_to_scan))
            open_ports: list[int] = []
            banners: dict[int, str] = {}
            for port, is_open, banner in probe_results:
                if is_open:
                    open_ports.append(port)
                    if banner:
                        banners[port] = banner

            open_summary = ", ".join(f"{p}/{ports_to_scan.get(p, 'TCP')}" for p in sorted(open_ports)) or "none"
            if not update_progress(45, f"Open TCP ports detected: {open_summary}"):
                return

            findings: list[Finding] = self._build_port_findings(scan.id, open_ports, banners, ports_to_scan)

            tls_port = (
                parsed.explicit_port
                if parsed.scheme == "https" and parsed.explicit_port
                else (443 if 443 in open_ports or not parsed.is_ip else (8443 if 8443 in open_ports else None))
            )
            if tls_port:
                if not update_progress(55, f"Inspecting TLS certificate & cipher suites on port {tls_port}"):
                    return
                tls_info = await asyncio.to_thread(_inspect_tls_sync, parsed.host, tls_port)
                if tls_info.get("reachable"):
                    tls_findings = build_tls_findings(scan.id, parsed.host, tls_port, tls_info)
                    findings.extend(tls_findings)
                    ver = tls_info.get("tls_version") or "TLS"
                    days = tls_info.get("days_remaining")
                    expiry_note = f", expires in {days}d" if days is not None else ""
                    if not update_progress(65, f"TLS check finished ({ver}{expiry_note})"):
                        return

            web_ports_present = any(p in open_ports for p in (80, 443, 8080, 8443)) or parsed.scheme in {"http", "https"}
            http_findings: list[Finding] = []
            if web_ports_present:
                if not update_progress(72, f"Auditing HTTP headers, HTML security & exposed paths on {parsed.host}"):
                    return
                http_findings, http_notes = await inspect_http_surface(
                    scan.id, parsed, open_ports, deep=(profile == "deep")
                )
                findings.extend(http_findings)
                for note in http_notes:
                    if not update_progress(82, note):
                        return

            version_samples = list(banners.values()) + [
                f.evidence or "" for f in http_findings if "version disclosure" in f.title.lower()
            ]
            detected_versions = extract_software_versions(version_samples)
            if detected_versions:
                if not update_progress(85, f"Checking NIST NVD advisories for {', '.join(f'{p} {v}' for p, v in detected_versions)}"):
                    return
                cve_findings, cve_notes = await lookup_banner_cves(scan.id, detected_versions)
                findings.extend(cve_findings)
                for note in cve_notes:
                    if not update_progress(87, note):
                        return

            if profile in {"standard", "deep"} and not parsed.is_ip:
                if not update_progress(88, f"Enumerating DNS, RDAP & Certificate Transparency surface for {parsed.host}"):
                    return
                (dns_findings, dns_notes), (rdap_findings, rdap_notes), (sub_findings, sub_notes) = await asyncio.gather(
                    inspect_dns_security(scan.id, parsed.host),
                    inspect_rdap_domain(scan.id, parsed.host),
                    inspect_subdomains(scan.id, parsed.host) if profile == "deep" else asyncio.sleep(0, result=([], [])),
                )
                findings.extend(dns_findings + rdap_findings + sub_findings)
                for note in dns_notes + rdap_notes + sub_notes:
                    if not update_progress(92, note):
                        return

            if not findings:
                findings.append(
                    Finding(
                        scan_id=scan.id,
                        title="No exposed services or web vulnerabilities detected",
                        severity="info",
                        cvss=0.0,
                        description="No open common ports or reachable HTTP/TLS endpoints responded during this assessment.",
                        recommendation="Verify firewall rules and confirm the target allows authorized scanner traffic if deeper coverage is required.",
                        owasp=None,
                        mitre_attack=None,
                        cwe=None,
                        evidence=f"Probed {len(ports_to_scan)} TCP ports on {parsed.host} ({', '.join(resolved_ips[:2])}).",
                        remediation_priority="P4 - Low",
                    )
                )

            if not update_progress(96, f"Calculating dynamic CVSS risk score across {len(findings)} finding(s)"):
                return

            db.add_all(findings)
            scan.risk_score = calculate_risk_score(findings)
            scan.status = ScanStatus.completed.value
            scan.current_step = "Completed"
            scan.progress = 100
            scan.completed_at = datetime.now(UTC)
            scan.updated_at = datetime.now(UTC)
            db.add(ScanLog(scan_id=scan.id, level="INFO", message=f"Assessment completed with Risk Score {scan.risk_score}/100"))
            db.commit()

        except Exception:
            logger.exception("Scan %s failed", scan_id)
            scan.status = ScanStatus.failed.value
            scan.current_step = "Failed"
            scan.updated_at = datetime.now(UTC)
            db.add(ScanLog(scan_id=scan.id, level="ERROR", message="Unexpected error during assessment execution"))
            db.commit()

    def _build_port_findings(
        self,
        scan_id: int,
        open_ports: list[int],
        banners: dict[int, str],
        port_names: dict[int, str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for port in sorted(open_ports):
            spec = PORT_RISK_SPECS.get(port)
            if not spec:
                continue
            banner = banners.get(port)
            banner_note = f" | Banner: {banner}" if banner else ""
            finding = Finding(
                scan_id=scan_id,
                title=spec.title,
                severity=spec.severity,
                cvss=spec.cvss,
                description=spec.description,
                recommendation=spec.recommendation,
                owasp=spec.owasp,
                mitre_attack=spec.mitre_attack,
                cwe=spec.cwe,
                evidence=f"TCP port {port} ({port_names.get(port, 'Service')}) accepted connection{banner_note}",
                remediation_priority=spec.remediation_priority,
            )
            findings.append(finding)

            # Escalate verified unauthenticated service probes into dedicated critical findings
            if port == 21 and banner and "ANONYMOUS_LOGIN_ALLOWED" in banner:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        title="Anonymous FTP login permitted",
                        severity="critical",
                        cvss=9.1,
                        description="The FTP server accepted anonymous authentication (USER anonymous -> 230 Login successful).",
                        recommendation="Disable anonymous FTP access in the FTP daemon configuration immediately.",
                        owasp="A01:2021-Broken Access Control",
                        mitre_attack="T1078: Valid Accounts",
                        cwe="CWE-287",
                        evidence=f"Port 21 active probe: {banner}",
                        remediation_priority="P1 - Critical",
                    )
                )
            elif port == 6379 and banner and "UNAUTH_PONG" in banner:
                findings.append(
                    Finding(
                        scan_id=scan_id,
                        title="Unauthenticated Redis command execution verified (+PONG)",
                        severity="critical",
                        cvss=9.8,
                        description="Redis responded +PONG to an unauthenticated PING command, exposing full read/write memory access.",
                        recommendation="Configure Redis requirepass/ACLs and bind only to localhost or private networks.",
                        owasp="A01:2021-Broken Access Control",
                        mitre_attack="T1190: Exploit Public-Facing Application",
                        cwe="CWE-306",
                        evidence=f"Port 6379 active probe: {banner}",
                        remediation_priority="P1 - Critical",
                    )
                )
        return findings


scan_engine = ScanEngine()
