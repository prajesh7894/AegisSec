from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.security import hash_password
from app.models.finding import Finding
from app.models.finding_triage import FindingTriage
from app.models.scan import Scan, ScanLog, ScanStatus
from app.models.target import Target
from app.models.user import User, UserRole

DEMO_EMAIL = "demo@aegissec.com"
DEMO_PASSWORD = "DemoPass123!"
DEMO_FULL_NAME = "Demo Security Lead"


def _get_or_create_target(db: Session, owner_id: int, value: str, target_type: str) -> tuple[Target, bool]:
    existing = db.scalar(select(Target).where(Target.owner_id == owner_id, Target.value == value))
    if existing:
        return existing, False
    target = Target(owner_id=owner_id, value=value, target_type=target_type)
    db.add(target)
    db.flush()
    return target, True


def seed_sample_data_for_user(db: Session, user: User) -> dict[str, int]:
    """Populate realistic baseline targets, multi-day scans, findings, and logs if user has 0 scans."""
    existing_scans = db.scalar(select(func.count(Scan.id)).where(Scan.owner_id == user.id)) or 0
    if existing_scans > 0:
        return {"targets_created": 0, "scans_created": 0, "findings_created": 0}

    now = datetime.now(UTC)
    target_specs = [
        ("https://aegis-sec-ten.vercel.app", "url"),
        ("https://aegissec-backend.onrender.com", "url"),
        ("example.com", "domain"),
        ("scanme.nmap.org", "domain"),
    ]

    targets: dict[str, Target] = {}
    targets_created = 0
    for val, ttype in target_specs:
        tgt, created = _get_or_create_target(db, user.id, val, ttype)
        targets[val] = tgt
        if created:
            targets_created += 1

    scan_blueprints = [
        {
            "target": "https://aegis-sec-ten.vercel.app",
            "name": "Edge Frontend Baseline Audit",
            "days_ago": 6,
            "risk_score": 44,
            "findings": [
                {
                    "title": "Missing Content-Security-Policy (CSP) Header",
                    "severity": "medium",
                    "cvss": 5.3,
                    "owasp": "A05:2021 Security Misconfiguration",
                    "mitre_attack": "T1189 Drive-by Compromise",
                    "cwe": "CWE-693",
                    "remediation_priority": "Immediate (P1)",
                    "triage_status": "resolved",
                    "triage_note": "Configured strict CSP directives in vercel.json.",
                    "evidence": "GET https://aegis-sec-ten.vercel.app -> HTTP 200 OK (Content-Security-Policy header absent)",
                    "description": "Response headers omit a Content-Security-Policy directive, widening XSS blast radius.",
                    "recommendation": "Add a strict Content-Security-Policy header in vercel.json with script-src 'self' and object-src 'none'.",
                },
                {
                    "title": "Permissive Permissions-Policy Header",
                    "severity": "low",
                    "cvss": 3.1,
                    "owasp": "A05:2021 Security Misconfiguration",
                    "mitre_attack": "T1113 Screen Capture",
                    "cwe": "CWE-16",
                    "remediation_priority": "Scheduled (P2)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "Permissions-Policy header not present on root document.",
                    "description": "Browser hardware features (camera, microphone, geolocation) are not explicitly restricted.",
                    "recommendation": "Set Permissions-Policy: camera=(), microphone=(), geolocation=() at the edge.",
                },
            ],
            "logs": [
                ("INFO", "Initialized baseline HTTP/TLS inspection for https://aegis-sec-ten.vercel.app"),
                ("INFO", "TLS 1.3 negotiated cleanly with ALPN h2; certificate valid for 84 days"),
                ("WARN", "Detected missing Content-Security-Policy response header on /"),
                ("INFO", "Baseline audit complete: 2 findings recorded"),
            ],
        },
        {
            "target": "scanme.nmap.org",
            "name": "Public Authorized Perimeter Probe",
            "days_ago": 5,
            "risk_score": 68,
            "findings": [
                {
                    "title": "Public SSH Service Reachable (22/TCP)",
                    "severity": "medium",
                    "cvss": 5.3,
                    "owasp": "A01:2021 Broken Access Control",
                    "mitre_attack": "T1133 External Remote Services",
                    "cwe": "CWE-284",
                    "remediation_priority": "Immediate (P1)",
                    "triage_status": "in_progress",
                    "triage_note": "Restricting TCP/22 ingress to bastion allowlist CIDRs.",
                    "evidence": "TCP connect 22/open -> Banner response: SSH-2.0-OpenSSH_6.6.1p1 Ubuntu",
                    "description": "Remote administrative SSH port 22 is reachable from public internet interfaces.",
                    "recommendation": "Upgrade OpenSSH to a current supported release and restrict TCP/22 access via bastion or VPN.",
                },
                {
                    "title": "Legacy OpenSSH Version Banner Exposed (CVE-2023-38408)",
                    "severity": "high",
                    "cvss": 7.8,
                    "owasp": "A06:2021 Vulnerable and Outdated Components",
                    "mitre_attack": "T1190 Exploit Public-Facing Application",
                    "cwe": "CWE-1395",
                    "remediation_priority": "Immediate (P1)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "TCP 22/open banner: SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13",
                    "description": "Public SSH daemon advertises a legacy OpenSSH banner.",
                    "recommendation": "Apply OS security updates and disable unused agent forwarding directives.",
                },
                {
                    "title": "Unencrypted HTTP Port 80 Open Without Automatic HSTS",
                    "severity": "medium",
                    "cvss": 5.3,
                    "owasp": "A02:2021 Cryptographic Failures",
                    "mitre_attack": "T1557 Adversary-in-the-Middle",
                    "cwe": "CWE-319",
                    "remediation_priority": "Scheduled (P2)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "GET http://scanme.nmap.org -> HTTP 200 OK (no Strict-Transport-Security redirect)",
                    "description": "Service responds over cleartext HTTP on TCP/80 without enforcing HTTPS.",
                    "recommendation": "Configure permanent HTTP->HTTPS redirects and enable Strict-Transport-Security.",
                },
            ],
            "logs": [
                ("INFO", "Starting Deep profile (36 TCP ports + HTTP path discovery) on scanme.nmap.org"),
                ("WARN", "Port 22 (SSH) responded on external interface"),
                ("WARN", "Port 80 (HTTP) responded without HTTPS enforcement"),
                ("INFO", "Assessment complete: Risk Score 68/100"),
            ],
        },
        {
            "target": "example.com",
            "name": "Edge Domain Perimeter Baseline",
            "days_ago": 3,
            "risk_score": 42,
            "findings": [
                {
                    "title": "Missing Content-Security-Policy Response Header",
                    "severity": "medium",
                    "cvss": 5.3,
                    "owasp": "A05:2021 Security Misconfiguration",
                    "mitre_attack": "T1189 Drive-by Compromise",
                    "cwe": "CWE-693",
                    "remediation_priority": "Immediate (P1)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "GET https://example.com -> Content-Security-Policy header absent",
                    "description": "Edge HTTP response does not include a strict Content-Security-Policy header.",
                    "recommendation": "Define default-src 'self'; object-src 'none'; frame-ancestors 'none' in edge config.",
                },
                {
                    "title": "Missing DMARC Enforcement Policy (p=reject)",
                    "severity": "medium",
                    "cvss": 4.8,
                    "owasp": "A05:2021 Security Misconfiguration",
                    "mitre_attack": "T1566 Phishing",
                    "cwe": "CWE-290",
                    "remediation_priority": "Scheduled (P2)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "_dmarc.example.com TXT -> v=DMARC1; p=none",
                    "description": "Domain email spoofing protection is in monitor-only mode.",
                    "recommendation": "Transition DMARC TXT policy from p=none to p=quarantine and then p=reject.",
                },
                {
                    "title": "Missing Referrer-Policy Header",
                    "severity": "low",
                    "cvss": 3.1,
                    "owasp": "A05:2021 Security Misconfiguration",
                    "mitre_attack": "T1592 Gather Victim Host Information",
                    "cwe": "CWE-200",
                    "remediation_priority": "Backlog (P3)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "HTTP response omits Referrer-Policy header.",
                    "description": "Outbound navigations may leak full path context without an explicit Referrer-Policy.",
                    "recommendation": "Set Referrer-Policy: strict-origin-when-cross-origin on edge responses.",
                },
            ],
            "logs": [
                ("INFO", "Resolving A/AAAA/MX/TXT records for example.com"),
                ("INFO", "TLS 1.3 handshake verified cleanly on TCP/443"),
                ("WARN", "Detected missing CSP and Referrer-Policy headers"),
                ("INFO", "Assessment complete: 3 findings logged"),
            ],
        },
        {
            "target": "https://aegissec-backend.onrender.com",
            "name": "FastAPI Cloud Engine Posture Scan",
            "days_ago": 2,
            "risk_score": 26,
            "findings": [
                {
                    "title": "Public OpenAPI Documentation Accessible (/docs)",
                    "severity": "low",
                    "cvss": 3.7,
                    "owasp": "A05:2021 Security Misconfiguration",
                    "mitre_attack": "T1592 Gather Victim Host Information",
                    "cwe": "CWE-200",
                    "remediation_priority": "Backlog (P3)",
                    "triage_status": "accepted_risk",
                    "triage_note": "Intentionally public for portfolio reviewer API inspection.",
                    "evidence": "GET https://aegissec-backend.onrender.com/openapi.json -> HTTP 200 OK",
                    "description": "Interactive Swagger UI and OpenAPI JSON schema are publicly readable.",
                    "recommendation": "Set docs_url=None and openapi_url=None in production if schema exposure is undesired.",
                },
                {
                    "title": "EdgeTLS 1.3 & HSTS Verification Passed",
                    "severity": "info",
                    "cvss": 0.0,
                    "owasp": "A02:2021 Cryptographic Failures",
                    "mitre_attack": "T1040 Network Sniffing",
                    "cwe": "CWE-326",
                    "remediation_priority": "Informational",
                    "triage_status": "resolved",
                    "triage_note": "Verified valid TLS 1.3 termination.",
                    "evidence": "TLSv1.3 cipher TLS_AES_256_GCM_SHA384 negotiated with valid SAN.",
                    "description": "Transport layer encryption enforces modern AEAD suites without legacy TLS 1.0/1.1.",
                    "recommendation": "Continue automated certificate renewal monitoring.",
                },
            ],
            "logs": [
                ("INFO", "Executing Standard probe against https://aegissec-backend.onrender.com"),
                ("INFO", "Health endpoint responded HTTP 200; security headers verified"),
                ("INFO", "OpenAPI surface enumerated cleanly; zero critical exposures"),
            ],
        },
        {
            "target": "https://aegis-sec-ten.vercel.app",
            "name": "Post-Hardening Edge Re-Scan",
            "days_ago": 1,
            "risk_score": 18,
            "findings": [
                {
                    "title": "SRI Integrity Attributes Recommended for External Assets",
                    "severity": "low",
                    "cvss": 2.6,
                    "owasp": "A08:2021 Software and Data Integrity Failures",
                    "mitre_attack": "T1195 Supply Chain Compromise",
                    "cwe": "CWE-353",
                    "remediation_priority": "Backlog (P3)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "External Google Fonts stylesheet loaded without subresource integrity hash.",
                    "description": "Third-party stylesheet requests rely solely on origin TLS without SRI pinning.",
                    "recommendation": "Self-host WOFF2 font subsets or retain strict CSP style-src allowlist.",
                },
                {
                    "title": "HTTP Strict-Transport-Security & COOP Verified",
                    "severity": "info",
                    "cvss": 0.0,
                    "owasp": "A02:2021 Cryptographic Failures",
                    "mitre_attack": "T1557 Adversary-in-the-Middle",
                    "cwe": "CWE-319",
                    "remediation_priority": "Informational",
                    "triage_status": "resolved",
                    "triage_note": "Confirmed HSTS max-age=63072000 and Cross-Origin-Opener-Policy active.",
                    "evidence": "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
                    "description": "All required transport and origin isolation headers are present.",
                    "recommendation": "Maintain current Vercel edge header configuration in vercel.json.",
                },
            ],
            "logs": [
                ("INFO", "Re-scanning https://aegis-sec-ten.vercel.app after edge hardening"),
                ("INFO", "CSP, HSTS, X-Frame-Options, and X-Content-Type-Options all validated"),
                ("INFO", "Risk score improved from 44/100 to 18/100 (-26 delta)"),
            ],
        },
        {
            "target": "example.com",
            "name": "Continuous TLS & Header Verification",
            "days_ago": 0,
            "risk_score": 28,
            "findings": [
                {
                    "title": "Missing Permissions-Policy Header",
                    "severity": "low",
                    "cvss": 3.1,
                    "owasp": "A05:2021 Security Misconfiguration",
                    "mitre_attack": "T1113 Screen Capture",
                    "cwe": "CWE-16",
                    "remediation_priority": "Scheduled (P2)",
                    "triage_status": "open",
                    "triage_note": None,
                    "evidence": "GET https://example.com -> Permissions-Policy header not returned.",
                    "description": "Browser feature permissions are not explicitly restricted via Permissions-Policy.",
                    "recommendation": "Set Permissions-Policy: camera=(), microphone=(), geolocation=() at the edge.",
                },
            ],
            "logs": [
                ("INFO", "Running automated Quick posture verification on example.com"),
                ("INFO", "TLS 1.3 handshake verified (0 vulnerabilities on port 443)"),
                ("WARN", "Permissions-Policy header absent on root response"),
                ("INFO", "Verification complete: Risk Score 28/100"),
            ],
        },
    ]

    scans_created = 0
    findings_created = 0

    for bp in scan_blueprints:
        created_at = now - timedelta(days=int(bp["days_ago"]), hours=2 if bp["days_ago"] > 0 else 1)
        scan = Scan(
            owner_id=user.id,
            target_id=targets[str(bp["target"])].id,
            name=str(bp["name"]),
            status=ScanStatus.completed.value,
            progress=100,
            current_step="Assessment complete",
            risk_score=int(bp["risk_score"]),
            created_at=created_at,
            updated_at=created_at + timedelta(seconds=24),
            completed_at=created_at + timedelta(seconds=24),
        )
        db.add(scan)
        db.flush()
        scans_created += 1

        for f_spec in bp["findings"]:
            triage_entry = (
                FindingTriage(
                    status=f_spec["triage_status"],
                    note=f_spec["triage_note"],
                    updated_by_id=user.id,
                    updated_at=created_at + timedelta(seconds=15),
                )
                if f_spec["triage_status"] != "open" or f_spec["triage_note"]
                else None
            )
            db.add(
                Finding(
                    scan_id=scan.id,
                    title=f_spec["title"],
                    severity=f_spec["severity"],
                    cvss=f_spec["cvss"],
                    owasp=f_spec["owasp"],
                    mitre_attack=f_spec["mitre_attack"],
                    cwe=f_spec["cwe"],
                    evidence=f_spec["evidence"],
                    remediation_priority=f_spec["remediation_priority"],
                    description=f_spec["description"],
                    recommendation=f_spec["recommendation"],
                    triage=triage_entry,
                    created_at=created_at + timedelta(seconds=12),
                )
            )
            findings_created += 1

        for offset, (lvl, msg) in enumerate(bp["logs"], start=1):
            db.add(
                ScanLog(
                    scan_id=scan.id,
                    level=lvl,
                    message=msg,
                    created_at=created_at + timedelta(seconds=offset * 4),
                )
            )

    db.commit()
    return {
        "targets_created": targets_created,
        "scans_created": scans_created,
        "findings_created": findings_created,
    }


def _migrate_unresolvable_demo_targets(db: Session) -> None:
    """Replace legacy unresolvable sample domains with real resolvable public targets."""
    replacements = {
        "portal.nexusbank-staging.dev": "scanme.nmap.org",
        "api.cloudvault-demo.io": "example.com",
    }
    changed = False
    for old_val, new_val in replacements.items():
        legacy_targets = db.scalars(select(Target).where(Target.value == old_val)).all()
        for legacy_target in legacy_targets:
            existing_new = db.scalar(
                select(Target).where(Target.owner_id == legacy_target.owner_id, Target.value == new_val)
            )
            if existing_new:
                for scan in db.scalars(select(Scan).where(Scan.target_id == legacy_target.id)).all():
                    if scan.status == ScanStatus.failed.value and old_val in (scan.current_step or ""):
                        db.delete(scan)
                    else:
                        scan.target_id = existing_new.id
                db.flush()
                db.delete(legacy_target)
            else:
                legacy_target.value = new_val
                for scan in db.scalars(select(Scan).where(Scan.target_id == legacy_target.id)).all():
                    if scan.status == ScanStatus.failed.value and old_val in (scan.current_step or ""):
                        db.delete(scan)
            changed = True
    if changed:
        db.commit()


def seed_demo_workspace_if_needed(session_factory: sessionmaker) -> None:
    """Ensure the public demo operator account and sample security workspace exist on startup."""
    with session_factory() as db:
        _migrate_unresolvable_demo_targets(db)
        user = db.scalar(select(User).where(User.email == DEMO_EMAIL))
        if user is None:
            user = User(
                email=DEMO_EMAIL,
                full_name=DEMO_FULL_NAME,
                password_hash=hash_password(DEMO_PASSWORD),
                role=UserRole.admin.value,
                is_active=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
        seed_sample_data_for_user(db, user)
