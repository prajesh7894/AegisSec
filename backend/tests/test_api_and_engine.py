import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.websockets import WebSocketDisconnect

from app.db.session import Base, get_db
from app.main import create_app
from app.models.finding import Finding
from app.models.scan import Scan, ScanStatus
from app.models.target import Target
from app.models.user import User
from app.services.pdf_service import generate_pdf_report
from app.services.report_service import build_html_report
import httpx
from unittest.mock import AsyncMock, patch
from app.services.scan_engine import (
    ScanEngine,
    build_tls_findings,
    calculate_risk_score,
    extract_software_versions,
    get_ports_for_profile,
    inspect_html_body,
    lookup_banner_cves,
    parse_target,
    probe_sensitive_paths,
)
from app.services.target_validation import is_restricted_ip


def test_parse_target_extracts_components() -> None:
    url_target = parse_target("https://app.example.com:8443/login")
    assert url_target.host == "app.example.com"
    assert url_target.scheme == "https"
    assert url_target.explicit_port == 8443
    assert url_target.is_ip is False

    ip_target = parse_target("192.168.1.50")
    assert ip_target.host == "192.168.1.50"
    assert ip_target.is_ip is True


def test_build_tls_findings_covers_expired_and_healthy() -> None:
    expired = build_tls_findings(
        1,
        "expired.example.com",
        443,
        {
            "reachable": True,
            "verified": True,
            "tls_version": "TLSv1.1",
            "cipher": "AES128-SHA",
            "issuer": "Test CA",
            "days_remaining": -5,
            "not_after": "2025-01-01",
        },
    )
    severities = {f.severity for f in expired}
    assert "critical" in severities
    assert "high" in severities

    healthy = build_tls_findings(
        1,
        "good.example.com",
        443,
        {
            "reachable": True,
            "verified": True,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "issuer": "Let's Encrypt",
            "days_remaining": 75,
            "not_after": "2027-03-01",
        },
    )
    assert len(healthy) == 1
    assert healthy[0].severity == "info"


def test_calculate_risk_score_scales_with_findings() -> None:
    info_only = [Finding(title="OK", severity="info", cvss=0.0, description="d", recommendation="r")]
    critical = [
        Finding(title="Telnet", severity="critical", cvss=9.8, description="d", recommendation="r"),
        Finding(title="HSTS", severity="medium", cvss=5.3, description="d", recommendation="r"),
    ]
    assert calculate_risk_score([]) == 0
    assert calculate_risk_score(info_only) == 5
    assert calculate_risk_score(critical) >= 70


def test_reports_escape_special_characters_safely() -> None:
    scan = Scan(id=99, owner_id=1, target_id=1, name="<script>alert(1)</script> & Test", risk_score=65)
    scan.target = Target(id=1, owner_id=1, value="example.com", target_type="domain")
    scan.findings = [
        Finding(
            title="Server <Apache & nginx>",
            severity="low",
            cvss=3.7,
            description="Header <X-Powered-By> & details",
            recommendation="Remove <headers> & tokens",
            evidence="Server: Apache/2.4.54 <dev> & PHP/8.1",
            remediation_priority="P3 - Medium",
        )
    ]

    html_out = build_html_report(scan)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out

    pdf_bytes = generate_pdf_report(scan)
    assert pdf_bytes.startswith(b"%PDF")


def test_scan_engine_run_completes_with_mocked_network(tmp_path: Path) -> None:
    db_file = tmp_path / "engine.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    db = TestingSession()
    user = User(email="sec@example.com", full_name="Sec Ops", password_hash="x")
    db.add(user)
    db.flush()
    target = Target(owner_id=user.id, value="example.com", target_type="domain")
    db.add(target)
    db.flush()
    scan = Scan(owner_id=user.id, target_id=target.id, name="Test Assessment")
    db.add(scan)
    db.commit()

    async def fake_probe(host: str, port: int, timeout: float = 1.2):
        if port == 22:
            return port, True, "SSH-2.0-OpenSSH_9.6"
        if port == 443:
            return port, True, None
        return port, False, None

    fake_tls = {
        "reachable": True,
        "verified": True,
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "issuer": "DigiCert",
        "days_remaining": 120,
        "not_after": "2027-04-01",
    }

    with (
        patch("app.services.scan_engine.resolve_host", new=AsyncMock(return_value=["93.184.216.34"])),
        patch("app.services.scan_engine.probe_port", side_effect=fake_probe),
        patch("app.services.scan_engine._inspect_tls_sync", return_value=fake_tls),
        patch("app.services.scan_engine.inspect_http_surface", new=AsyncMock(return_value=([], ["HTTP audit ok"]))),
    ):
        asyncio.run(ScanEngine().run(scan.id, db))

    db.refresh(scan)
    assert scan.status == ScanStatus.completed.value
    assert scan.progress == 100
    assert scan.risk_score > 0
    assert len(scan.findings) >= 2
    assert any("SSH-2.0-OpenSSH_9.6" in (f.evidence or "") for f in scan.findings)
    assert len(scan.logs) >= 4
    db.close()


def test_api_end_to_end_flows(tmp_path: Path) -> None:
    db_file = tmp_path / "api.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with (
        patch("app.api.routers.scans.run_scan_background", new=AsyncMock(return_value=None)),
        patch("app.api.routers.scans.SessionLocal", TestingSession),
    ):
        client = TestClient(app)

        # Register & Login
        reg = client.post(
            "/api/auth/register",
            json={"email": "tester@example.com", "full_name": "Tester User", "password": "Password123!"},
        )
        assert reg.status_code == 201

        login = client.post(
            "/api/auth/login",
            json={"email": "tester@example.com", "password": "Password123!"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        me = client.get("/api/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["full_name"] == "Tester User"

        # Invalid target rejected, valid target accepted, duplicate rejected
        bad_target = client.post("/api/targets", json={"value": "not a host"}, headers=headers)
        assert bad_target.status_code == 422

        good_target = client.post("/api/targets", json={"value": "example.com"}, headers=headers)
        assert good_target.status_code == 201
        target_id = good_target.json()["id"]

        dup_target = client.post("/api/targets", json={"value": "example.com"}, headers=headers)
        assert dup_target.status_code == 409

        # Creating a scan reuses existing target
        scan_res = client.post(
            "/api/scans",
            json={"name": "Edge Scan", "target": "example.com", "authorization_confirmed": True},
            headers=headers,
        )
        assert scan_res.status_code == 201
        scan_id = scan_res.json()["id"]
        assert scan_res.json()["target_id"] == target_id
        assert scan_res.json()["target_value"] == "example.com"

        # Cannot delete target while linked scan exists
        del_blocked = client.delete(f"/api/targets/{target_id}", headers=headers)
        assert del_blocked.status_code == 409

        # Cancel scan and inspect detail
        cancel_res = client.post(f"/api/scans/{scan_id}/cancel", headers=headers)
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == "cancelled"

        detail_res = client.get(f"/api/scans/{scan_id}", headers=headers)
        assert detail_res.status_code == 200
        assert len(detail_res.json()["logs"]) >= 1

        # WebSocket rejects unauthenticated connections and accepts valid token
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/api/scans/{scan_id}/ws"):
                pass

        with client.websocket_connect(f"/api/scans/{scan_id}/ws?token={token}") as ws:
            msg = ws.receive_json()
            assert msg["scan_id"] == scan_id
            assert msg["status"] == "cancelled"

        # Delete scan, then delete target succeeds
        assert client.delete(f"/api/scans/{scan_id}", headers=headers).status_code == 204
        assert client.delete(f"/api/targets/{target_id}", headers=headers).status_code == 204


def test_profiles_ssrf_and_security_headers(tmp_path: Path) -> None:
    parsed = parse_target("example.com")
    quick_ports = get_ports_for_profile("quick", parsed)
    standard_ports = get_ports_for_profile("standard", parsed)
    deep_ports = get_ports_for_profile("deep", parsed)
    assert len(quick_ports) < len(standard_ports) < len(deep_ports)

    assert is_restricted_ip("169.254.169.254", allow_private=True) is not None
    assert is_restricted_ip("192.168.1.10", allow_private=True) is None
    assert is_restricted_ip("192.168.1.10", allow_private=False) is not None
    assert is_restricted_ip("93.184.216.34", allow_private=False) is None

    db_file = tmp_path / "sec_headers.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"


def test_admin_governance_and_dashboard_trends(tmp_path: Path) -> None:
    db_file = tmp_path / "admin.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    client.post(
        "/api/auth/register",
        json={"email": "admin@example.com", "full_name": "Admin One", "password": "AdminPass123!"},
    )
    client.post(
        "/api/auth/register",
        json={"email": "operator@example.com", "full_name": "Operator Two", "password": "OperPass123!"},
    )

    # Promote admin@example.com and seed two completed scans for dashboard trend check
    db = TestingSession()
    admin_user = db.query(User).filter(User.email == "admin@example.com").first()
    op_user = db.query(User).filter(User.email == "operator@example.com").first()
    admin_user.role = "admin"
    target = Target(owner_id=admin_user.id, value="example.com", target_type="domain")
    db.add(target)
    db.flush()
    db.add_all(
        [
            Scan(owner_id=admin_user.id, target_id=target.id, name="S1", status=ScanStatus.completed.value, risk_score=20),
            Scan(owner_id=admin_user.id, target_id=target.id, name="S2", status=ScanStatus.completed.value, risk_score=60),
        ]
    )
    db.commit()
    admin_id = admin_user.id
    op_id = op_user.id
    db.close()

    admin_token = client.post("/api/auth/login", json={"email": "admin@example.com", "password": "AdminPass123!"}).json()["access_token"]
    op_token = client.post("/api/auth/login", json={"email": "operator@example.com", "password": "OperPass123!"}).json()["access_token"]

    # Non-admin blocked from /api/users & /api/logs
    assert client.get("/api/users", headers={"Authorization": f"Bearer {op_token}"}).status_code == 403
    assert client.get("/api/logs", headers={"Authorization": f"Bearer {op_token}"}).status_code == 403

    # Admin can update operator, cannot disable self
    assert client.patch(f"/api/users/{admin_id}", json={"is_active": False}, headers={"Authorization": f"Bearer {admin_token}"}).status_code == 400
    upd = client.patch(f"/api/users/{op_id}", json={"role": "admin", "is_active": False}, headers={"Authorization": f"Bearer {admin_token}"})
    assert upd.status_code == 200
    assert upd.json()["role"] == "admin"
    assert upd.json()["is_active"] is False

    # Dashboard returns average_risk_score & trend labels
    dash = client.get("/api/dashboard", headers={"Authorization": f"Bearer {admin_token}"})
    assert dash.status_code == 200
    body = dash.json()
    assert body["average_risk_score"] == 40
    assert len(body["historical_trend"]) == 2
    assert body["historical_trend"][0]["target"] == "example.com"


def test_real_html_and_sensitive_path_probes() -> None:
    html = """
    <html>
      <script src="https://cdn.example.net/app.js"></script>
      <img src="http://insecure.example.com/pixel.png" />
    </html>
    """
    html_findings = inspect_html_body(1, "https://app.example.com", html)
    titles = {f.title for f in html_findings}
    assert "Mixed active/passive HTTP content loaded on HTTPS page" in titles
    assert "Third-party scripts loaded without Subresource Integrity (SRI)" in titles

    # Verify SPA HTML 200 fallback does NOT false-positive on /.git/HEAD or /.env
    def spa_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<!doctype html><html><body>SPA</body></html>")

    async def run_spa_probe():
        async with httpx.AsyncClient(transport=httpx.MockTransport(spa_handler)) as client:
            return await probe_sensitive_paths(client, 1, "https://spa.example.com", deep=True)

    spa_findings, _ = asyncio.run(run_spa_probe())
    assert spa_findings == []

    # Verify real /.git/HEAD exposure DOES trigger critical finding
    def exposed_git_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/HEAD":
            return httpx.Response(200, headers={"Content-Type": "text/plain"}, text="ref: refs/heads/main\n")
        return httpx.Response(404)

    async def run_git_probe():
        async with httpx.AsyncClient(transport=httpx.MockTransport(exposed_git_handler)) as client:
            return await probe_sensitive_paths(client, 1, "https://leak.example.com", deep=False)

    git_findings, _ = asyncio.run(run_git_probe())
    assert len(git_findings) == 1
    assert git_findings[0].severity == "critical"
    assert "Exposed Git repository metadata" in git_findings[0].title


def test_finding_triage_and_target_delete_guard(tmp_path: Path) -> None:
    db_file = tmp_path / "wow.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    client.post(
        "/api/auth/register",
        json={"email": "wow@example.com", "full_name": "Wow User", "password": "WowPassword123!"},
    )
    token = client.post(
        "/api/auth/login",
        json={"email": "wow@example.com", "password": "WowPassword123!"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Seed a completed scan with a critical finding
    db = TestingSession()
    user = db.query(User).filter(User.email == "wow@example.com").first()
    target = Target(owner_id=user.id, value="example.com", target_type="domain")
    db.add(target)
    db.flush()
    scan = Scan(owner_id=user.id, target_id=target.id, name="Triage Scan", status=ScanStatus.completed.value, risk_score=67)
    db.add(scan)
    db.flush()
    f1 = Finding(scan_id=scan.id, title="Critical Telnet", severity="critical", cvss=9.8, description="d", recommendation="r")
    f2 = Finding(scan_id=scan.id, title="Missing HSTS", severity="medium", cvss=5.3, description="d", recommendation="r")
    db.add_all([f1, f2])
    db.commit()
    scan_id = scan.id
    f1_id = f1.id
    target_id = target.id
    db.close()

    # Resolve critical finding -> risk score drops automatically
    triage_res = client.patch(
        f"/api/scans/{scan_id}/findings/{f1_id}/triage",
        json={"status": "resolved", "note": "Disabled telnet via firewall"},
        headers=headers,
    )
    assert triage_res.status_code == 200
    assert triage_res.json()["risk_score"] < 67
    triaged = next(f for f in triage_res.json()["findings"] if f["id"] == f1_id)
    assert triaged["triage_status"] == "resolved"
    assert triaged["triage_note"] == "Disabled telnet via firewall"

    # Cannot delete target while scan references it
    assert client.delete(f"/api/targets/{target_id}", headers=headers).status_code == 409
    assert client.delete(f"/api/scans/{scan_id}", headers=headers).status_code == 204
    assert client.delete(f"/api/targets/{target_id}", headers=headers).status_code == 204


def test_cve_banner_lookup_and_target_stats(tmp_path: Path) -> None:
    versions = extract_software_versions(["SSH-2.0-OpenSSH_8.2p1 Ubuntu", "Server: nginx/1.18.0"])
    assert ("OpenSSH", "8.2p1") in versions
    assert ("nginx", "1.18.0") in versions

    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2023-38408",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                }
            }
        ]
    }

    class FakeResp:
        def __init__(self, status_code: int, data: dict):
            self.status_code = status_code
            self._data = data

        def json(self):
            return self._data

    async def run_cve():
        with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=FakeResp(200, nvd_payload))):
            return await lookup_banner_cves(1, [("OpenSSH", "8.2p1")])

    cve_findings, _ = asyncio.run(run_cve())
    assert len(cve_findings) == 1
    assert cve_findings[0].severity == "critical"
    assert "CVE-2023-38408" in (cve_findings[0].evidence or "")

    # Verify target stats endpoint
    db_file = tmp_path / "stats.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    client.post(
        "/api/auth/register",
        json={"email": "t@example.com", "full_name": "T User", "password": "TargetPass123!"},
    )
    token = client.post("/api/auth/login", json={"email": "t@example.com", "password": "TargetPass123!"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    db = TestingSession()
    user = db.query(User).filter(User.email == "t@example.com").first()
    tgt = Target(owner_id=user.id, value="example.com", target_type="domain")
    db.add(tgt)
    db.flush()
    db.add(Scan(owner_id=user.id, target_id=tgt.id, name="Done", status=ScanStatus.completed.value, risk_score=48))
    db.commit()
    db.close()

    targets = client.get("/api/targets", headers=headers).json()
    assert len(targets) == 1
    assert targets[0]["scan_count"] == 1
    assert targets[0]["latest_risk_score"] == 48


def test_load_sample_workspace_is_idempotent(tmp_path: Path) -> None:
    db_file = tmp_path / "sample_seed.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    client.post(
        "/api/auth/register",
        json={"email": "empty@example.com", "full_name": "Empty Operator", "password": "SamplePass123!"},
    )
    token = client.post("/api/auth/login", json={"email": "empty@example.com", "password": "SamplePass123!"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    first_res = client.post("/api/dashboard/load-sample", headers=headers)
    assert first_res.status_code == 201
    first_data = first_res.json()
    assert first_data["targets_created"] == 4
    assert first_data["scans_created"] == 6
    assert first_data["findings_created"] >= 10

    stats = client.get("/api/dashboard", headers=headers).json()
    assert stats["total_scans"] == 6

    second_res = client.post("/api/dashboard/load-sample", headers=headers)
    assert second_res.status_code == 201
    assert second_res.json()["scans_created"] == 0
