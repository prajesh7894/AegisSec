<div align="center">
  <img src="https://raw.githubusercontent.com/lucide-icons/lucide/main/icons/shield-check.svg" alt="AegisSec Logo" width="72" height="72">
  <h2 align="center">AegisSec — Security Assessment & Attack Surface Platform</h2>
  <p align="center">
    An enterprise-style, full-stack vulnerability assessment, attack surface discovery, and compliance reporting platform.
    <br />
    <br />
    <a href="https://aegis-sec-ten.vercel.app"><strong>View Live Demo »</strong></a>
  </p>
</div>

<div align="center">
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React_18-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React" />
  <img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white" alt="Tailwind CSS" />
  <img src="https://img.shields.io/badge/SQLAlchemy-D71F00?style=for-the-badge&logo=sqlalchemy&logoColor=white" alt="SQLAlchemy" />
</div>

<br />

## Overview

**AegisSec** performs real, non-destructive external security assessments against authorized domains, IP addresses, and HTTP(S) applications—streaming live telemetry over authenticated WebSockets into a modern Light/Dark enterprise workspace.

---

## Key Capabilities

### Real Multi-Layer Scanning Engine (`Quick`, `Standard`, `Deep`)
- **Concurrent Port & Service Probing**: Scans up to 36 TCP ports concurrently (`asyncio.gather`) with banner grabbing (`SSH`, `FTP`, `SMTP`, `MySQL`, `Redis`) and non-destructive active checks (anonymous FTP login, unauthenticated Redis `+PONG`).
- **NIST NVD CVE Matching**: Extracts disclosed product/version banners (e.g., `OpenSSH`, `Apache`, `nginx`, `PHP`, `MySQL`) and queries NIST NVD API v2 for matching CVE advisories.
- **TLS/SSL Inspection**: Verifies protocol version (`TLSv1.2`/`TLSv1.3`), cipher suite, CA trust, certificate expiry, Subject Alternative Names (SANs), and SHA-256 fingerprint.
- **HTTP, HTML & SPA-Safe Path Auditing**: Tests HTTP→HTTPS redirects, header strength (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), CORS origin reflection, cookie attributes, mixed content, missing Subresource Integrity (`SRI`), GraphQL introspection, directory indexing, and exposed `/.git/HEAD` or `/.env` files without SPA fallback false positives.
- **DNS, RDAP & Attack Surface Discovery**: Enumerates `NS`, `MX`, `CAA`, `SPF`, and `DMARC` records via DNS-over-HTTPS, registrar/expiration metadata via RDAP, and live subdomains via Certificate Transparency (`crt.sh`).
- **SSRF Protection**: Blocks link-local/cloud metadata ranges (`169.254.0.0/16`) everywhere and restricts private/loopback targets in production mode.

### Enterprise Security, Governance & Reporting
- **Hardened Authentication**: Bcrypt password hashing, complexity enforcement (`10+` chars with upper/lower/digit), JWT `jti` tracking, silent refresh-token rotation, token revocation on logout/password change, 5-attempt brute-force lockout (`429 Retry-After`), and personal authentication activity logs (`/settings`).
- **Executive Reporting & Triage**: 3-tab inspection modal (`Findings`, `Posture & Compliance`, `Telemetry`), 5-axis Security Posture Radar, OWASP Top 10:2021 Readiness Scorecard, persistent finding triage (`Open`, `In Progress`, `Accepted Risk`, `Resolved`) with live risk recalculation, baseline scan comparison, stack-aware copy-paste fixes (`vercel.json`, `nginx`, `Apache`, `DNS`), and **PDF / CSV / JSON / HTML** exports.
- **Admin Governance Console**: Role-protected operator management (`admin`/`user`, enable/disable) and searchable global system audit trail (`/admin`).
- **Modern Enterprise UI**: Crisp Light & Dark modes inspired by Linear, Vercel, and Wiz, with responsive mobile navigation.

---

## Tech Stack

- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide Icons
- **Backend**: FastAPI, Python, SQLAlchemy 2.0, Pydantic v2, HTTPX, PyJWT, Passlib/bcrypt, ReportLab

---

## Local Development

### Prerequisites
- Python `3.11+`
- Node.js `18+` & `npm`

### 1. Clone Repository
```bash
git clone https://github.com/prajesh7894/AegisSec.git
cd AegisSec
```

### 2. Start the Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 3. Start the Frontend
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser (Swagger API docs at `http://127.0.0.1:8000/docs`).

### 4. Run Tests & Production Build
```bash
# Backend test suite
cd backend
pytest tests -v

# Frontend TypeScript check & production build
cd frontend
npm run build
```

---

## Deployment Architecture
- **Frontend**: Hosted on [Vercel](https://vercel.com) (`https://aegis-sec-ten.vercel.app`)
- **Backend API**: Hosted on [Render](https://render.com)

## License
Distributed under the MIT License.
