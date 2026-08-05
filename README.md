<div align="center">
  <img src="https://raw.githubusercontent.com/lucide-icons/lucide/main/icons/shield-check.svg" alt="Logo" width="80" height="80">
  <h3 align="center">AegisSec - Advanced Security Assessment Platform</h3>
  <p align="center">
    A full-stack, automated vulnerability scanning and reporting platform.
    <br />
    <br />
    <a href="https://aegis-sec-ten.vercel.app"><strong>View Live Demo »</strong></a>
  </p>
</div>

<!-- BADGES -->
<div align="center">
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React" />
  <img src="https://img.shields.io/badge/Vite-B73BFE?style=for-the-badge&logo=vite&logoColor=FFD62E" alt="Vite" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white" alt="Tailwind CSS" />
  <img src="https://img.shields.io/badge/SQLite-07405E?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
</div>

<br />

## 🛡️ About The Project

AegisSec is a comprehensive, asynchronous web application designed to help security engineers, penetration testers, and IT administrators perform authorized security assessments against network targets. It abstracts away complex command-line scanning tools into a beautiful, intuitive interface.

This project was built as a capstone internship project to demonstrate full-stack engineering, asynchronous task processing, and modern UI/UX design.

### ✨ Key Features

*   **Asynchronous Scanning Engine:** Non-blocking port and vulnerability scanning using Python's `asyncio` and background tasks.
*   **Premium UI/UX:** Built with a modern, light-mode glassmorphism aesthetic, interactive Recharts, and highly responsive TailwindCSS components.
*   **Automated PDF Reporting:** Instantly generate professional, downloadable PDF reports summarizing risk scores and critical findings.
*   **Secure Authentication:** JWT-based authentication with bcrypt password hashing and route protection.
*   **Target Management:** Easily add, track, and manage authorized target infrastructure directly from the dashboard.

## 🛠️ Built With

**Frontend Engine:**
*   React 18 + TypeScript
*   Vite (Build Tool)
*   Tailwind CSS (Styling & Glassmorphism)
*   Lucide React (Icons)
*   Recharts (Data Visualization)

**Backend Engine:**
*   FastAPI (Python)
*   SQLAlchemy & Alembic (ORM & Migrations)
*   SQLite (Database)
*   ReportLab (PDF Generation)
*   JWT & Passlib (Security)

## 🚀 Getting Started Locally

To get a local copy up and running, follow these simple steps.

### Prerequisites

*   Python 3.10+
*   Node.js 18+
*   npm

### Installation

1. Clone the repo
   ```bash
   git clone https://github.com/prajesh7894/AegisSec.git
   cd AegisSec
   ```

2. **Start the Backend**
   ```bash
   cd backend
   python -m venv venv
   source venv/Scripts/activate  # (or venv/bin/activate on Mac/Linux)
   pip install -r requirements.txt
   alembic upgrade head
   uvicorn app.main:app --reload
   ```

3. **Start the Frontend** (in a new terminal)
   ```bash
   cd frontend
   npm install
   npm run dev
   ```

## 🌐 Live Deployment Architecture

AegisSec is deployed using a decoupled, serverless-friendly architecture:
*   **Frontend Client:** Hosted globally on the Edge via [Vercel](https://vercel.com).
*   **Backend API:** Hosted as a Python Web Service on [Render](https://render.com).

## 📄 License

Distributed under the MIT License. See `LICENSE` for more information.
