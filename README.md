# SecureDoc – Secure Document Management API

**SecureDoc** is a security-focused REST API built with **Python** and **FastAPI** that implements centralized JWT authentication, Role-Based Access Control (RBAC), anti-IDOR ownership enforcement, rate limiting, secure file handling, and real-time audit traceability.

---

## System Architecture

![SecureDoc Security Architecture](docs/FastAPI%20JWT%20Security%20Architecture.png)

---

## Security & Audit Monitoring Dashboard

The built-in `/dashboard` interface surfaces live identity counts by role, protected document vault metrics, and real-time `SUCCESS` / `DENIED` audit log events:

![SecureDoc Security Dashboard](docs/dashboard.png)

---

## Key Security Controls

- **Authentication & Token Rotation**: Argon2 password hashing (`pwdlib`), short-lived JWT access tokens (`15 min` TTL), and SHA-256 hashed refresh tokens with single-use rotation and revocation on logout.
- **Role-Based Access Control (RBAC)**: Three distinct roles (`Admin`, `Editor`, `Viewer`). Public registration defaults strictly to `Viewer`; only `Admin` accounts can promote or reassign roles.
- **Anti-IDOR Protection**: Document operations enforce ownership verification (`owner_id == current_user.id`) and return `404 Not Found` on unauthorized cross-user lookups to prevent object ID enumeration.
- **Secure Document Vault**: Extension allowlisting (`.pdf`, `.txt`, `.md`, `.docx`, `.png`, `.jpg`, `.jpeg`), magic-byte file signature verification, `10 MB` upload size cap, UUID4 disk filenames, and `Path.is_relative_to()` path-traversal containment.
- **API Hardening**: `SlowAPI` rate limiting (`5/min` on `/login` and `/register`, `20/min` on uploads, `60/min` global), strict HTTP security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`), restricted CORS, and sanitized exception handling.
- **Access Traceability**: Admin-accessible `/api/audit-logs` endpoint and live `/dashboard` recording logins, failed login attempts, token refreshes, and document operations with actor, resource, status, IP address, and UTC timestamp.

---

## OWASP ZAP Security Verification

Authenticated active scanning via **OWASP ZAP 2.17.1** (imported from `/openapi.json` across 16 endpoints) recorded **0 High** and **0 Medium** risk alerts, with `96%` of automated fuzzing requests blocked with `4xx` responses (`429` rate limiting and `401`/`403` access controls).

![OWASP ZAP Alerts](docs/zap-alerts.png)

Full OWASP API Top 10 mapping and remediation notes are documented in [`docs/security-report.md`](docs/security-report.md).

---

## Project Structure

```text
SecureDoc/
├── app/
│   ├── main.py                  # FastAPI entrypoint, middleware & router registration
│   ├── core/
│   │   ├── config.py            # Environment-driven settings (Pydantic)
│   │   ├── dependencies.py      # Bearer JWT authentication dependency
│   │   ├── permissions.py       # RBAC role guards & anti-IDOR ownership checks
│   │   └── security.py          # Argon2 hashing, JWT & SHA-256 refresh token helpers
│   ├── database/
│   │   ├── connection.py        # SQLAlchemy engine & session management
│   │   └── models.py            # User, RefreshToken, Document & AuditLog models
│   ├── middleware/
│   │   ├── rate_limit.py        # SlowAPI rate limiter & 429 handler
│   │   └── security_headers.py  # CSP, X-Frame-Options, nosniff & Cache-Control
│   ├── routers/
│   │   ├── auth.py              # Register, login, refresh rotation, logout & /me
│   │   ├── users.py             # Admin user listing & role assignment
│   │   ├── documents.py         # Upload, list, read, download, update & delete
│   │   ├── audit.py             # Admin audit log query endpoint
│   │   └── dashboard.py         # Live security & audit telemetry UI
│   ├── schemas/                 # Pydantic request/response schemas
│   └── services/                # Magic-byte file storage & audit logging services
├── tests/
│   ├── conftest.py              # Isolated SQLite test fixtures & rate-limit reset
│   ├── test_auth.py             # Auth flow & refresh token replay tests
│   ├── test_users.py            # Admin RBAC & self-demotion guard tests
│   ├── test_documents.py        # Upload, magic-byte validation & download tests
│   ├── test_permissions.py      # 8-scenario RBAC & anti-IDOR matrix tests
│   └── test_security.py         # Security headers & HTTP 429 rate-limit tests
├── docs/
│   ├── FastAPI JWT Security Architecture.jpg
│   ├── dashboard.png
│   ├── zap-alerts.png
│   └── security-report.md
├── storage/                     # Local UUID document storage (excluded from Git)
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
