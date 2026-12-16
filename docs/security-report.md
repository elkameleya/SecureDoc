# SecureDoc – Application Security Assessment & Verification Report

## 1. Security Architecture & OWASP API Top 10 Alignment

| OWASP API Risk                                       | Implemented Defense                                                                                                                                                                       | Code Location                                                      |
| :--------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------- |
| **API1: Broken Object Level Authorization (IDOR)**   | Ownership checks (`document.owner_id == current_user.id`) returning `404 Not Found` on cross-user access to prevent ID enumeration.                                                       | `app/core/permissions.py`                                          |
| **API2: Broken Authentication**                      | Argon2 password hashing (`pwdlib`), short-lived JWT access tokens (15 min), and SHA-256 hashed refresh tokens with single-use rotation and revocation.                                    | `app/core/security.py`, `app/routers/auth.py`                      |
| **API4: Unrestricted Resource Consumption**          | IP-based rate limiting (`5/min` on `/login` & `/register`, `20/min` on uploads, `60/min` global) and strict `10 MB` max upload size.                                                      | `app/middleware/rate_limit.py`, `app/services/document_service.py` |
| **API5: Broken Function Level Authorization (RBAC)** | Declarative FastAPI role dependencies (`Admin`, `Editor`, `Viewer`). Self-registration defaults strictly to `Viewer`.                                                                     | `app/core/permissions.py`, `app/routers/users.py`                  |
| **API8: Security Misconfiguration**                  | Strict CORS origin whitelist, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, production `/docs` disablement, and sanitized `500` error responses. | `app/middleware/security_headers.py`, `app/main.py`                |
| **Unrestricted File Upload & Path Traversal**        | Extension whitelist, magic-byte file signature verification, UUID4 disk filenames, and `Path.is_relative_to()` containment checks.                                                        | `app/services/document_service.py`, `app/routers/documents.py`     |
| **Insufficient Logging & Monitoring**                | Immutable database audit trail recording logins, failed logins, token refreshes, role updates, and document operations with user ID, IP, and UTC timestamp.                               | `app/services/audit_service.py`, `app/routers/audit.py`            |

---

## 2. Dynamic Application Security Testing (OWASP ZAP 2.17.1)

- **Target**: `http://127.0.0.1:8000` (16 API endpoints imported via `/openapi.json`)
- **Scan Date**: December 16, 2026
- **Alert Summary**:
  - **High Risk**: `0`
  - **Medium Risk**: `0`
  - **Low Risk**: `1` (`X-Content-Type-Options Header Missing` on `/openapi.json` — remediated by enforcing `SecurityHeadersMiddleware` across all routes and disabling `/openapi.json` when `ENVIRONMENT=production`)
  - **Informational**: `1` (`Authentication Request Identified` on `POST /api/auth/login`)
- **Behavioral Telemetry**: `96%` of automated scan requests returned HTTP `4xx`, confirming active rate-limit (`429`) and authorization (`401`/`403`) enforcement under automated fuzzing.

![OWASP ZAP Alerts Summary](zap-alerts.png)

---

## 3. Automated Security Test Suite (`Pytest`)

Executed `pytest -v` covering:

- Authentication lifecycle, refresh token rotation, and replay rejection (`tests/test_auth.py`)
- Admin-only RBAC role assignment and self-demotion protection (`tests/test_users.py`)
- 8-scenario RBAC and anti-IDOR access control matrix (`tests/test_permissions.py`)
- Magic-byte file spoofing rejection and UUID storage containment (`tests/test_documents.py`)
- Security headers enforcement and HTTP `429` brute-force throttling (`tests/test_security.py`)

---

## 4. Real-Time Security & Audit Telemetry

All authentication events, token rotations, and document actions are persisted in the `audit_logs` table and monitored via `/dashboard`:

![SecureDoc Security Dashboard](dashboard.png)
