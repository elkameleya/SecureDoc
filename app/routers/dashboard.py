from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.models import AuditLog, Document, RoleEnum, User

router = APIRouter(tags=["Security Dashboard"])


@router.get("/dashboard", response_class=HTMLResponse)
def security_dashboard(db: Session = Depends(get_db)):
    total_users = db.query(User).count()
    admins = db.query(User).filter(User.role == RoleEnum.ADMIN).count()
    editors = db.query(User).filter(User.role == RoleEnum.EDITOR).count()
    viewers = db.query(User).filter(User.role == RoleEnum.VIEWER).count()

    total_docs = db.query(Document).count()
    total_logs = db.query(AuditLog).count()
    denied_events = db.query(AuditLog).filter(AuditLog.status == "DENIED").count()

    recent_logs = (
        db.query(AuditLog)
        .order_by(AuditLog.timestamp.desc())
        .limit(12)
        .all()
    )

    rows_html = ""
    for log in recent_logs:
        badge_color = "#10b981" if log.status == "SUCCESS" else "#ef4444"
        ts = log.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if log.timestamp else "-"
        rows_html += f"""
        <tr>
            <td>{ts}</td>
            <td><strong>{log.username or 'anonymous'}</strong></td>
            <td><code>{log.action}</code></td>
            <td>{log.resource or '-'}</td>
            <td><span class="badge" style="background:{badge_color}20;color:{badge_color};border:1px solid {badge_color}50">{log.status}</span></td>
            <td>{log.ip_address or '127.0.0.1'}</td>
        </tr>
        """

    if not rows_html:
        rows_html = '<tr><td colspan="6" style="text-align:center;color:#94a3b8;">No audit events recorded yet. Perform a login or upload via /docs.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <title>SecureDoc | Security & Audit Dashboard</title>
    <style>
        body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 28px; }}
        .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }}
        .header h1 {{ margin: 0; font-size: 22px; color: #38bdf8; letter-spacing: 0.5px; }}
        .pill {{ background: #0f172a; border: 1px solid #334155; padding: 6px 12px; border-radius: 999px; font-size: 12px; color: #34d399; }}
        .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }}
        .card {{ background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 18px; }}
        .card h3 {{ margin: 0 0 8px 0; font-size: 12px; text-transform: uppercase; color: #94a3b8; }}
        .card .val {{ font-size: 28px; font-weight: 700; color: #f8fafc; }}
        .card .sub {{ font-size: 12px; color: #64748b; margin-top: 6px; }}
        .panel {{ background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 20px; }}
        .panel h2 {{ margin: 0 0 14px 0; font-size: 15px; color: #cbd5e1; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; }}
        th {{ color: #94a3b8; font-weight: 600; font-size: 11px; text-transform: uppercase; }}
        code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
        .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>SECUREDOC // APPLICATION SECURITY &amp; AUDIT MONITOR</h1>
        <span class="pill">● JWT + RBAC + Rate Limiting Active</span>
    </div>
    <div class="grid">
        <div class="card">
            <h3>Registered Identities</h3>
            <div class="val">{total_users}</div>
            <div class="sub">Admin: {admins} &bull; Editor: {editors} &bull; Viewer: {viewers}</div>
        </div>
        <div class="card">
            <h3>Protected Documents</h3>
            <div class="val">{total_docs}</div>
            <div class="sub">UUID4 Vault + Magic-Byte Verified</div>
        </div>
        <div class="card">
            <h3>Total Audit Events</h3>
            <div class="val">{total_logs}</div>
            <div class="sub">Full Access Traceability</div>
        </div>
        <div class="card">
            <h3>Blocked / Denied Events</h3>
            <div class="val" style="color:#f87171;">{denied_events}</div>
            <div class="sub">Failed Logins &amp; Unauthorized Access</div>
        </div>
    </div>
    <div class="panel">
        <h2>Real-Time Security Audit Log (Latest Events)</h2>
        <table>
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>Status</th>
                    <th>Source IP</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>
    </div>
</body>
</html>"""