"""
Enterprise Access Portal
Flask application for Azure App Service and local development.
Supports Azure SQL Database and SQLite.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from functools import wraps
from threading import Lock
from typing import Any

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)

# ---------------------------------------------------------------------------
# Application configuration
# ---------------------------------------------------------------------------

APP_VERSION = "1.0.0"
APP_TITLE = "Enterprise Access Portal"
APP_SUBTITLE = "Cloud access management"
FOOTER_LABEL = f"v{APP_VERSION} · Enterprise Cloud Portal"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("PORTAL_DB_PATH", os.path.join(BASE_DIR, "portal.db"))
AZURE_SQL_SETTINGS = {
    option: os.environ.get(f"AZURE_SQL_{option.upper()}", "")
    for option in ("server", "database", "user", "password")
}
DB_ENGINE = "azure-sql" if all(value.strip() for value in AZURE_SQL_SETTINGS.values()) else "sqlite"
APP_START_TIME = time.monotonic()

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("enterprise_access_portal")

TARGET_SYSTEMS = [
    "Azure Subscription (Contributor)",
    "Microsoft Entra ID group",
    "Azure Key Vault",
    "Microsoft 365 / SharePoint",
    "Azure DevOps / GitHub Enterprise",
    "Azure SQL / Storage account",
    "Other enterprise resource",
]

ACCESS_LEVELS = [
    "Reader",
    "Contributor",
    "Owner",
    "JIT / PIM",
]

DURATIONS = [
    "7 days",
    "30 days",
    "90 days",
    "Permanent",
]

PRIORITIES = [
    "Normal",
    "High",
    "Urgent",
]

STATUS_PENDING = "Pending"
STATUS_APPROVED = "Approved"
STATUS_REJECTED = "Rejected"
VALID_STATUSES = {STATUS_PENDING, STATUS_APPROVED, STATUS_REJECTED}

# Normalize legacy choices at the application boundary without rewriting historical records.
LEGACY_REQUEST_VALUES = {
    "status": {"Bekleyen": STATUS_PENDING, "Onaylanan": STATUS_APPROVED, "Reddedilen": STATUS_REJECTED},
    "target_system": {
        "Microsoft Entra ID Grubu": TARGET_SYSTEMS[1],
        "Azure Key Vault Erişimi": TARGET_SYSTEMS[2],
        "Azure SQL / Storage Hesabı": TARGET_SYSTEMS[5],
        "Diğer Kurumsal Kaynak": TARGET_SYSTEMS[6],
    },
    "access_level": {
        "Okuma (Reader)": ACCESS_LEVELS[0],
        "Katkıcı (Contributor)": ACCESS_LEVELS[1],
        "Yönetici (Owner / Admin)": ACCESS_LEVELS[2],
        "JIT / PIM Geçici Yetki": ACCESS_LEVELS[3],
    },
    "duration": {"7 Gün": DURATIONS[0], "30 Gün": DURATIONS[1], "90 Gün": DURATIONS[2], "Kalıcı (Gerekçeli)": DURATIONS[3]},
    "priority": {"Yüksek": PRIORITIES[1], "Acil (SLA)": PRIORITIES[2]},
}
LEGACY_EVENTS = {
    "TALEP_OLUSTURULDU": "REQUEST_CREATED",
    "TALEP_ONAYLANDI": "REQUEST_APPROVED",
    "TALEP_REDDEDILDI": "REQUEST_REJECTED",
}
EVENT_LABELS = {
    "REQUEST_CREATED": "Submitted",
    "REQUEST_APPROVED": "Approved",
    "REQUEST_REJECTED": "Rejected",
}
LEGACY_WEBHOOK_STATUS = {
    "Hazır Mod": "Log only",
    "Gönderildi": "Delivered",
    "Yapılandırma Hatası": "Configuration error",
    "Bağlantı Hatası": "Connection error",
    "Hata": "Error",
}


def _request_value(field: str, value: str) -> str:
    return LEGACY_REQUEST_VALUES[field].get(value, value)


def _request_view(row) -> dict[str, Any]:
    return {
        field: _request_value(field, value) if field in LEGACY_REQUEST_VALUES else value
        for field, value in dict(row).items()
    }


def _event_view(row) -> dict[str, Any]:
    event = dict(row)
    event["event_type"] = LEGACY_EVENTS.get(event["event_type"], event["event_type"])
    event["event_label"] = EVENT_LABELS.get(event["event_type"], event["event_type"])
    title, separator, suffix = event["webhook_status"].partition(" (")
    event["webhook_status"] = LEGACY_WEBHOOK_STATUS.get(title, title) + separator + suffix
    return event

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False
if hasattr(app, "json") and hasattr(app.json, "ensure_ascii"):
    app.json.ensure_ascii = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
if os.environ.get("WEBSITE_SITE_NAME"):
    app.config["SESSION_COOKIE_SECURE"] = True


# ---------------------------------------------------------------------------
# Database connections and schema initialization
# ---------------------------------------------------------------------------


def _open_sqlite_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.OperationalError:
        # Some network filesystems cannot use WAL mode.
        pass
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


class AzureSqlConnection:
    def __init__(self):
        import pymssql

        self.connection = pymssql.connect(
            **AZURE_SQL_SETTINGS,
            encryption="require",
            tds_version="7.4",
            charset="UTF-8",
            login_timeout=8,
            timeout=15,
            as_dict=True,
        )

    def execute(self, sql: str, params: tuple = ()):
        cursor = self.connection.cursor()
        try:
            cursor.execute(sql.replace("?", "%s"), params)
        except Exception:
            cursor.close()
            raise
        return cursor

    def commit(self):
        self.connection.commit()

    def close(self):
        self.connection.close()


DatabaseConnection = sqlite3.Connection | AzureSqlConnection


def get_db() -> DatabaseConnection:
    if "db" not in g:
        g.db = AzureSqlConnection() if DB_ENGINE == "azure-sql" else _open_sqlite_connection()
    return g.db


def _insert_request(db: DatabaseConnection, sql: str, params: tuple) -> int:
    if isinstance(db, AzureSqlConnection):
        sql = sql.replace(") VALUES (", ") OUTPUT INSERTED.id AS id VALUES (", 1)
        cursor = db.execute(sql, params)
        try:
            return cursor.fetchone()["id"]
        finally:
            cursor.close()
    return db.execute(sql, params).lastrowid


@app.teardown_appcontext
def close_db(_exc: BaseException | None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _format_request_code(req_id: int) -> str:
    year = datetime.now(timezone.utc).year
    return f"REQ-{year}-{req_id:04d}"


def build_teams_adaptive_card(
    event_type: str,
    req_row: dict[str, Any],
    actor_email: str,
    portal_url: str,
) -> dict[str, Any]:
    """Build a Microsoft Teams Adaptive Card v1.4 payload."""
    event_type = LEGACY_EVENTS.get(event_type, event_type)
    req_row = _request_view(req_row)
    if event_type == "REQUEST_CREATED":
        headline = "New access request"
        accent_color = "Accent"
        badge_text = "PENDING REVIEW"
    elif event_type == "REQUEST_APPROVED":
        headline = "Access request approved"
        accent_color = "Good"
        badge_text = "APPROVED"
    else:
        headline = "Access request rejected"
        accent_color = "Attention"
        badge_text = "REJECTED"

    facts: list[dict[str, str]] = [
        {"title": "Request ID", "value": req_row["request_code"]},
        {"title": "Requester", "value": req_row["requester_email"]},
        {"title": "Target system", "value": req_row["target_system"]},
        {"title": "Resource or group", "value": req_row["resource_detail"]},
        {"title": "Access role", "value": req_row["access_level"]},
        {"title": "Duration / Priority", "value": f"{req_row['duration']} · {req_row['priority']}"},
        {"title": "Status", "value": req_row["status"]},
        {"title": "Actor", "value": actor_email},
        {"title": "Time (UTC)", "value": _utc_now_iso()},
    ]

    if req_row.get("rejection_reason"):
        facts.append({"title": "Rejection reason", "value": str(req_row["rejection_reason"])})
    elif req_row.get("decision_note"):
        facts.append({"title": "Decision note", "value": str(req_row["decision_note"])})

    body: list[dict[str, Any]] = [
        {
            "type": "Container",
            "style": "emphasis",
            "bleed": True,
            "items": [
                {
                    "type": "ColumnSet",
                    "columns": [
                        {
                            "type": "Column",
                            "width": "stretch",
                            "items": [
                                {
                                    "type": "TextBlock",
                                    "text": "ENTERPRISE ACCESS & SUPPORT PORTAL",
                                    "size": "Small",
                                    "weight": "Bolder",
                                    "isSubtle": True,
                                    "wrap": True,
                                },
                                {
                                    "type": "TextBlock",
                                    "text": headline,
                                    "size": "Large",
                                    "weight": "Bolder",
                                    "color": accent_color,
                                    "spacing": "None",
                                    "wrap": True,
                                },
                            ],
                        },
                        {
                            "type": "Column",
                            "width": "auto",
                            "verticalContentAlignment": "Center",
                            "items": [
                                {
                                    "type": "TextBlock",
                                    "text": badge_text,
                                    "weight": "Bolder",
                                    "color": accent_color,
                                    "horizontalAlignment": "Right",
                                }
                            ],
                        },
                    ],
                }
            ],
        },
        {
            "type": "FactSet",
            "spacing": "Medium",
            "facts": facts,
        },
        {
            "type": "TextBlock",
            "text": f"Business justification: {req_row['justification']}",
            "wrap": True,
            "spacing": "Medium",
            "isSubtle": True,
        },
    ]

    card_content: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
        "actions": [
            {
                "type": "Action.OpenUrl",
                "title": "View in portal",
                "url": portal_url,
            }
        ],
    }

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card_content,
            }
        ],
    }


def dispatch_teams_webhook(payload: dict[str, Any]) -> tuple[str, str]:
    """
    Send the card over HTTP when NOTIFY_WEBHOOK_URL is set.
    Keep the payload in the event log when delivery is disabled.
    """
    webhook_url = os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return (
            "Log only",
            "The card was saved to the event log. No webhook URL is configured.",
        )

    parsed = urllib.parse.urlparse(webhook_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return (
            "Configuration error",
            "NOTIFY_WEBHOOK_URL must be a valid HTTP or HTTPS URL.",
        )

    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=encoded,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"EnterpriseAccessPortal/{APP_VERSION}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            status_code = getattr(resp, "status", 200)
            return (
                f"Delivered (HTTP {status_code})",
                f"Delivered to the Teams webhook (HTTP {status_code}).",
            )
    except urllib.error.HTTPError as exc:
        logger.warning("Webhook HTTPError: %s", exc.code)
        return (
            f"Error (HTTP {exc.code})",
            f"The webhook returned HTTP {exc.code}.",
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.warning("Webhook delivery error: %s", exc)
        return (
            "Connection error",
            f"The webhook could not be reached: {exc}",
        )


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db_and_secret() -> str:
    """
    Initialize the SQLite schema and sample data.
    Use a shared session secret across Gunicorn workers.
    """
    db_dir = os.path.dirname(os.path.abspath(DB_PATH))
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    last_err: Exception | None = None
    for attempt in range(5):
        conn: sqlite3.Connection | None = None
        try:
            conn = _open_sqlite_connection()
            conn.execute("BEGIN IMMEDIATE;")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS portal_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS access_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_code TEXT NOT NULL,
                    requester_email TEXT NOT NULL,
                    target_system TEXT NOT NULL,
                    resource_detail TEXT NOT NULL,
                    access_level TEXT NOT NULL,
                    duration TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Pending',
                    decision_by TEXT,
                    decision_at TEXT,
                    decision_note TEXT,
                    rejection_reason TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )

            _ensure_column(conn, "access_requests", "decision_note", "TEXT")
            _ensure_column(conn, "access_requests", "rejection_reason", "TEXT")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS event_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id INTEGER NOT NULL,
                    request_code TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_email TEXT NOT NULL,
                    webhook_status TEXT NOT NULL,
                    webhook_detail TEXT NOT NULL,
                    adaptive_card_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (request_id) REFERENCES access_requests(id) ON DELETE CASCADE
                )
                """
            )

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests(status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_access_requests_requester ON access_requests(requester_email)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_event_logs_created ON event_logs(id DESC)"
            )

            # Share the fallback session secret across Gunicorn workers.
            secret_row = conn.execute(
                "SELECT value FROM portal_meta WHERE key = 'session_secret'"
            ).fetchone()
            if secret_row:
                db_secret = secret_row["value"]
            else:
                db_secret = secrets.token_hex(32)
                conn.execute(
                    "INSERT INTO portal_meta (key, value) VALUES ('session_secret', ?)",
                    (db_secret,),
                )

            # Seed sample records only on the first initialization of an empty database.
            seeded = conn.execute(
                "SELECT value FROM portal_meta WHERE key = 'demo_seeded_v1'"
            ).fetchone()
            existing_count = conn.execute("SELECT COUNT(*) AS total FROM access_requests").fetchone()["total"]

            if not seeded and existing_count == 0:
                seed_records = [
                    {
                        "requester_email": "ahmet.yilmaz@contoso.onmicrosoft.com",
                        "target_system": "Azure Subscription (Contributor)",
                        "resource_detail": "sub-prod-emea-01 / rg-aks-workload",
                        "access_level": "JIT / PIM",
                        "duration": "7 days",
                        "priority": "Urgent",
                        "justification": "Temporary access to update the AKS network policy and renew the ingress TLS certificate.",
                        "status": STATUS_PENDING,
                        "decision_by": None,
                        "decision_at": None,
                        "decision_note": None,
                        "rejection_reason": None,
                        "created_at": "2026-12-05 09:15:00 UTC",
                        "event_type": "REQUEST_CREATED",
                        "actor": "ahmet.yilmaz@contoso.onmicrosoft.com",
                    },
                    {
                        "requester_email": "zeynep.kaya@contoso.onmicrosoft.com",
                        "target_system": "Azure Key Vault",
                        "resource_detail": "kv-finops-prod-weu (Secret Reader)",
                        "access_level": "Reader",
                        "duration": "30 days",
                        "priority": "High",
                        "justification": "Validate the Key Vault reference used by the FinOps reporting service.",
                        "status": STATUS_APPROVED,
                        "decision_by": "cloud.director@contoso.onmicrosoft.com",
                        "decision_at": "2026-12-05 10:02:14 UTC",
                        "decision_note": "Approved for 30 days with minimum required access.",
                        "rejection_reason": None,
                        "created_at": "2026-12-05 08:40:00 UTC",
                        "event_type": "REQUEST_APPROVED",
                        "actor": "cloud.director@contoso.onmicrosoft.com",
                    },
                    {
                        "requester_email": "mert.demir@contoso.onmicrosoft.com",
                        "target_system": "Microsoft Entra ID group",
                        "resource_detail": "SG-M365-Copilot-Pilot-Users",
                        "access_level": "Reader",
                        "duration": "90 days",
                        "priority": "Normal",
                        "justification": "Pilot license group membership for customer proof-of-concept sessions.",
                        "status": STATUS_APPROVED,
                        "decision_by": "solutions.director@contoso.onmicrosoft.com",
                        "decision_at": "2026-12-04 16:20:45 UTC",
                        "decision_note": "Approved for the pilot.",
                        "rejection_reason": None,
                        "created_at": "2026-12-04 14:10:00 UTC",
                        "event_type": "REQUEST_APPROVED",
                        "actor": "solutions.director@contoso.onmicrosoft.com",
                    },
                    {
                        "requester_email": "can.ozturk@contoso.onmicrosoft.com",
                        "target_system": "Azure SQL / Storage account",
                        "resource_detail": "sql-erp-prod-01 (Owner)",
                        "access_level": "Owner",
                        "duration": "Permanent",
                        "priority": "Normal",
                        "justification": "Permanent Owner access requested to review database backup settings.",
                        "status": STATUS_REJECTED,
                        "decision_by": "cloud.director@contoso.onmicrosoft.com",
                        "decision_at": "2026-12-04 13:05:11 UTC",
                        "decision_note": None,
                        "rejection_reason": "Request seven-day JIT or Reader access to review production backup settings.",
                        "created_at": "2026-12-04 11:30:00 UTC",
                        "event_type": "REQUEST_REJECTED",
                        "actor": "cloud.director@contoso.onmicrosoft.com",
                    },
                ]

                for rec in seed_records:
                    cur = conn.execute(
                        """
                        INSERT INTO access_requests (
                            request_code, requester_email, target_system, resource_detail,
                            access_level, duration, priority, justification,
                            status, decision_by, decision_at, decision_note,
                            rejection_reason, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "PENDING",
                            rec["requester_email"],
                            rec["target_system"],
                            rec["resource_detail"],
                            rec["access_level"],
                            rec["duration"],
                            rec["priority"],
                            rec["justification"],
                            rec["status"],
                            rec["decision_by"],
                            rec["decision_at"],
                            rec["decision_note"],
                            rec["rejection_reason"],
                            rec["created_at"],
                        ),
                    )
                    new_id = cur.lastrowid
                    req_code = _format_request_code(new_id)
                    conn.execute(
                        "UPDATE access_requests SET request_code = ? WHERE id = ?",
                        (req_code, new_id),
                    )
                    row_for_card = {
                        "id": new_id,
                        "request_code": req_code,
                        **rec,
                    }
                    card_json = build_teams_adaptive_card(
                        rec["event_type"],
                        row_for_card,
                        rec["actor"],
                        "https://portal.azure.com",
                    )
                    conn.execute(
                        """
                        INSERT INTO event_logs (
                            request_id, request_code, event_type, actor_email,
                            webhook_status, webhook_detail, adaptive_card_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            new_id,
                            req_code,
                            rec["event_type"],
                            rec["actor"],
                            "Log only",
                            "Sample event. Configure NOTIFY_WEBHOOK_URL to deliver future events.",
                            json.dumps(card_json, ensure_ascii=False, indent=2),
                            rec["decision_at"] or rec["created_at"],
                        ),
                    )

                conn.execute(
                    "INSERT INTO portal_meta (key, value) VALUES ('demo_seeded_v1', '1')"
                )

            conn.commit()
            return db_secret
        except sqlite3.OperationalError as exc:
            last_err = exc
            if conn is not None:
                conn.rollback()
            time.sleep(0.15 * (attempt + 1))
        finally:
            if conn is not None:
                conn.close()

    raise RuntimeError(f"SQLite initialization failed: {last_err}")


def _init_azure_schema() -> str:
    db = AzureSqlConnection()
    try:
        # Serialize schema initialization and session secret creation across workers.
        schema = db.execute("""
            SET XACT_ABORT ON;
            DECLARE @result int;
            EXEC @result = sys.sp_getapplock
                @Resource = N'enterprise_access_portal_schema_v1',
                @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 10000;
            IF @result < 0 THROW 50001, N'Portal schema lock unavailable.', 1;

            IF OBJECT_ID(N'dbo.portal_meta', N'U') IS NULL
                CREATE TABLE dbo.portal_meta (
                    [key] nvarchar(128) PRIMARY KEY,
                    value nvarchar(max) NOT NULL
                );

            IF OBJECT_ID(N'dbo.access_requests', N'U') IS NULL
                CREATE TABLE dbo.access_requests (
                    id int IDENTITY(1,1) PRIMARY KEY,
                    request_code nvarchar(40) NOT NULL,
                    requester_email nvarchar(320) NOT NULL,
                    target_system nvarchar(180) NOT NULL,
                    resource_detail nvarchar(max) NOT NULL,
                    access_level nvarchar(100) NOT NULL,
                    duration nvarchar(80) NOT NULL,
                    priority nvarchar(80) NOT NULL,
                    justification nvarchar(max) NOT NULL,
                    status nvarchar(40) NOT NULL DEFAULT N'Pending',
                    decision_by nvarchar(320) NULL,
                    decision_at nvarchar(32) NULL,
                    decision_note nvarchar(max) NULL,
                    rejection_reason nvarchar(max) NULL,
                    created_at nvarchar(32) NOT NULL
                );

            IF COL_LENGTH(N'dbo.access_requests', 'decision_note') IS NULL
                ALTER TABLE dbo.access_requests ADD decision_note nvarchar(max) NULL;

            IF COL_LENGTH(N'dbo.access_requests', 'rejection_reason') IS NULL
                ALTER TABLE dbo.access_requests ADD rejection_reason nvarchar(max) NULL;

            IF NOT EXISTS (SELECT 1 FROM sys.indexes
                           WHERE object_id = OBJECT_ID(N'dbo.access_requests')
                             AND name = N'idx_access_requests_requester')
                CREATE INDEX idx_access_requests_requester ON dbo.access_requests(requester_email);

            IF OBJECT_ID(N'dbo.event_logs', N'U') IS NULL
                CREATE TABLE dbo.event_logs (
                    id int IDENTITY(1,1) PRIMARY KEY,
                    request_id int NOT NULL REFERENCES dbo.access_requests(id) ON DELETE CASCADE,
                    request_code nvarchar(40) NOT NULL,
                    event_type nvarchar(80) NOT NULL,
                    actor_email nvarchar(320) NOT NULL,
                    webhook_status nvarchar(80) NOT NULL,
                    webhook_detail nvarchar(max) NOT NULL,
                    adaptive_card_json nvarchar(max) NOT NULL,
                    created_at nvarchar(32) NOT NULL
                );
        """)
        try:
            while schema.nextset():
                pass
        finally:
            schema.close()
        row = db.execute("SELECT value FROM dbo.portal_meta WHERE [key] = 'session_secret'").fetchone()
        if row:
            secret = row["value"]
        else:
            secret = secrets.token_hex(32)
            db.execute("INSERT INTO dbo.portal_meta ([key], value) VALUES ('session_secret', ?)", (secret,))
        db.commit()
        return secret
    finally:
        db.close()


app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.environ.get("SECRET_KEY")
if DB_ENGINE == "sqlite":
    sqlite_secret = init_db_and_secret()
    app.secret_key = app.secret_key or sqlite_secret
else:
    # Initialize before Flask opens its session. Retry transient failures on the next request.
    azure_schema_ready = False
    azure_init_lock = Lock()
    flask_wsgi_app = app.wsgi_app

    def azure_wsgi_app(environ, start_response):
        global azure_schema_ready
        environ["portal.db_started"] = time.perf_counter()
        if not azure_schema_ready:
            with azure_init_lock:
                if not azure_schema_ready:
                    try:
                        azure_secret = _init_azure_schema()
                        app.secret_key = app.secret_key or azure_secret
                        azure_schema_ready = True
                    except Exception as exc:
                        logger.warning("Azure SQL schema initialization failed (%s).", type(exc).__name__)
                        environ["portal.db_unavailable"] = True
        return flask_wsgi_app(environ, start_response)

    app.wsgi_app = azure_wsgi_app


@app.before_request
def check_database_startup():
    if request.environ.get("portal.db_unavailable") and request.endpoint != "health":
        abort(503, description="Azure SQL is temporarily unavailable.")


# ---------------------------------------------------------------------------
# Microsoft Entra ID and authorization
# ---------------------------------------------------------------------------


def _parse_approver_emails() -> set[str]:
    raw = os.environ.get("APPROVER_EMAILS", "")
    return {item.strip().lower() for item in re.split(r"[,;]", raw) if item.strip()}


def _decode_easy_auth_principal(header_val: str) -> dict[str, Any]:
    if not header_val:
        return {}
    try:
        padded = header_val + "=" * (-len(header_val) % 4)
        raw_bytes = base64.b64decode(padded)
        data = json.loads(raw_bytes.decode("utf-8"))
        claims_map: dict[str, str] = {}
        for claim in data.get("claims", []):
            typ = claim.get("typ", "")
            val = claim.get("val", "")
            if typ and val and typ not in claims_map:
                claims_map[typ] = val
        return {
            "auth_typ": data.get("auth_typ", "aad"),
            "display_name": claims_map.get("name")
            or claims_map.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name")
            or "",
            "tenant_id": claims_map.get("http://schemas.microsoft.com/identity/claims/tenantid")
            or claims_map.get("tid")
            or "",
            "object_id": claims_map.get("http://schemas.microsoft.com/identity/claims/objectidentifier")
            or claims_map.get("oid")
            or "",
        }
    except Exception:
        return {}


def get_current_user() -> dict[str, Any]:
    """
    Read the authenticated identity from X-MS-CLIENT-PRINCIPAL-NAME.
    Local development can use DEV_USER_EMAIL or a demo identity.
    """
    principal_name = request.headers.get("X-MS-CLIENT-PRINCIPAL-NAME", "").strip()
    principal_header = request.headers.get("X-MS-CLIENT-PRINCIPAL", "").strip()
    principal_idp = request.headers.get("X-MS-CLIENT-PRINCIPAL-IDP", "").strip()
    claims_info = _decode_easy_auth_principal(principal_header)

    if principal_name:
        email = principal_name
        auth_source = "Microsoft Entra ID (Easy Auth)"
        easy_auth_active = True
    else:
        dev_email = "" if os.environ.get("WEBSITE_SITE_NAME") else os.environ.get("DEV_USER_EMAIL", "").strip()
        email = dev_email or "demo.kullanici@contoso.onmicrosoft.com"
        auth_source = "Local development" if dev_email else "Local demo"
        easy_auth_active = False

    approvers = _parse_approver_emails()
    is_approver = email.lower() in approvers and (easy_auth_active or not os.environ.get("WEBSITE_SITE_NAME"))

    return {
        "email": email,
        "display_name": claims_info.get("display_name") or email.split("@")[0],
        "is_approver": is_approver,
        "role_label": "Approver" if is_approver else "Requester",
        "auth_source": auth_source,
        "idp": principal_idp or claims_info.get("auth_typ") or ("aad" if easy_auth_active else "local"),
        "tenant_id": claims_info.get("tenant_id") or os.environ.get("GRAPH_TENANT_ID", ""),
        "object_id": claims_info.get("object_id") or request.headers.get("X-MS-CLIENT-PRINCIPAL-ID", ""),
        "easy_auth_active": easy_auth_active,
        "approver_count": len(approvers),
    }


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(24)
        session["csrf_token"] = token
    return token


def verify_csrf_token() -> None:
    expected = session.get("csrf_token", "")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    if not expected or not submitted or not secrets.compare_digest(expected, submitted):
        abort(400, description="Security verification failed. Refresh the page and try again.")


def approver_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user["is_approver"]:
            abort(403, description="This action requires the approver role.")
        return fn(*args, **kwargs)

    return wrapper


def _portal_base_url() -> str:
    return request.url_root.rstrip("/")


def _record_event_and_dispatch(
    db: DatabaseConnection,
    req_row: dict[str, Any],
    event_type: str,
    actor_email: str,
) -> tuple[str, str]:
    card_payload = build_teams_adaptive_card(
        event_type=event_type,
        req_row=req_row,
        actor_email=actor_email,
        portal_url=_portal_base_url(),
    )
    webhook_status, webhook_detail = dispatch_teams_webhook(card_payload)
    db.execute(
        """
        INSERT INTO event_logs (
            request_id, request_code, event_type, actor_email,
            webhook_status, webhook_detail, adaptive_card_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            req_row["id"],
            req_row["request_code"],
            event_type,
            actor_email,
            webhook_status,
            webhook_detail,
            json.dumps(card_payload, ensure_ascii=False, indent=2),
            _utc_now_iso(),
        ),
    )
    return webhook_status, webhook_detail


def _collect_architecture_status(user: dict[str, Any]) -> dict[str, Any]:
    webhook_configured = bool(os.environ.get("NOTIFY_WEBHOOK_URL", "").strip())
    graph_configured = all(
        bool(os.environ.get(k, "").strip())
        for k in ("GRAPH_TENANT_ID", "GRAPH_CLIENT_ID")
    )
    app_insights_configured = bool(
        os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING", "").strip()
        or os.environ.get("APPINSIGHTS_INSTRUMENTATIONKEY", "").strip()
    )
    key_vault_configured = bool(
        os.environ.get("KEY_VAULT_URI", "").strip()
        or any(
            "@Microsoft.KeyVault" in str(v)
            for v in os.environ.values()
        )
    )
    custom_secret_configured = bool(
        os.environ.get("FLASK_SECRET_KEY", "").strip()
        or os.environ.get("SECRET_KEY", "").strip()
    )
    azure_site_name = os.environ.get("WEBSITE_SITE_NAME", "").strip()
    azure_sku = os.environ.get("WEBSITE_SKU", "").strip() or "Linux App Service (B1 / Free)"

    db_size_kb = 0.0
    if DB_ENGINE == "sqlite" and os.path.exists(DB_PATH):
        db_size_kb = round(os.path.getsize(DB_PATH) / 1024.0, 1)

    return {
        "easy_auth_active": user["easy_auth_active"],
        "approver_count": user["approver_count"],
        "webhook_configured": webhook_configured,
        "graph_configured": graph_configured,
        "app_insights_configured": app_insights_configured,
        "key_vault_configured": key_vault_configured,
        "custom_secret_configured": custom_secret_configured,
        "azure_site_name": azure_site_name or "Local development",
        "azure_sku": azure_sku,
        "db_engine": DB_ENGINE,
        "db_size_kb": db_size_kb,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "uptime_sec": int(time.monotonic() - APP_START_TIME),
    }


# ---------------------------------------------------------------------------
# HTTP routes
# ---------------------------------------------------------------------------


@app.route("/health", methods=["GET"])
def health():
    """Report application and database health."""
    started = request.environ.get("portal.db_started", time.perf_counter())
    db_status = "ok"
    request_count = 0
    event_count = 0
    http_code = 200

    try:
        if request.environ.get("portal.db_unavailable"):
            raise RuntimeError("Azure SQL initialization failed.")
        db = get_db()
        request_count = db.execute("SELECT COUNT(*) AS total FROM access_requests").fetchone()["total"]
        event_count = db.execute("SELECT COUNT(*) AS total FROM event_logs").fetchone()["total"]
    except Exception as exc:
        logger.warning("Database health check failed (%s).", type(exc).__name__)
        db_status = "error"
        http_code = 503

    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    payload = {
        "status": "healthy" if http_code == 200 else "unhealthy",
        "service": "enterprise-access-portal",
        "version": APP_VERSION,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "timestamp_utc": _utc_now_iso(),
        "uptime_seconds": int(time.monotonic() - APP_START_TIME),
        "database": {
            "engine": DB_ENGINE,
            **({"path": os.path.basename(DB_PATH)} if DB_ENGINE == "sqlite" else {}),
            "status": db_status,
            "latency_ms": latency_ms,
            "requests_total": request_count,
            "events_total": event_count,
        },
        "integrations": {
            "entra_easy_auth_header_present": bool(
                request.headers.get("X-MS-CLIENT-PRINCIPAL-NAME", "").strip()
            ),
            "approvers_configured": len(_parse_approver_emails()),
            "teams_webhook": (
                "configured"
                if os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()
                else "ready_mode"
            ),
            "graph_api": (
                "configured"
                if os.environ.get("GRAPH_TENANT_ID", "").strip()
                and os.environ.get("GRAPH_CLIENT_ID", "").strip()
                else "ready_mode"
            ),
            "application_insights": (
                "configured"
                if os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING", "").strip()
                else "ready_mode"
            ),
        },
    }
    return jsonify(payload), http_code


ROLE_SECURITY_NOTES = dict(zip(ACCESS_LEVELS, (
    "Reader can view resources. Assign access at the required resource scope.",
    "Contributor can change and delete resources. Use the narrowest scope.",
    "Owner can manage resources and assign roles. Use a narrow scope and prefer PIM.",
    "Set a PIM activation limit and require MFA and approval.",
)))
DURATION_DAYS = dict(zip(DURATIONS[:3], (7, 30, 90)))
AUDIT_COLUMNS = (
    "id", "request_code", "requester_email", "target_system", "resource_detail",
    "access_level", "duration", "priority", "justification", "status", "decision_by",
    "decision_at", "decision_note", "rejection_reason", "created_at",
    "security_note", "duration_note", "estimated_end_utc",
)


def _access_timing(row: dict[str, Any]) -> dict[str, Any]:
    role_note = ROLE_SECURITY_NOTES.get(row["access_level"], "Verify the role and resource scope.")
    days = DURATION_DAYS.get(row["duration"])
    estimated_end = None
    if days:
        approved_at = row["decision_at"] if row["status"] == STATUS_APPROVED else None
        base = approved_at or row["created_at"]
        try:
            started = datetime.strptime(base, "%Y-%m-%d %H:%M:%S UTC")
            estimated_end = (started + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (TypeError, ValueError, OverflowError):
            pass
        basis = "approval" if approved_at else "request"
        duration_note = f"The {days}-day estimate uses the {basis} date."
        if row["status"] == STATUS_REJECTED:
            duration_note += " The date shown is hypothetical for a rejected request."
        if row["access_level"] == ACCESS_LEVELS[3]:
            duration_note += " The PIM policy sets the activation duration."
    elif row["duration"] == DURATIONS[3]:
        duration_note = "Permanent access requires justification and regular access reviews."
        if row["access_level"] == ACCESS_LEVELS[3]:
            duration_note += " PIM activations are time-limited even for permanent eligibility."
    else:
        duration_note = "Verify the requested duration."
    return {
        "security_note": role_note,
        "duration_note": duration_note,
        "estimated_end_utc": estimated_end,
    }


def _csv_cell(value: Any) -> Any:
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))
    ):
        return "'" + value
    return value


@app.route("/audit/export/<export_format>", methods=["GET"])
@approver_required
def audit_export(export_format: str):
    if export_format not in {"csv", "json"}:
        abort(404)

    rows = get_db().execute("SELECT * FROM access_requests ORDER BY id DESC").fetchall()
    records = []
    for row in rows:
        record = _request_view(row)
        record.update(_access_timing(record))
        records.append({column: record.get(column) for column in AUDIT_COLUMNS})

    if export_format == "json":
        response = jsonify(records)
    else:
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(AUDIT_COLUMNS)
        writer.writerows([_csv_cell(record[column]) for column in AUDIT_COLUMNS] for record in records)
        response = Response("\ufeff" + output.getvalue(), content_type="text/csv; charset=utf-8")

    response.headers["Content-Disposition"] = f'attachment; filename="portal-audit.{export_format}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/", methods=["GET"])
def index():
    user = get_current_user()
    db = get_db()

    requested_tab = request.args.get("tab", "requests").strip()
    allowed_tabs = {"requests", "teams", "architecture"} if user["is_approver"] else {"requests"}
    active_tab = requested_tab if requested_tab in allowed_tabs else "requests"

    status_filter = _request_value("status", request.args.get("status", "All").strip())
    search_query = request.args.get("q", "").strip()

    if user["is_approver"]:
        base_rows = db.execute(
            "SELECT * FROM access_requests ORDER BY id DESC"
        ).fetchall()
    else:
        base_rows = db.execute(
            """
            SELECT * FROM access_requests
            WHERE LOWER(requester_email) = LOWER(?)
            ORDER BY id DESC
            """,
            (user["email"],),
        ).fetchall()

    all_requests = [_request_view(row) for row in base_rows]

    kpi = {
        "total": len(all_requests),
        "pending": sum(1 for r in all_requests if r["status"] == STATUS_PENDING),
        "approved": sum(1 for r in all_requests if r["status"] == STATUS_APPROVED),
        "rejected": sum(1 for r in all_requests if r["status"] == STATUS_REJECTED),
    }

    filtered_requests = all_requests
    if status_filter in VALID_STATUSES:
        filtered_requests = [r for r in filtered_requests if r["status"] == status_filter]
    if search_query:
        q_lower = search_query.lower()
        filtered_requests = [
            r
            for r in filtered_requests
            if q_lower in r["request_code"].lower()
            or q_lower in r["requester_email"].lower()
            or q_lower in r["target_system"].lower()
            or q_lower in r["resource_detail"].lower()
            or q_lower in r["justification"].lower()
            or q_lower in (r["rejection_reason"] or "").lower()
        ]

    for row in filtered_requests:
        row.update(_access_timing(row))

    events: list[dict[str, Any]] = []
    if active_tab == "teams":
        event_rows = db.execute(
            "SELECT TOP (100) * FROM event_logs ORDER BY id DESC"
            if DB_ENGINE == "azure-sql"
            else "SELECT * FROM event_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()
        events = [_event_view(row) for row in event_rows]

    arch_status = _collect_architecture_status(user) if user["is_approver"] else {}

    return render_template_string(
        PORTAL_HTML,
        app_title=APP_TITLE,
        app_subtitle=APP_SUBTITLE,
        footer_label=FOOTER_LABEL,
        user=user,
        csrf_token=get_csrf_token(),
        active_tab=active_tab,
        compose=request.args.get("compose") == "1",
        kpi=kpi,
        requests_list=filtered_requests,
        status_filter=status_filter,
        search_query=search_query,
        target_systems=TARGET_SYSTEMS,
        access_levels=ACCESS_LEVELS,
        durations=DURATIONS,
        priorities=PRIORITIES,
        events=events,
        arch=arch_status,
    )


@app.route("/requests", methods=["POST"])
def create_request():
    verify_csrf_token()
    user = get_current_user()
    db = get_db()

    target_system = _request_value("target_system", request.form.get("target_system", "").strip())
    resource_detail = request.form.get("resource_detail", "").strip()
    access_level = _request_value("access_level", request.form.get("access_level", "").strip())
    duration = _request_value("duration", request.form.get("duration", "").strip())
    priority = _request_value("priority", request.form.get("priority", "").strip())
    justification = request.form.get("justification", "").strip()

    if target_system not in TARGET_SYSTEMS:
        target_system = TARGET_SYSTEMS[0]
    if access_level not in ACCESS_LEVELS:
        access_level = ACCESS_LEVELS[0]
    if duration not in DURATIONS:
        duration = DURATIONS[0]
    if priority not in PRIORITIES:
        priority = PRIORITIES[0]

    if not resource_detail or len(resource_detail) < 2:
        flash("Enter a resource, subscription, or Entra ID group name.", "error")
        return redirect(url_for("index", tab="requests", compose=1))

    if not justification or len(justification) < 10:
        flash("Enter a business justification of at least 10 characters.", "error")
        return redirect(url_for("index", tab="requests", compose=1))

    resource_detail = resource_detail[:180]
    justification = justification[:1000]
    created_at = _utc_now_iso()

    req_id = _insert_request(
        db,
        """
        INSERT INTO access_requests (
            request_code, requester_email, target_system, resource_detail,
            access_level, duration, priority, justification,
            status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "PENDING",
            user["email"],
            target_system,
            resource_detail,
            access_level,
            duration,
            priority,
            justification,
            STATUS_PENDING,
            created_at,
        ),
    )
    req_code = _format_request_code(req_id)
    db.execute(
        "UPDATE access_requests SET request_code = ? WHERE id = ?",
        (req_code, req_id),
    )

    row_dict = dict(
        db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    )
    webhook_status, _ = _record_event_and_dispatch(
        db=db,
        req_row=row_dict,
        event_type="REQUEST_CREATED",
        actor_email=user["email"],
    )
    db.commit()

    logger.info("Access request created: %s by %s (webhook=%s)", req_code, user["email"], webhook_status)
    flash(
        f"Request {req_code} submitted. Teams delivery: {webhook_status}.",
        "success",
    )
    return redirect(url_for("index", tab="requests"))


@app.route("/requests/<int:req_id>/approve", methods=["POST"])
@approver_required
def approve_request(req_id: int):
    verify_csrf_token()
    user = get_current_user()
    db = get_db()

    row = db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    if not row:
        abort(404, description="Request not found.")
    current_status = _request_value("status", row["status"])
    if current_status != STATUS_PENDING:
        flash(f"{row['request_code']} is already {current_status.lower()}.", "error")
        return redirect(url_for("index", tab="requests"))

    decision_note = request.form.get("decision_note", "").strip()[:500] or None
    decision_at = _utc_now_iso()

    decision = db.execute(
        """
        UPDATE access_requests
        SET status = ?, decision_by = ?, decision_at = ?, decision_note = ?, rejection_reason = NULL
        WHERE id = ? AND status = ?
        """,
        (STATUS_APPROVED, user["email"], decision_at, decision_note, req_id, row["status"]),
    )
    if decision.rowcount != 1:
        flash("Someone else already updated this request. Refresh to view the latest status.", "error")
        return redirect(url_for("index", tab="requests"))


    updated_row = dict(
        db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    )
    webhook_status, _ = _record_event_and_dispatch(
        db=db,
        req_row=updated_row,
        event_type="REQUEST_APPROVED",
        actor_email=user["email"],
    )
    db.commit()

    logger.info("Access request approved: %s by %s", updated_row["request_code"], user["email"])
    flash(
        f"{updated_row['request_code']} approved. Teams delivery: {webhook_status}.",
        "success",
    )
    return redirect(url_for("index", tab="requests"))


@app.route("/requests/<int:req_id>/reject", methods=["POST"])
@approver_required
def reject_request(req_id: int):
    verify_csrf_token()
    user = get_current_user()
    db = get_db()

    row = db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    if not row:
        abort(404, description="Request not found.")
    current_status = _request_value("status", row["status"])
    if current_status != STATUS_PENDING:
        flash(f"{row['request_code']} is already {current_status.lower()}.", "error")
        return redirect(url_for("index", tab="requests"))

    rejection_reason = request.form.get("rejection_reason", "").strip()[:600]
    if not rejection_reason or len(rejection_reason) < 5:
        flash("Enter a rejection reason of at least five characters.", "error")
        return redirect(url_for("index", tab="requests"))

    decision_at = _utc_now_iso()
    decision = db.execute(
        """
        UPDATE access_requests
        SET status = ?, decision_by = ?, decision_at = ?, rejection_reason = ?, decision_note = NULL
        WHERE id = ? AND status = ?
        """,
        (STATUS_REJECTED, user["email"], decision_at, rejection_reason, req_id, row["status"]),
    )
    if decision.rowcount != 1:
        flash("Someone else already updated this request. Refresh to view the latest status.", "error")
        return redirect(url_for("index", tab="requests"))


    updated_row = dict(
        db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    )
    webhook_status, _ = _record_event_and_dispatch(
        db=db,
        req_row=updated_row,
        event_type="REQUEST_REJECTED",
        actor_email=user["email"],
    )
    db.commit()

    logger.info("Access request rejected: %s by %s", updated_row["request_code"], user["email"])
    flash(
        f"{updated_row['request_code']} rejected. Teams delivery: {webhook_status}.",
        "success",
    )
    return redirect(url_for("index", tab="requests"))


@app.route("/events/<int:event_id>/replay", methods=["POST"])
@approver_required
def replay_event_webhook(event_id: int):
    verify_csrf_token()
    db = get_db()
    ev = db.execute("SELECT * FROM event_logs WHERE id = ?", (event_id,)).fetchone()
    if not ev:
        abort(404, description="Event not found.")

    payload = json.loads(ev["adaptive_card_json"])
    webhook_status, webhook_detail = dispatch_teams_webhook(payload)

    db.execute(
        """
        UPDATE event_logs
        SET webhook_status = ?, webhook_detail = ?
        WHERE id = ?
        """,
        (webhook_status, f"[Replay · {_utc_now_iso()}] {webhook_detail}", event_id),
    )
    db.commit()

    flash(f"{ev['request_code']} Teams delivery: {webhook_status}", "success")
    return redirect(url_for("index", tab="teams"))


# ---------------------------------------------------------------------------
# Portal template
# ---------------------------------------------------------------------------

PORTAL_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{{ app_title }}</title>
  <style>
    :root {
      --navy-950: #071324;
      --navy-900: #0B1F3A;
      --azure-800: #0F3566;
      --azure-600: #0078D4;
      --azure-700: #106EBE;
      --azure-50: #EFF6FC;
      --bg-page: #F3F6FA;
      --surface: #FFFFFF;
      --border: #E2E8F0;
      --border-strong: #CBD5E1;
      --text-primary: #0F172A;
      --text-secondary: #475569;
      --text-muted: #64748B;
      --emerald-bg: #ECFDF5;
      --emerald-text: #065F46;
      --emerald-border: #A7F3D0;
      --amber-bg: #FFFBEB;
      --amber-text: #92400E;
      --amber-border: #FDE68A;
      --rose-bg: #FEF2F2;
      --rose-text: #991B1B;
      --rose-border: #FECACA;
      --slate-bg: #F1F5F9;
      --radius-lg: 12px;
      --radius-md: 8px;
      --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
      --shadow-md: 0 4px 14px rgba(15, 23, 42, 0.07);
      --font-sans: "Segoe UI", -apple-system, BlinkMacSystemFont, "Inter", Roboto, Helvetica, Arial, sans-serif;
      --font-mono: "Cascadia Code", "Fira Code", "SFMono-Regular", Consolas, "Liberation Mono", monospace;
    }

    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      min-height: 100%;
      font-family: var(--font-sans);
      background-color: var(--bg-page);
      color: var(--text-primary);
      -webkit-font-smoothing: antialiased;
    }

    body {
      display: flex;
      flex-direction: column;
      min-height: 100vh;
    }

    /* Header */
    .topbar {
      background: linear-gradient(125deg, var(--navy-950) 0%, var(--navy-900) 48%, var(--azure-800) 100%);
      color: #FFFFFF;
      border-bottom: 1px solid rgba(255, 255, 255, 0.12);
      box-shadow: 0 2px 12px rgba(7, 19, 36, 0.25);
    }

    .topbar-inner {
      max-width: 1440px;
      margin: 0 auto;
      padding: 16px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
    }

    .brand-group {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .brand-logo {
      width: 42px;
      height: 42px;
      border-radius: 10px;
      background: linear-gradient(135deg, #0078D4 0%, #50E6FF 100%);
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 4px 12px rgba(0, 120, 212, 0.35);
      flex-shrink: 0;
    }

    .brand-title {
      margin: 0;
      font-size: 1.15rem;
      font-weight: 700;
      letter-spacing: -0.01em;
      color: #FFFFFF;
    }

    .brand-subtitle {
      margin: 3px 0 0;
      font-size: 0.8rem;
      color: #BAE6FD;
      font-weight: 500;
      letter-spacing: 0.01em;
    }

    .user-panel {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }

    .user-chip {
      display: flex;
      align-items: center;
      gap: 10px;
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.16);
      padding: 7px 14px;
      border-radius: 999px;
    }

    .user-avatar {
      width: 26px;
      height: 26px;
      border-radius: 50%;
      background: rgba(80, 230, 255, 0.22);
      border: 1px solid rgba(80, 230, 255, 0.45);
      color: #E0F2FE;
      font-size: 0.75rem;
      font-weight: 700;
      display: flex;
      align-items: center;
      justify-content: center;
      text-transform: uppercase;
    }

    .user-meta {
      display: flex;
      flex-direction: column;
      line-height: 1.2;
    }

    .user-email {
      font-size: 0.84rem;
      font-weight: 600;
      color: #FFFFFF;
    }

    .user-auth-source {
      font-size: 0.68rem;
      color: #94A3B8;
    }

    .role-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 6px 13px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }

    .role-badge.approver {
      background: linear-gradient(135deg, #F59E0B 0%, #D97706 100%);
      color: #071324;
      box-shadow: 0 2px 10px rgba(245, 158, 11, 0.35);
    }

    .role-badge.user {
      background: rgba(255, 255, 255, 0.14);
      color: #E2E8F0;
      border: 1px solid rgba(255, 255, 255, 0.24);
    }

    /* Navigation */
    .tabbar-wrap {
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }

    .tabbar {
      max-width: 1440px;
      margin: 0 auto;
      padding: 0 28px;
      display: flex;
      gap: 6px;
      overflow-x: auto;
    }

    .tab-link {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 14px 18px;
      font-size: 0.9rem;
      font-weight: 600;
      color: var(--text-secondary);
      text-decoration: none;
      border-bottom: 3px solid transparent;
      white-space: nowrap;
      transition: color 0.15s ease, border-color 0.15s ease, background 0.15s ease;
    }

    .tab-link:hover {
      color: var(--azure-600);
      background: #F8FAFC;
    }

    .tab-link.active {
      color: var(--azure-600);
      border-bottom-color: var(--azure-600);
    }

    /* Main container */
    .main {
      flex: 1;
      max-width: 1440px;
      width: 100%;
      margin: 0 auto;
      padding: 24px 28px 36px;
    }

    /* Flash messages */
    .flash-stack {
      display: flex;
      flex-direction: column;
      gap: 10px;
      margin-bottom: 18px;
    }

    .flash {
      padding: 12px 16px;
      border-radius: var(--radius-md);
      font-size: 0.88rem;
      font-weight: 500;
      display: flex;
      align-items: center;
      justify-content: space-between;
      border: 1px solid transparent;
      box-shadow: var(--shadow-sm);
    }

    .flash.success {
      background: var(--emerald-bg);
      color: var(--emerald-text);
      border-color: var(--emerald-border);
    }

    .flash.error {
      background: var(--rose-bg);
      color: var(--rose-text);
      border-color: var(--rose-border);
    }

    /* Request summary cards */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 16px;
      margin-bottom: 22px;
    }

    .kpi-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 18px 20px;
      box-shadow: var(--shadow-sm);
      position: relative;
      overflow: hidden;
    }

    .kpi-card::before {
      content: "";
      position: absolute;
      top: 0;
      left: 0;
      right: 0;
      height: 3px;
      background: var(--azure-600);
    }

    .kpi-card.pending::before { background: #F59E0B; }
    .kpi-card.approved::before { background: #10B981; }
    .kpi-card.rejected::before { background: #EF4444; }

    .kpi-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 10px;
    }

    .kpi-label {
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .kpi-icon {
      width: 30px;
      height: 30px;
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 0.9rem;
      background: var(--azure-50);
      color: var(--azure-600);
    }

    .kpi-card.pending .kpi-icon { background: var(--amber-bg); color: #D97706; }
    .kpi-card.approved .kpi-icon { background: var(--emerald-bg); color: #059669; }
    .kpi-card.rejected .kpi-icon { background: var(--rose-bg); color: #DC2626; }

    .kpi-value {
      font-size: 2rem;
      font-weight: 700;
      line-height: 1.1;
      font-variant-numeric: tabular-nums;
      color: var(--text-primary);
    }

    /* Request layout */
    .workspace-grid {
      display: grid;
      grid-template-columns: 375px minmax(0, 1fr);
      gap: 20px;
      align-items: start;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
      overflow: hidden;
    }

    .card-header {
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      background: #FAFBFD;
    }

    .card-title {
      margin: 0;
      font-size: 0.98rem;
      font-weight: 700;
      color: var(--text-primary);
    }

    .card-subtitle {
      margin: 2px 0 0;
      font-size: 0.78rem;
      color: var(--text-muted);
    }

    .card-body {
      padding: 20px;
    }

    /* Form controls */
    .form-group {
      margin-bottom: 14px;
    }

    .form-row-2 {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
    }

    label {
      display: block;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--text-secondary);
      margin-bottom: 6px;
    }

    input[type="text"],
    select,
    textarea {
      width: 100%;
      padding: 9px 12px;
      border: 1px solid var(--border-strong);
      border-radius: var(--radius-md);
      font-family: var(--font-sans);
      font-size: 0.88rem;
      color: var(--text-primary);
      background: #FFFFFF;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }

    input[type="text"]:focus,
    select:focus,
    textarea:focus {
      outline: none;
      border-color: var(--azure-600);
      box-shadow: 0 0 0 3px rgba(0, 120, 212, 0.14);
    }

    textarea {
      resize: vertical;
      min-height: 88px;
    }

    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 9px 16px;
      border-radius: var(--radius-md);
      font-family: var(--font-sans);
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid transparent;
      text-decoration: none;
      transition: background 0.15s ease, border-color 0.15s ease, transform 0.05s ease;
    }

    .btn:active { transform: translateY(1px); }

    .btn-primary {
      background: var(--azure-600);
      color: #FFFFFF;
      width: 100%;
      padding: 11px 16px;
    }
    .btn-primary:hover { background: var(--azure-700); }

    .btn-secondary {
      background: #FFFFFF;
      color: var(--text-primary);
      border-color: var(--border-strong);
    }
    .btn-secondary:hover { background: #F8FAFC; }

    .btn-approve {
      background: var(--emerald-bg);
      color: var(--emerald-text);
      border-color: var(--emerald-border);
      padding: 6px 11px;
      font-size: 0.78rem;
    }
    .btn-approve:hover { background: #D1FAE5; }

    .btn-reject {
      background: var(--rose-bg);
      color: var(--rose-text);
      border-color: var(--rose-border);
      padding: 6px 11px;
      font-size: 0.78rem;
    }
    .btn-reject:hover { background: #FEE2E2; }

    /* Filters and table */
    .filter-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 12px 20px;
      border-bottom: 1px solid var(--border);
      background: #FFFFFF;
    }

    .filter-pills {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
    }

    .pill {
      padding: 5px 12px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      text-decoration: none;
      color: var(--text-secondary);
      background: var(--slate-bg);
      border: 1px solid transparent;
    }

    .pill:hover { background: #E2E8F0; }
    .pill.active {
      background: var(--azure-600);
      color: #FFFFFF;
    }

    .search-form {
      display: flex;
      gap: 6px;
      align-items: center;
    }

    .search-input {
      width: 220px !important;
      padding: 6px 10px !important;
      font-size: 0.82rem !important;
    }

    .table-wrap {
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.84rem;
    }

    thead th {
      text-align: left;
      padding: 11px 14px;
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      background: #F8FAFC;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }

    tbody td {
      padding: 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }

    tbody tr:hover {
      background: #FAFCFF;
    }

    tbody tr:last-child td {
      border-bottom: none;
    }

    .mono {
      font-family: var(--font-mono);
      font-size: 0.78rem;
    }

    .req-code {
      font-family: var(--font-mono);
      font-weight: 700;
      font-size: 0.8rem;
      color: var(--azure-800);
    }

    .sub-text {
      display: block;
      font-size: 0.75rem;
      color: var(--text-muted);
      margin-top: 3px;
    }

    .status-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      border: 1px solid transparent;
      white-space: nowrap;
    }

    .status-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
    }

    .status-pending {
      background: var(--amber-bg);
      color: var(--amber-text);
      border-color: var(--amber-border);
    }
    .status-pending .status-dot { background: #F59E0B; }

    .status-approved {
      background: var(--emerald-bg);
      color: var(--emerald-text);
      border-color: var(--emerald-border);
    }
    .status-approved .status-dot { background: #10B981; }

    .status-rejected {
      background: var(--rose-bg);
      color: var(--rose-text);
      border-color: var(--rose-border);
    }
    .status-rejected .status-dot { background: #EF4444; }

    .priority-tag {
      display: inline-block;
      font-size: 0.7rem;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 4px;
      background: var(--slate-bg);
      color: var(--text-secondary);
      margin-top: 4px;
    }

    .priority-tag.urgent { background: #FEE2E2; color: #991B1B; }
    .priority-tag.high { background: #FEF3C7; color: #92400E; }

    .decision-box {
      margin-top: 6px;
      padding: 8px 10px;
      border-radius: 6px;
      font-size: 0.76rem;
      line-height: 1.4;
    }

    .decision-box.rejected {
      background: #FFF5F5;
      border-left: 3px solid #EF4444;
      color: #7F1D1D;
    }

    .decision-box.approved {
      background: #F0FDF4;
      border-left: 3px solid #10B981;
      color: #14532D;
    }

    .action-stack {
      display: flex;
      gap: 6px;
      flex-wrap: nowrap;
    }

    /* Teams activity */
    .teams-grid {
      display: grid;
      grid-template-columns: 420px minmax(0, 1fr);
      gap: 20px;
      align-items: start;
    }

    .event-list {
      max-height: 680px;
      overflow-y: auto;
    }

    .event-item {
      padding: 14px 18px;
      border-bottom: 1px solid var(--border);
      cursor: pointer;
      transition: background 0.12s ease;
    }

    .event-item:hover { background: #F8FAFC; }
    .event-item.selected {
      background: var(--azure-50);
      border-left: 4px solid var(--azure-600);
      padding-left: 14px;
    }

    .event-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 6px;
    }

    .event-badge {
      font-size: 0.7rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 4px;
      text-transform: uppercase;
    }

    .event-badge.create { background: #DBEAFE; color: #1E40AF; }
    .event-badge.approve { background: #D1FAE5; color: #065F46; }
    .event-badge.reject { background: #FEE2E2; color: #991B1B; }

    .webhook-pill {
      font-size: 0.72rem;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--slate-bg);
      color: var(--text-secondary);
    }

    .webhook-pill.sent { background: var(--emerald-bg); color: var(--emerald-text); }
    .webhook-pill.ready { background: var(--azure-50); color: var(--azure-700); }
    .webhook-pill.err { background: var(--rose-bg); color: var(--rose-text); }

    .json-viewer {
      background: #0B1220;
      color: #E2E8F0;
      font-family: var(--font-mono);
      font-size: 0.79rem;
      line-height: 1.55;
      padding: 18px;
      border-radius: var(--radius-md);
      overflow-x: auto;
      max-height: 520px;
      margin: 0;
      border: 1px solid #1E293B;
    }

    .teams-preview-shell {
      background: #F5F5F5;
      border: 1px solid #E1DFDD;
      border-radius: 10px;
      padding: 18px;
    }

    .teams-card-mock {
      background: #FFFFFF;
      border: 1px solid #E1DFDD;
      border-left: 4px solid #6264A7;
      border-radius: 8px;
      padding: 16px 18px;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.05);
    }

    .teams-card-kicker {
      font-size: 0.7rem;
      font-weight: 700;
      color: #6264A7;
      letter-spacing: 0.04em;
    }

    .teams-card-title {
      font-size: 1.05rem;
      font-weight: 700;
      margin: 4px 0 12px;
      color: #242424;
    }

    .teams-facts {
      display: grid;
      grid-template-columns: 140px 1fr;
      gap: 6px 12px;
      font-size: 0.82rem;
      margin-bottom: 12px;
    }

    .teams-fact-k { color: #616161; font-weight: 600; }
    .teams-fact-v { color: #242424; word-break: break-word; }

    /* Architecture */
    .arch-banner {
      background: linear-gradient(120deg, #0B1F3A 0%, #103A70 100%);
      color: #FFFFFF;
      border-radius: var(--radius-lg);
      padding: 22px 24px;
      margin-bottom: 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
      box-shadow: var(--shadow-md);
    }

    .arch-flow {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .flow-node {
      background: rgba(255, 255, 255, 0.1);
      border: 1px solid rgba(255, 255, 255, 0.2);
      padding: 8px 12px;
      border-radius: 8px;
      font-size: 0.78rem;
      font-weight: 600;
      color: #E0F2FE;
    }

    .flow-arrow { color: #50E6FF; font-weight: 700; }

    .arch-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 18px;
      margin-bottom: 20px;
    }

    .arch-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 20px;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .arch-card-top {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 10px;
    }

    .arch-card h3 {
      margin: 0;
      font-size: 0.96rem;
      color: var(--text-primary);
    }

    .arch-card p {
      margin: 0;
      font-size: 0.83rem;
      color: var(--text-secondary);
      line-height: 1.5;
    }

    .arch-meta-list {
      margin: 0;
      padding: 0;
      list-style: none;
      border-top: 1px solid var(--border);
      padding-top: 10px;
      font-size: 0.78rem;
      color: var(--text-secondary);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .arch-meta-list li {
      display: flex;
      justify-content: space-between;
      gap: 8px;
    }

    /* Modal */
    .modal-card {
      background: #FFFFFF;
      border-radius: var(--radius-lg);
      width: 100%;
      max-width: 480px;
      box-shadow: 0 20px 50px rgba(15, 23, 42, 0.28);
      overflow: hidden;
      border: 1px solid var(--border);
    }

    .modal-header {
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .modal-header h3 { margin: 0; font-size: 1rem; }

    .modal-close {
      background: none;
      border: none;
      font-size: 1.25rem;
      cursor: pointer;
      color: var(--text-muted);
    }

    .modal-body { padding: 20px; }

    .modal-footer {
      padding: 14px 20px;
      background: #F8FAFC;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: flex-end;
      gap: 10px;
    }

    .chip-row {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }

    .reason-chip {
      font-size: 0.74rem;
      padding: 4px 9px;
      border-radius: 999px;
      border: 1px solid var(--border-strong);
      background: #F8FAFC;
      color: var(--text-secondary);
      cursor: pointer;
    }
    .reason-chip:hover { border-color: var(--azure-600); color: var(--azure-600); }

    /* Footer */
    .footer {
      background: var(--surface);
      border-top: 1px solid var(--border);
      margin-top: auto;
    }

    .footer-inner {
      max-width: 1440px;
      margin: 0 auto;
      padding: 14px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
      font-size: 0.8rem;
      color: var(--text-muted);
    }

    .footer-right {
      display: flex;
      align-items: center;
      gap: 14px;
      flex-wrap: wrap;
    }

    .version-tag {
      font-family: var(--font-mono);
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--text-secondary);
      background: var(--slate-bg);
      padding: 5px 11px;
      border-radius: 6px;
      border: 1px solid var(--border);
    }

    .btn-logout {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 6px 14px;
      border-radius: 6px;
      font-size: 0.8rem;
      font-weight: 600;
      text-decoration: none;
      color: #991B1B;
      background: #FEF2F2;
      border: 1px solid #FECACA;
      transition: background 0.15s ease;
    }

    .btn-logout:hover { background: #FEE2E2; }

    .empty-state {
      text-align: center;
      padding: 42px 20px;
      color: var(--text-muted);
      font-size: 0.9rem;
    }

    .skip-link {
      position: absolute;
      z-index: 3;
      left: 16px;
      top: 12px;
      transform: translateY(-150%);
      background: #fff;
      color: var(--text-primary);
      padding: 10px 16px;
      border-radius: 8px;
    }

    .skip-link:focus { transform: none; }
    :focus-visible { outline: 3px solid #2d76eb; outline-offset: 3px; }

    .topbar {
      background: #101d34;
      box-shadow: none;
    }

    .topbar-inner, .tabbar, .main, .footer-inner { max-width: 1380px; }
    .main { padding-top: 30px; }
    .footer-inner { justify-content: flex-end; }

    .workspace-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px 28px;
      margin-bottom: 22px;
    }

    .workspace-header h2 {
      margin: 0;
      font-size: clamp(1.85rem, 4vw, 2.7rem);
      line-height: 1.1;
      letter-spacing: -0.048em;
    }

    .workspace-header p {
      color: var(--text-secondary);
      font-size: 0.94rem;
      margin: 9px 0 0;
    }

    .workspace-action {
      background: #1554ce;
      color: #fff;
      min-height: 42px;
      padding-inline: 16px;
    }

    .workspace-action:hover { background: #103f9f; }
    .workspace-action span { font-size: 1.3em; line-height: 1; }
    .kpi-grid { gap: 14px; margin-bottom: 24px; }
    .kpi-card { padding: 15px 18px; }
    .kpi-card::before { display: none; }
    .kpi-value { font-variant-numeric: tabular-nums; }
    .workspace-grid { grid-template-columns: minmax(0, 1fr); }
    .request-list-header { flex-wrap: wrap; }
    .request-list-header .card-title { font-size: 1.18rem; }

    .export-menu { position: relative; }
    .export-menu summary { list-style: none; }
    .export-menu summary::-webkit-details-marker { display: none; }
    .export-menu summary::after { content: "▾"; margin-left: 4px; }

    .export-options {
      position: absolute;
      inset: calc(100% + 6px) 0 auto auto;
      min-width: 168px;
      padding: 5px;
      z-index: 2;
      background: #fff;
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      box-shadow: var(--shadow-md);
    }

    .export-options a {
      display: block;
      border-radius: 5px;
      padding: 9px 12px;
      color: var(--text-primary);
      font-size: 0.84rem;
      text-decoration: none;
    }

    .export-options a:hover, .export-options a:focus-visible { background: var(--azure-50); }
    .request-table td { overflow-wrap: anywhere; }
    .request-table .req-code { white-space: nowrap; }
    .justification-cell { max-width: 250px; }
    .decision-cell { min-width: 165px; }
    .request-table summary { cursor: pointer; color: var(--azure-800); }
    .request-table details p { margin-block: 5px; }

    .request-dialog, .decision-dialog {
      width: min(560px, calc(100% - 32px));
      max-height: calc(100dvh - 32px);
      padding: 0;
      color: var(--text-primary);
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      box-shadow: 0 20px 65px rgba(7, 19, 36, 0.24);
    }

    .request-dialog::backdrop, .decision-dialog::backdrop { background: rgb(7 19 36 / 63%); }
    .decision-dialog .modal-card { width: 100%; max-width: none; border: 0; box-shadow: none; }
    .composer-actions { display: flex; justify-content: flex-end; gap: 8px; }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    button.event-item { display: block; width: 100%; text-align: left; font: inherit; }

    @media (max-width: 760px) {
      .request-table thead {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip-path: inset(50%);
      }

      .request-table tbody, .request-table tr { display: block; }
      .request-table tbody tr { border-top: 1px solid var(--border); padding: 8px 0; }
      .request-table tbody tr:first-child { border-top: 0; }
      .request-table tbody td {
        display: block;
        border: 0;
        min-width: 0;
        max-width: none;
        padding: 6px 16px;
      }

      .request-table td::before {
        display: block;
        content: attr(data-label);
        color: var(--text-muted);
        font-size: 0.71rem;
        font-weight: 700;
        margin-bottom: 2px;
      }

      .request-table td:last-child:not(:has(button)) { padding-bottom: 0; }
      .request-table td[data-label="Actions"]:not(:has(button)) { display: none; }
      .search-form { width: 100%; }
      .search-form .search-input { flex: 1; min-width: 0; }
      .topbar-inner { gap: 12px; }
      .user-email { overflow-wrap: anywhere; }
    }

    @media (max-width: 1120px) {
      .teams-grid {
        grid-template-columns: 1fr;
      }
      .arch-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    @media (max-width: 720px) {
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .arch-grid { grid-template-columns: 1fr; }
      .topbar-inner, .tabbar, .main, .footer-inner { padding-left: 16px; padding-right: 16px; }
    }
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to content</a>
  <!-- Header -->
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand-group">
        <div class="brand-logo" aria-hidden="true">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/>
            <path d="M9 12l2 2 4-4"/>
          </svg>
        </div>
        <div>
          <h1 class="brand-title">{{ app_title }}</h1>
          <p class="brand-subtitle">{{ app_subtitle }}</p>
        </div>
      </div>

      <div class="user-panel">
        <div class="user-chip">
          <div class="user-avatar">{{ user.display_name[:2] }}</div>
          <div class="user-meta">
            <span class="user-email">{{ user.email }}</span>
            <span class="user-auth-source">{{ user.auth_source }}</span>
          </div>
        </div>
        {% if user.is_approver %}
          <span class="role-badge approver">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <path d="M12 2l3 6 6 .9-4.5 4.4 1 6.2L12 16.5 6.5 19.5l1-6.2L3 8.9 9 8z"/>
            </svg>
            Approver
          </span>
        {% else %}
          <span class="role-badge user">Requester</span>
        {% endif %}
      </div>
    </div>
  </header>

  <!-- Navigation -->
  <nav class="tabbar-wrap" aria-label="Portal navigation">
    <div class="tabbar">
      <a href="{{ url_for('index', tab='requests') }}" class="tab-link {% if active_tab == 'requests' %}active{% endif %}" {% if active_tab == 'requests' %}aria-current="page"{% endif %}>
        Requests
      </a>
      {% if user.is_approver %}
        <a href="{{ url_for('index', tab='teams') }}" class="tab-link {% if active_tab == 'teams' %}active{% endif %}" {% if active_tab == 'teams' %}aria-current="page"{% endif %}>
          Teams activity
        </a>
        <a href="{{ url_for('index', tab='architecture') }}" class="tab-link {% if active_tab == 'architecture' %}active{% endif %}" {% if active_tab == 'architecture' %}aria-current="page"{% endif %}>
          Architecture
        </a>
      {% endif %}
    </div>
  </nav>

  <!-- Main content -->
  <main class="main" id="main-content">
    {% with messages = get_flashed_messages(with_categories=true) %}
      {% if messages %}
        <div class="flash-stack" role="status">
          {% for category, msg in messages %}
            <div class="flash {{ category }}">{{ msg }}</div>
          {% endfor %}
        </div>
      {% endif %}
    {% endwith %}

    {% if active_tab == 'requests' %}
      <section class="workspace-header" aria-labelledby="workspace-title">
        <div>
          <h2 id="workspace-title">{{ 'Access requests' if user.is_approver else 'My access requests' }}</h2>
          <p>{{ 'Review requests and manage decisions across your organization.' if user.is_approver
                 else 'Request access to cloud resources and track your approvals.' }}</p>
        </div>
        <button class="btn workspace-action" type="button" id="new-request-button">
          <span aria-hidden="true">+</span> New request
        </button>
      </section>

      <!-- Request summary -->
      <section class="kpi-grid" aria-label="Request summary">
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">Total requests</span>
            <span class="kpi-icon">Σ</span>
          </div>
          <div class="kpi-value">{{ kpi.total }}</div>
        </div>
        <div class="kpi-card pending">
          <div class="kpi-head">
            <span class="kpi-label">Pending</span>
            <span class="kpi-icon">◷</span>
          </div>
          <div class="kpi-value">{{ kpi.pending }}</div>
        </div>
        <div class="kpi-card approved">
          <div class="kpi-head">
            <span class="kpi-label">Approved</span>
            <span class="kpi-icon">✓</span>
          </div>
          <div class="kpi-value">{{ kpi.approved }}</div>
        </div>
        <div class="kpi-card rejected">
          <div class="kpi-head">
            <span class="kpi-label">Rejected</span>
            <span class="kpi-icon">✕</span>
          </div>
          <div class="kpi-value">{{ kpi.rejected }}</div>
        </div>
      </section>

      <dialog class="request-dialog" id="request-dialog" aria-labelledby="composer-title">
        <div class="card-header">
          <h2 class="card-title" id="composer-title">New access request</h2>
          <button type="button" class="modal-close" aria-label="Close" data-close-composer>×</button>
        </div>
        <div class="card-body">
            <form method="POST" action="{{ url_for('create_request') }}">
              <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />

              <div class="form-group">
                <label for="target_system">Target system</label>
                <select id="target_system" name="target_system" required autofocus>
                  {% for sys_opt in target_systems %}
                    <option value="{{ sys_opt }}">{{ sys_opt }}</option>
                  {% endfor %}
                </select>
              </div>

              <div class="form-group">
                <label for="resource_detail">Resource, subscription, or Entra ID group</label>
                <input
                  id="resource_detail"
                  name="resource_detail"
                  type="text"
                  minlength="2"
                  maxlength="180"
                  placeholder="e.g. sub-prod-emea / SG-Cloud-Platform"
                  required
                />
              </div>

              <div class="form-row-2">
                <div class="form-group">
                  <label for="access_level">Access role</label>
                  <select id="access_level" name="access_level" required>
                    {% for lvl in access_levels %}
                      <option value="{{ lvl }}">{{ lvl }}</option>
                    {% endfor %}
                  </select>
                </div>
                <div class="form-group">
                  <label for="duration">Duration</label>
                  <select id="duration" name="duration" required>
                    {% for dur in durations %}
                      <option value="{{ dur }}">{{ dur }}</option>
                    {% endfor %}
                  </select>
                </div>
              </div>

              <div class="form-group">
                <label for="priority">Priority</label>
                <select id="priority" name="priority" required>
                  {% for pri in priorities %}
                    <option value="{{ pri }}">{{ pri }}</option>
                  {% endfor %}
                </select>
              </div>

              <div class="form-group">
                <label for="justification">Business justification</label>
                <textarea
                  id="justification"
                  name="justification"
                  minlength="10"
                  maxlength="1000"
                  placeholder="Explain why access is needed and include a ticket reference if available."
                  required
                ></textarea>
              </div>

              <div class="composer-actions">
                <button type="button" class="btn btn-secondary" data-close-composer>Cancel</button>
                <button type="submit" class="btn workspace-action">Submit request</button>
              </div>
            </form>
        </div>
      </dialog>
      <script>
        const composer = document.getElementById("request-dialog");
        document.getElementById("new-request-button").addEventListener("click", () => composer.showModal());
        composer.querySelectorAll("[data-close-composer]").forEach((button) => {
          button.addEventListener("click", () => composer.close());
        });
        {% if compose %}composer.showModal();{% endif %}
      </script>

      <section class="workspace-grid" aria-labelledby="request-list-title">
        <div class="card">
          <div class="card-header request-list-header">
            <h2 class="card-title" id="request-list-title">{{ 'Request queue' if user.is_approver else 'Request history' }}</h2>
            {% if user.is_approver %}
              <details class="export-menu">
                <summary class="btn btn-secondary">Export audit data</summary>
                <div class="export-options" aria-label="Download all requests">
                  <a href="{{ url_for('audit_export', export_format='csv') }}">Download CSV</a>
                  <a href="{{ url_for('audit_export', export_format='json') }}">Download JSON</a>
                </div>
              </details>
            {% endif %}
          </div>

          <div class="filter-bar">
            <div class="filter-pills">
              {% for st in ['All', 'Pending', 'Approved', 'Rejected'] %}
                <a
                  href="{{ url_for('index', tab='requests', status=st, q=search_query) }}"
                  class="pill {% if status_filter == st %}active{% endif %}"
                >{{ st }}</a>
              {% endfor %}
            </div>
            <form class="search-form" method="GET" action="{{ url_for('index') }}">
              <input type="hidden" name="tab" value="requests" />
              <input type="hidden" name="status" value="{{ status_filter }}" />
              <input
                class="search-input"
                type="text"
                name="q"
                value="{{ search_query }}"
                aria-label="Search requests"
                placeholder="Search requests"
              />
              <button type="submit" class="btn btn-secondary" style="padding: 6px 12px; font-size: 0.8rem;">Search</button>
            </form>
          </div>

          <div class="table-wrap request-table">
            {% if requests_list %}
              <table aria-label="Access requests">
                <thead>
                  <tr>
                    <th scope="col">Request</th>
                    <th scope="col">Requester</th>
                    <th scope="col">Resource and access</th>
                    <th scope="col">Business justification</th>
                    <th scope="col">Decision</th>
                    {% if user.is_approver %}
                      <th scope="col">Actions</th>
                    {% endif %}
                  </tr>
                </thead>
                <tbody>
                  {% for r in requests_list %}
                    <tr>
                      <td data-label="Request">
                        <span class="req-code">{{ r.request_code }}</span>
                        <span class="sub-text mono">{{ r.created_at }}</span>
                      </td>
                      <td data-label="Requester">
                        <strong>{{ r.requester_email }}</strong>
                        {% if r.priority == 'Urgent' %}
                          <span class="priority-tag urgent">{{ r.priority }}</span>
                        {% elif r.priority == 'High' %}
                          <span class="priority-tag high">{{ r.priority }}</span>
                        {% else %}
                          <span class="priority-tag">{{ r.priority }}</span>
                        {% endif %}
                      </td>
                      <td data-label="Resource and access">
                        <strong>{{ r.target_system }}</strong>
                        <span class="sub-text mono">{{ r.resource_detail }}</span>
                        <span class="sub-text">{{ r.access_level }} · {{ r.duration }}</span>
                        <details class="sub-text">
                          <summary>RBAC / PIM guidance</summary>
                          <p>{{ r.security_note }} {{ r.duration_note }}</p>
                        </details>
                        {% if r.estimated_end_utc %}
                          <span class="sub-text">Estimated expiry · {{ r.estimated_end_utc }}</span>
                        {% endif %}
                      </td>
                      <td data-label="Business justification" class="justification-cell">
                        {{ r.justification }}
                      </td>
                      <td data-label="Decision" class="decision-cell">
                        {% if r.status == 'Pending' %}
                          <span class="status-badge status-pending"><span class="status-dot"></span>Pending</span>
                        {% elif r.status == 'Approved' %}
                          <span class="status-badge status-approved"><span class="status-dot"></span>Approved</span>
                          <div class="decision-box approved">
                            <div><strong>Approved by:</strong> {{ r.decision_by }}</div>
                            {% if r.decision_note %}
                              <div><strong>Note:</strong> {{ r.decision_note }}</div>
                            {% endif %}
                            <div class="mono" style="margin-top:2px; opacity:0.8;">{{ r.decision_at }}</div>
                          </div>
                        {% else %}
                          <span class="status-badge status-rejected"><span class="status-dot"></span>Rejected</span>
                          <div class="decision-box rejected">
                            <div><strong>Rejected by:</strong> {{ r.decision_by }}</div>
                            <div><strong>Rejection reason:</strong> {{ r.rejection_reason }}</div>
                            <div class="mono" style="margin-top:2px; opacity:0.8;">{{ r.decision_at }}</div>
                          </div>
                        {% endif %}
                      </td>
                      {% if user.is_approver %}
                        <td data-label="Actions">
                          {% if r.status == 'Pending' %}
                            <div class="action-stack">
                              <button
                                type="button"
                                class="btn btn-approve"
                                data-id="{{ r.id }}"
                                data-code="{{ r.request_code }}"
                                data-requester="{{ r.requester_email }}"
                                data-resource="{{ r.resource_detail }}"
                                onclick="openApproveModal(this)"
                              >Approve</button>
                              <button
                                type="button"
                                class="btn btn-reject"
                                data-id="{{ r.id }}"
                                data-code="{{ r.request_code }}"
                                data-requester="{{ r.requester_email }}"
                                data-resource="{{ r.resource_detail }}"
                                onclick="openRejectModal(this)"
                              >Reject</button>
                            </div>
                          {% endif %}
                        </td>
                      {% endif %}
                    </tr>
                  {% endfor %}
                </tbody>
              </table>
            {% else %}
              <div class="empty-state">
                {{ 'No requests match the current filters.' if status_filter != 'All' or search_query else 'No requests yet.' }}
              </div>
            {% endif %}
          </div>
        </div>
      </section>

    {% elif active_tab == 'teams' and user.is_approver %}
      <!-- Teams activity -->
      <section class="teams-grid">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Event log · {{ arch.db_engine }}</h2>
              <p class="card-subtitle">Submission and decision events with Teams delivery status.</p>
            </div>
          </div>
          <div class="event-list" id="event-list">
            {% if events %}
              {% for ev in events %}
                <button type="button"
                  class="event-item {% if loop.first %}selected{% endif %}"
                  data-event-index="{{ loop.index0 }}"
                  onclick="selectEvent({{ loop.index0 }})"
                >
                  <div class="event-top">
                    <div>
                      {% if ev.event_type == 'REQUEST_CREATED' %}
                        <span class="event-badge create">Submitted</span>
                      {% elif ev.event_type == 'REQUEST_APPROVED' %}
                        <span class="event-badge approve">Approved</span>
                      {% else %}
                        <span class="event-badge reject">Rejected</span>
                      {% endif %}
                      <span class="req-code" style="margin-left: 6px;">{{ ev.request_code }}</span>
                    </div>
                    {% if 'Delivered' in ev.webhook_status %}
                      <span class="webhook-pill sent">{{ ev.webhook_status }}</span>
                    {% elif 'Error' in ev.webhook_status %}
                      <span class="webhook-pill err">{{ ev.webhook_status }}</span>
                    {% else %}
                      <span class="webhook-pill ready">{{ ev.webhook_status }}</span>
                    {% endif %}
                  </div>
                  <div style="font-size: 0.8rem; color: var(--text-secondary);">
                    <strong>Actor:</strong> {{ ev.actor_email }}
                  </div>
                  <div class="mono" style="font-size: 0.72rem; color: var(--text-muted); margin-top: 3px;">
                    {{ ev.created_at }}
                  </div>
                </button>
              {% endfor %}
            {% else %}
              <div class="empty-state">No events have been recorded.</div>
            {% endif %}
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title" id="inspector-title">Adaptive Card inspector</h2>
              <p class="card-subtitle" id="inspector-subtitle">Select an event to inspect its payload and delivery status.</p>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <button type="button" id="copy-json-btn" {% if not events %}disabled{% endif %} class="btn btn-secondary" onclick="copyAdaptiveJson()" style="padding:6px 12px; font-size:0.78rem;">
                Copy JSON
              </button>
              <form id="replay-form" method="POST" action="" style="margin:0;">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
                <button type="submit" {% if not events %}disabled{% endif %} class="btn btn-secondary" style="padding:6px 12px; font-size:0.78rem;">
                  Replay webhook
                </button>
              </form>
            </div>
          </div>
          <div class="card-body">
            <div id="webhook-status-banner" style="padding: 10px 14px; border-radius: 8px; background: var(--azure-50); border: 1px solid #BFDBFE; font-size: 0.82rem; margin-bottom: 16px; color: #1E3A8A;">
              Select an event to view its delivery status.
            </div>

            <!-- Teams card preview -->
            <div style="margin-bottom: 16px;">
              <div style="font-size: 0.76rem; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 8px;">
                Teams message preview
              </div>
              <div class="teams-preview-shell">
                <div class="teams-card-mock" id="teams-visual-preview"></div>
              </div>
            </div>

            <!-- Adaptive Card payload -->
            <div style="font-size: 0.76rem; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 8px;">
              Adaptive Card v1.4 JSON
            </div>
            <pre class="json-viewer" id="adaptive-json-viewer"></pre>
          </div>
        </div>
      </section>

      <script>
        const PORTAL_EVENTS = {{ events|tojson }};
        const REPLAY_BASE = "/events/";

        function selectEvent(idx) {
          const ev = PORTAL_EVENTS[idx];
          if (!ev) return;

          document.querySelectorAll(".event-item").forEach((el, i) => {
            el.classList.toggle("selected", i === idx);
          });

          document.getElementById("inspector-title").textContent =
            ev.request_code + " · Adaptive Card v1.4 (" + ev.event_label + ")";
          document.getElementById("inspector-subtitle").textContent =
            "Event #" + ev.id + " · " + ev.created_at + " · " + ev.actor_email;

          const banner = document.getElementById("webhook-status-banner");
          banner.textContent = "Delivery status: " + ev.webhook_status + " — " + ev.webhook_detail;

          document.getElementById("replay-form").action = REPLAY_BASE + ev.id + "/replay";

          const viewer = document.getElementById("adaptive-json-viewer");
          viewer.textContent = ev.adaptive_card_json;

          // Render the card preview with text nodes.
          const preview = document.getElementById("teams-visual-preview");
          preview.innerHTML = "";
          if (ev.event_type === "REQUEST_APPROVED") {
            preview.style.borderLeftColor = "#10B981";
          } else if (ev.event_type === "REQUEST_REJECTED") {
            preview.style.borderLeftColor = "#EF4444";
          } else {
            preview.style.borderLeftColor = "#0078D4";
          }
          try {
            const parsed = JSON.parse(ev.adaptive_card_json);
            const card = parsed.attachments[0].content;
            const headerCols = card.body[0].items[0].columns;
            const titleText = headerCols[0].items[1].text;
            const facts = card.body[1].facts || [];
            const justText = card.body[2] ? card.body[2].text : "";

            const kicker = document.createElement("div");
            kicker.className = "teams-card-kicker";
            kicker.textContent = "MICROSOFT TEAMS · ADAPTIVE CARD v" + (card.version || "1.4");
            preview.appendChild(kicker);

            const title = document.createElement("div");
            title.className = "teams-card-title";
            title.textContent = titleText;
            preview.appendChild(title);

            const factGrid = document.createElement("div");
            factGrid.className = "teams-facts";
            facts.forEach((f) => {
              const k = document.createElement("div");
              k.className = "teams-fact-k";
              k.textContent = f.title;
              const v = document.createElement("div");
              v.className = "teams-fact-v";
              v.textContent = f.value;
              factGrid.appendChild(k);
              factGrid.appendChild(v);
            });
            preview.appendChild(factGrid);

            if (justText) {
              const j = document.createElement("div");
              j.style.fontSize = "0.8rem";
              j.style.color = "#424242";
              j.style.borderTop = "1px solid #EDEDED";
              j.style.paddingTop = "8px";
              j.textContent = justText;
              preview.appendChild(j);
            }
          } catch (e) {
            preview.textContent = "Preview unavailable.";
          }
        }

        function copyAdaptiveJson() {
          const txt = document.getElementById("adaptive-json-viewer").textContent;
          const btn = document.getElementById("copy-json-btn");
          if (!txt) return;
          const markCopied = () => {
            if (!btn) return;
            const prev = btn.textContent;
            btn.textContent = "Copied ✓";
            setTimeout(() => { btn.textContent = prev; }, 1800);
          };
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(txt).then(markCopied).catch(() => {});
          } else {
            const ta = document.createElement("textarea");
            ta.value = txt;
            document.body.appendChild(ta);
            ta.select();
            document.execCommand("copy");
            document.body.removeChild(ta);
            markCopied();
          }
        }

        if (PORTAL_EVENTS.length > 0) {
          selectEvent(0);
        }
      </script>

    {% elif active_tab == 'architecture' and user.is_approver %}
      <!-- Azure & Microsoft Architecture -->
      <section class="arch-banner">
        <div>
          <h2 style="margin: 0 0 6px; font-size: 1.12rem;">Azure architecture</h2>
          <p style="margin: 0; font-size: 0.85rem; color: #CBD5E1; max-width: 680px;">
            The portal runs on Linux App Service with Gunicorn, Microsoft Entra ID, and Teams.
            It supports Azure SQL Database and SQLite.
          </p>
        </div>
        <div class="arch-flow" aria-label="Architecture flow">
          <span class="flow-node">Microsoft Entra ID</span>
          <span class="flow-arrow">→</span>
          <span class="flow-node">App Service (Gunicorn)</span>
          <span class="flow-arrow">→</span>
          <span class="flow-node">{{ 'Azure SQL Database' if arch.db_engine == 'azure-sql' else 'SQLite (portal.db)' }}</span>
          <span class="flow-arrow">→</span>
          <span class="flow-node">Teams Adaptive Card</span>
        </div>
      </section>

      <section class="arch-grid">
        <div class="arch-card">
          <div class="arch-card-top">
            <h3>1. Microsoft Entra ID (Easy Auth)</h3>
            {% if arch.easy_auth_active %}
              <span class="status-badge status-approved"><span class="status-dot"></span>Active</span>
            {% else %}
              <span class="status-badge status-pending"><span class="status-dot"></span>Local session</span>
            {% endif %}
          </div>
          <p>
            Azure App Service handles authentication and passes the authenticated identity
            through <code class="mono">X-MS-CLIENT-PRINCIPAL-NAME</code>.
          </p>
          <ul class="arch-meta-list">
            <li><span>Approver allowlist (<code class="mono">APPROVER_EMAILS</code>)</span><strong>{{ arch.approver_count }} configured</strong></li>
            <li><span>Sign-out endpoint</span><strong class="mono">/.auth/logout</strong></li>
            <li><span>Role enforcement</span><strong>Server-side approver checks</strong></li>
          </ul>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>2. Access provisioning</h3>
            <span class="status-badge status-pending"><span class="status-dot"></span>Manual</span>
          </div>
          <p>
            Approvals are recorded in the portal. Automatic group membership and PIM provisioning
            require a separate integration.
          </p>
          <ul class="arch-meta-list">
            <li><span>Example endpoint</span><strong class="mono">POST /groups/{id}/members</strong></li>
            <li><span>SDK dependencies</span><strong>None</strong></li>
            <li><span>Provisioning</span><strong>Manual</strong></li>
          </ul>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>3. Azure Key Vault &amp; App Settings</h3>
            {% if arch.key_vault_configured or arch.custom_secret_configured %}
              <span class="status-badge status-approved"><span class="status-dot"></span>Configured</span>
            {% else %}
              <span class="status-badge status-pending"><span class="status-dot"></span>Pending setup</span>
            {% endif %}
          </div>
          <p>
            Runtime configuration is supplied through App Service settings. Secret values can use
            <code class="mono">@Microsoft.KeyVault(...)</code> references.
          </p>
          <ul class="arch-meta-list">
            <li><span>CSRF &amp; Session</span><strong>HttpOnly + SameSite=Lax</strong></li>
            <li><span>Query safety</span><strong>Parameterized queries</strong></li>
            <li><span>Key Vault reference</span><strong>{{ 'Configured' if arch.key_vault_configured else 'Pending setup' }}</strong></li>
          </ul>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>4. Health checks and Application Insights</h3>
            <span class="status-badge status-approved"><span class="status-dot"></span>Available</span>
          </div>
          <p>
            App Service can probe the JSON health endpoint. Application Insights can be configured
            for additional telemetry.
          </p>
          <ul class="arch-meta-list">
            <li><span>Health endpoint</span><strong class="mono">GET /health (JSON)</strong></li>
            <li><span>App Insights</span><strong>{{ 'Configured' if arch.app_insights_configured else 'Not configured' }}</strong></li>
            <li><span>Uptime</span><strong>{{ arch.uptime_sec }} s</strong></li>
          </ul>
          <button type="button" class="btn btn-secondary" onclick="runLiveHealthCheck()" style="margin-top:4px;">
            Run health check
          </button>
          <pre id="live-health-output" class="json-viewer" style="display:none; max-height:200px; font-size:0.74rem;"></pre>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>5. FinOps &amp; cost controls</h3>
            <span class="status-badge status-approved"><span class="status-dot"></span>{{ arch.db_engine }}</span>
          </div>
          <ul class="arch-meta-list">
            <li><span>Azure SQL Free Offer</span><strong>$0 within the monthly allowance</strong></li>
            <li><span>Azure SQL Basic 5 DTU</span><strong>~$1.65 / 10 days</strong></li>
            <li><span>Linux App Service B1</span><strong>~$4.30 / 10 days</strong></li>
            <li><span>Estimated 10-day total</span><strong>Free Offer ~$4.30 · Basic ~$5.95</strong></li>
            <li><span>Local development</span><strong>SQLite (portal.db) · $0 database fee</strong></li>
          </ul>
          <p>
            To preserve the $200 Azure trial credit, choose automatic pause at the Free Offer limit
            or use Basic 5 DTU for predictable pricing. Estimates vary by region
            and exclude additional services.
          </p>
          {% if arch.db_engine == 'sqlite' %}
            <p>SQLite database size · {{ arch.db_size_kb }} KB</p>
          {% endif %}
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>6. Teams notifications and runtime</h3>
            {% if arch.webhook_configured %}
              <span class="status-badge status-approved"><span class="status-dot"></span>Webhook configured</span>
            {% else %}
              <span class="status-badge status-pending"><span class="status-dot"></span>Log only</span>
            {% endif %}
          </div>
          <p>
            Send notifications directly through Python <code class="mono">urllib.request</code>
            to a configured Microsoft Teams Workflows or webhook endpoint.
          </p>
          <ul class="arch-meta-list">
            <li><span>Runtime</span><strong>Python {{ arch.python_version }} · Gunicorn</strong></li>
            <li><span>App Service</span><strong>{{ arch.azure_site_name }}</strong></li>
            <li><span>App Service tier</span><strong>{{ arch.azure_sku }}</strong></li>
          </ul>
        </div>
      </section>

      <script>
        async function runLiveHealthCheck() {
          const box = document.getElementById("live-health-output");
          box.style.display = "block";
          box.textContent = "Checking...";
          try {
            const resp = await fetch("/health", { headers: { "Accept": "application/json" } });
            const data = await resp.json();
            box.textContent = JSON.stringify(data, null, 2);
          } catch (err) {
            box.textContent = "Health check failed: " + err;
          }
        }
      </script>
    {% endif %}
  </main>

  <!-- Approval dialog -->
  <dialog class="decision-dialog" id="approve-modal" aria-labelledby="approve-modal-title">
    <div class="modal-card">
      <div class="modal-header">
        <h3 id="approve-modal-title">Approve request</h3>
        <button type="button" class="modal-close" onclick="closeModals()" aria-label="Close">×</button>
      </div>
      <form id="approve-form" method="POST" action="">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
        <div class="modal-body">
          <p id="approve-summary" style="margin-top:0; font-size:0.86rem; color:var(--text-secondary);"></p>
          <div class="form-group" style="margin-bottom:0;">
            <label for="decision_note">Decision note (optional)</label>
            <textarea id="decision_note" name="decision_note" maxlength="500" placeholder="e.g. Approved temporary access through PIM."></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" onclick="closeModals()">Cancel</button>
          <button type="submit" class="btn btn-approve" style="padding:8px 16px; font-size:0.85rem;">Confirm approval</button>
        </div>
      </form>
    </div>
  </dialog>

  <!-- Rejection dialog -->
  <dialog class="decision-dialog" id="reject-modal" aria-labelledby="reject-modal-title">
    <div class="modal-card">
      <div class="modal-header">
        <h3 id="reject-modal-title">Reject request</h3>
        <button type="button" class="modal-close" onclick="closeModals()" aria-label="Close">×</button>
      </div>
      <form id="reject-form" method="POST" action="">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
        <div class="modal-body">
          <p id="reject-summary" style="margin-top:0; font-size:0.86rem; color:var(--text-secondary);"></p>
          <div class="chip-row">
            <button type="button" class="reason-chip" onclick="setRejectReason('Request a less privileged role or a shorter JIT activation.')">Least privilege</button>
            <button type="button" class="reason-chip" onclick="setRejectReason('Add a clear business justification, resource scope, and ticket reference.')">Insufficient justification</button>
            <button type="button" class="reason-chip" onclick="setRejectReason('Manager approval is required for production access.')">Manager approval required</button>
          </div>
          <div class="form-group" style="margin-bottom:0;">
            <label for="rejection_reason">Rejection reason (required)</label>
            <textarea id="rejection_reason" name="rejection_reason" maxlength="600" placeholder="Explain why this request was rejected." required></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" onclick="closeModals()">Cancel</button>
          <button type="submit" class="btn btn-reject" style="padding:8px 16px; font-size:0.85rem;">Confirm rejection</button>
        </div>
      </form>
    </div>
  </dialog>

  <!-- Footer -->
  <footer class="footer">
    <div class="footer-inner">
      <div class="footer-right">
        <span class="version-tag">{{ footer_label }}</span>
        <a href="/.auth/logout?post_logout_redirect_uri=/" class="btn-logout">Sign out</a>
      </div>
    </div>
  </footer>

  <script>
    function openApproveModal(btn) {
      const reqId = btn.dataset.id;
      const reqCode = btn.dataset.code;
      const requester = btn.dataset.requester;
      const resource = btn.dataset.resource;
      document.getElementById("approve-form").action = "/requests/" + reqId + "/approve";
      document.getElementById("approve-summary").textContent =
        reqCode + " (" + requester + " → " + resource + ") will be approved.";
      document.getElementById("decision_note").value = "";
      document.getElementById("approve-modal").showModal();
    }

    function openRejectModal(btn) {
      const reqId = btn.dataset.id;
      const reqCode = btn.dataset.code;
      const requester = btn.dataset.requester;
      const resource = btn.dataset.resource;
      document.getElementById("reject-form").action = "/requests/" + reqId + "/reject";
      document.getElementById("reject-summary").textContent =
        reqCode + " (" + requester + " → " + resource + ") requires a rejection reason.";
      document.getElementById("rejection_reason").value = "";
      document.getElementById("reject-modal").showModal();
    }

    function setRejectReason(text) {
      document.getElementById("rejection_reason").value = text;
    }

    function closeModals() {
      document.getElementById("approve-modal").close();
      document.getElementById("reject-modal").close();
    }

  </script>
</body>
</html>
"""


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    debug_mode = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
