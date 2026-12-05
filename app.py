"""
Kurumsal Erişim ve Destek Talep Portalı
Azure App Service (Linux · Python 3.11 · Gunicorn) uyumlu,
düşük maliyetli / kredi dostu tek dosya Flask uygulaması.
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
# Uygulama Yapılandırması ve Sabitler
# ---------------------------------------------------------------------------

APP_VERSION = "1.0.0"
APP_TITLE = "Kurumsal Erişim & Destek Talep Portalı"
APP_SUBTITLE = "Azure App Service · Python 3.11 · Microsoft Entra ID"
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
    "Microsoft Entra ID Grubu",
    "Azure Key Vault Erişimi",
    "Microsoft 365 / SharePoint",
    "Azure DevOps / GitHub Enterprise",
    "Azure SQL / Storage Hesabı",
    "Diğer Kurumsal Kaynak",
]

ACCESS_LEVELS = [
    "Okuma (Reader)",
    "Katkıcı (Contributor)",
    "Yönetici (Owner / Admin)",
    "JIT / PIM Geçici Yetki",
]

DURATIONS = [
    "7 Gün",
    "30 Gün",
    "90 Gün",
    "Kalıcı (Gerekçeli)",
]

PRIORITIES = [
    "Normal",
    "Yüksek",
    "Acil (SLA)",
]

STATUS_PENDING = "Bekleyen"
STATUS_APPROVED = "Onaylanan"
STATUS_REJECTED = "Reddedilen"
VALID_STATUSES = {STATUS_PENDING, STATUS_APPROVED, STATUS_REJECTED}

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False
if hasattr(app, "json") and hasattr(app.json, "ensure_ascii"):
    app.json.ensure_ascii = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
if os.environ.get("WEBSITE_SITE_NAME"):
    app.config["SESSION_COOKIE_SECURE"] = True


# ---------------------------------------------------------------------------
# Veritabanı Bağlantısı, Şema Yönetimi ve Başlangıç Verileri
# ---------------------------------------------------------------------------


def _open_sqlite_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.OperationalError:
        # Azure Files / bazı ağ dosya sistemlerinde WAL desteklenmeyebilir.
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
    """Gerçek Microsoft Teams Adaptive Card v1.4 JSON yükü üretir."""
    if event_type == "TALEP_OLUSTURULDU":
        headline = "Yeni Erişim Talebi Oluşturuldu"
        accent_color = "Accent"
        badge_text = "BEKLEYEN ONAY"
    elif event_type == "TALEP_ONAYLANDI":
        headline = "Erişim Talebi Onaylandı"
        accent_color = "Good"
        badge_text = "ONAYLANDI"
    else:
        headline = "Erişim Talebi Reddedildi"
        accent_color = "Attention"
        badge_text = "REDDEDİLDİ"

    facts: list[dict[str, str]] = [
        {"title": "Talep Kodu", "value": req_row["request_code"]},
        {"title": "Talep Eden", "value": req_row["requester_email"]},
        {"title": "Hedef Sistem", "value": req_row["target_system"]},
        {"title": "Kaynak / Grup", "value": req_row["resource_detail"]},
        {"title": "Erişim Seviyesi", "value": req_row["access_level"]},
        {"title": "Süre / Öncelik", "value": f"{req_row['duration']} · {req_row['priority']}"},
        {"title": "Durum", "value": req_row["status"]},
        {"title": "İşlem Yapan", "value": actor_email},
        {"title": "Zaman (UTC)", "value": _utc_now_iso()},
    ]

    if req_row.get("rejection_reason"):
        facts.append({"title": "Red Sebebi", "value": str(req_row["rejection_reason"])})
    elif req_row.get("decision_note"):
        facts.append({"title": "Karar Notu", "value": str(req_row["decision_note"])})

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
            "text": f"İş Gerekçesi: {req_row['justification']}",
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
                "title": "Portalda Talebi Görüntüle",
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
    NOTIFY_WEBHOOK_URL ortam değişkeni varsa HTTP POST gönderir;
    yoksa kredi dostu 'Hazır Mod' olarak kaydeder.
    """
    webhook_url = os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return (
            "Hazır Mod",
            "NOTIFY_WEBHOOK_URL tanımlı değil; Adaptive Card v1.4 JSON veritabanındaki olay günlüğüne kaydedildi.",
        )

    parsed = urllib.parse.urlparse(webhook_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return (
            "Yapılandırma Hatası",
            "NOTIFY_WEBHOOK_URL geçerli bir http/https adresi değil.",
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
                f"Gönderildi (HTTP {status_code})",
                f"Teams Webhook uç noktasına başarıyla iletildi (HTTP {status_code}).",
            )
    except urllib.error.HTTPError as exc:
        logger.warning("Webhook HTTPError: %s", exc.code)
        return (
            f"Hata (HTTP {exc.code})",
            f"Webhook hedefi HTTP {exc.code} yanıtı döndürdü.",
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.warning("Webhook delivery error: %s", exc)
        return (
            "Bağlantı Hatası",
            f"Webhook iletimi zaman aşımına uğradı veya erişilemedi: {exc}",
        )


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db_and_secret() -> str:
    """
    Veritabanı tablolarını, uyumluluk sütunlarını, örnek demo verilerini
    ve çoklu Gunicorn worker'lar için ortak oturum anahtarını hazırlar.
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
                    status TEXT NOT NULL DEFAULT 'Bekleyen',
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

            # Ortam değişkeninde SECRET_KEY yoksa tüm Gunicorn worker'ları aynı anahtarı paylaşsın.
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

            # Yalnızca tablo ilk kez oluşturulup boşsa kurumsal demo kayıtlarını ekle.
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
                        "access_level": "JIT / PIM Geçici Yetki",
                        "duration": "7 Gün",
                        "priority": "Acil (SLA)",
                        "justification": "AKS kümesi ağ politikası ve Ingress TLS sertifika yenilemesi için geçici erişim.",
                        "status": STATUS_PENDING,
                        "decision_by": None,
                        "decision_at": None,
                        "decision_note": None,
                        "rejection_reason": None,
                        "created_at": "2026-12-05 09:15:00 UTC",
                        "event_type": "TALEP_OLUSTURULDU",
                        "actor": "ahmet.yilmaz@contoso.onmicrosoft.com",
                    },
                    {
                        "requester_email": "zeynep.kaya@contoso.onmicrosoft.com",
                        "target_system": "Azure Key Vault Erişimi",
                        "resource_detail": "kv-finops-prod-weu (Secret Reader)",
                        "access_level": "Okuma (Reader)",
                        "duration": "30 Gün",
                        "priority": "Yüksek",
                        "justification": "FinOps maliyet raporlama servisinin Key Vault referans doğrulaması.",
                        "status": STATUS_APPROVED,
                        "decision_by": "cloud.director@contoso.onmicrosoft.com",
                        "decision_at": "2026-12-05 10:02:14 UTC",
                        "decision_note": "En az yetki ilkesine uygun, 30 gün ile sınırlandırıldı.",
                        "rejection_reason": None,
                        "created_at": "2026-12-05 08:40:00 UTC",
                        "event_type": "TALEP_ONAYLANDI",
                        "actor": "cloud.director@contoso.onmicrosoft.com",
                    },
                    {
                        "requester_email": "mert.demir@contoso.onmicrosoft.com",
                        "target_system": "Microsoft Entra ID Grubu",
                        "resource_detail": "SG-M365-Copilot-Pilot-Users",
                        "access_level": "Okuma (Reader)",
                        "duration": "90 Gün",
                        "priority": "Normal",
                        "justification": "Çözüm mimarisi müşteri PoC oturumları için pilot lisans grubu üyeliği.",
                        "status": STATUS_APPROVED,
                        "decision_by": "solutions.director@contoso.onmicrosoft.com",
                        "decision_at": "2026-12-04 16:20:45 UTC",
                        "decision_note": "Pilot kapsamına dahil edildi.",
                        "rejection_reason": None,
                        "created_at": "2026-12-04 14:10:00 UTC",
                        "event_type": "TALEP_ONAYLANDI",
                        "actor": "solutions.director@contoso.onmicrosoft.com",
                    },
                    {
                        "requester_email": "can.ozturk@contoso.onmicrosoft.com",
                        "target_system": "Azure SQL / Storage Hesabı",
                        "resource_detail": "sql-erp-prod-01 (Owner)",
                        "access_level": "Yönetici (Owner / Admin)",
                        "duration": "Kalıcı (Gerekçeli)",
                        "priority": "Normal",
                        "justification": "Veritabanı yedekleme ayarlarını incelemek için kalıcı Owner yetkisi talebi.",
                        "status": STATUS_REJECTED,
                        "decision_by": "cloud.director@contoso.onmicrosoft.com",
                        "decision_at": "2026-12-04 13:05:11 UTC",
                        "decision_note": None,
                        "rejection_reason": "Üretim ortamında kalıcı Owner yetkisi verilmez; lütfen 7 günlük JIT / Reader erişimi talep ediniz.",
                        "created_at": "2026-12-04 11:30:00 UTC",
                        "event_type": "TALEP_REDDEDILDI",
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
                            "Hazır Mod",
                            "Başlangıç demo kaydı · NOTIFY_WEBHOOK_URL yapılandırıldığında canlı iletilir.",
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

    raise RuntimeError(f"SQLite veritabanı başlatılamadı: {last_err}")


def _init_azure_schema() -> str:
    db = AzureSqlConnection()
    try:
        # Tek şema işlemi ve ortak oturum anahtarı için worker'ları sırala.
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
                    status nvarchar(40) NOT NULL DEFAULT N'Bekleyen',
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
    # Flask oturumu açılmadan önce hazırla; geçici Azure kesintilerinde sonraki istek yeniden dener.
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
                        logger.warning("Azure SQL şeması başlatılamadı (%s).", type(exc).__name__)
                        environ["portal.db_unavailable"] = True
        return flask_wsgi_app(environ, start_response)

    app.wsgi_app = azure_wsgi_app


@app.before_request
def check_database_startup():
    if request.environ.get("portal.db_unavailable") and request.endpoint != "health":
        abort(503, description="Azure SQL şu anda kullanılamıyor.")


# ---------------------------------------------------------------------------
# Microsoft Entra ID (Easy Auth) & Yetki Yardımcıları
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
    Microsoft Entra ID (Easy Auth) kimliğini X-MS-CLIENT-PRINCIPAL-NAME üzerinden okur.
    Yerel geliştirme ortamında başlık yoksa DEV_USER_EMAIL veya demo kimliğini kullanır.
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
        auth_source = "Yerel Önizleme (DEV_USER_EMAIL)" if dev_email else "Yerel Demo Modu"
        easy_auth_active = False

    approvers = _parse_approver_emails()
    is_approver = email.lower() in approvers and (easy_auth_active or not os.environ.get("WEBSITE_SITE_NAME"))

    return {
        "email": email,
        "display_name": claims_info.get("display_name") or email.split("@")[0],
        "is_approver": is_approver,
        "role_label": "Yetkili" if is_approver else "Kullanıcı",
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
        abort(400, description="Güvenlik doğrulaması (CSRF) başarısız oldu. Sayfayı yenileyip tekrar deneyin.")


def approver_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user["is_approver"]:
            abort(403, description="Bu işlem için Yetkili (Approver) rolü gereklidir.")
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
    azure_sku = os.environ.get("WEBSITE_SKU", "").strip() or "Linux App Service (B1 / Free Uygun)"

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
        "azure_site_name": azure_site_name or "Yerel / Demo Ortamı",
        "azure_sku": azure_sku,
        "db_engine": DB_ENGINE,
        "db_size_kb": db_size_kb,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "uptime_sec": int(time.monotonic() - APP_START_TIME),
    }


# ---------------------------------------------------------------------------
# HTTP Rotaları
# ---------------------------------------------------------------------------


@app.route("/health", methods=["GET"])
def health():
    """Azure App Service sağlık kontrolü ve düşük maliyetli telemetri ucu."""
    started = request.environ.get("portal.db_started", time.perf_counter())
    db_status = "ok"
    request_count = 0
    event_count = 0
    http_code = 200

    try:
        if request.environ.get("portal.db_unavailable"):
            raise RuntimeError("Azure SQL başlatılamadı.")
        db = get_db()
        request_count = db.execute("SELECT COUNT(*) AS total FROM access_requests").fetchone()["total"]
        event_count = db.execute("SELECT COUNT(*) AS total FROM event_logs").fetchone()["total"]
    except Exception as exc:
        logger.warning("Veritabanı sağlık kontrolü başarısız (%s).", type(exc).__name__)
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
    "Reader kaynakları görüntüler. Rolü gerekli kaynak kapsamıyla sınırlandırın.",
    "Contributor kaynakları değiştirebilir ve silebilir. Rol atayamaz. En dar kapsamı kullanın.",
    "Owner kaynakları yönetebilir ve rol atayabilir. Atamayı dar kapsamda ve tercihen PIM üzerinden yapın.",
    "PIM etkinleştirmesini süreyle sınırlandırın ve MFA ile onay koşullarını uygulayın.",
)))
DURATION_DAYS = dict(zip(DURATIONS[:3], (7, 30, 90)))
AUDIT_COLUMNS = (
    "id", "request_code", "requester_email", "target_system", "resource_detail",
    "access_level", "duration", "priority", "justification", "status", "decision_by",
    "decision_at", "decision_note", "rejection_reason", "created_at",
    "security_note", "duration_note", "estimated_end_utc",
)


def _access_timing(row: dict[str, Any]) -> dict[str, Any]:
    role_note = ROLE_SECURITY_NOTES.get(row["access_level"], "Rolü ve kaynak kapsamını doğrulayın.")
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
        basis = "onay" if approved_at else "talep"
        duration_note = f"{days} günlük süre için tahmin {basis} tarihinden hesaplanır."
        if row["status"] == STATUS_REJECTED:
            duration_note += " Reddedilen talebin tarihi varsayımsaldır."
        if row["access_level"] == ACCESS_LEVELS[3]:
            duration_note += " PIM etkinleştirme süresi ayrıca PIM ilkesiyle belirlenir."
    elif row["duration"] == DURATIONS[3]:
        duration_note = "Kalıcı talep için gerekçe ve düzenli erişim gözden geçirmesi gerekir."
        if row["access_level"] == ACCESS_LEVELS[3]:
            duration_note += " Kalıcı uygunlukta bile PIM etkinleştirmesi süreyle sınırlandırılır."
    else:
        duration_note = "Talep süresini doğrulayın."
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
        record = dict(row)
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

    status_filter = request.args.get("status", "Tümü").strip()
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

    all_requests = [dict(r) for r in base_rows]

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
    if user["is_approver"]:
        event_rows = db.execute(
            "SELECT TOP (100) * FROM event_logs ORDER BY id DESC"
            if DB_ENGINE == "azure-sql"
            else "SELECT * FROM event_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()
        events = [dict(e) for e in event_rows]

    arch_status = _collect_architecture_status(user) if user["is_approver"] else {}

    return render_template_string(
        PORTAL_HTML,
        app_title=APP_TITLE,
        app_subtitle=APP_SUBTITLE,
        footer_label=FOOTER_LABEL,
        user=user,
        csrf_token=get_csrf_token(),
        active_tab=active_tab,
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

    target_system = request.form.get("target_system", "").strip()
    resource_detail = request.form.get("resource_detail", "").strip()
    access_level = request.form.get("access_level", "").strip()
    duration = request.form.get("duration", "").strip()
    priority = request.form.get("priority", "").strip()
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
        flash("Lütfen hedef kaynak, abonelik veya Entra ID grup adını belirtin.", "error")
        return redirect(url_for("index", tab="requests"))

    if not justification or len(justification) < 10:
        flash("Lütfen en az 10 karakterlik net bir iş gerekçesi girin.", "error")
        return redirect(url_for("index", tab="requests"))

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
        event_type="TALEP_OLUSTURULDU",
        actor_email=user["email"],
    )
    db.commit()

    logger.info("Access request created: %s by %s (webhook=%s)", req_code, user["email"], webhook_status)
    flash(
        f"{req_code} numaralı erişim talebiniz oluşturuldu. Teams Adaptive Card durumu: {webhook_status}.",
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
        abort(404, description="Talep bulunamadı.")
    if row["status"] != STATUS_PENDING:
        flash(f"{row['request_code']} talebi zaten '{row['status']}' durumunda.", "error")
        return redirect(url_for("index", tab="requests"))

    decision_note = request.form.get("decision_note", "").strip()[:500] or None
    decision_at = _utc_now_iso()

    decision = db.execute(
        """
        UPDATE access_requests
        SET status = ?, decision_by = ?, decision_at = ?, decision_note = ?, rejection_reason = NULL
        WHERE id = ? AND status = ?
        """,
        (STATUS_APPROVED, user["email"], decision_at, decision_note, req_id, STATUS_PENDING),
    )
    if decision.rowcount != 1:
        flash("Talebin durumu başka bir işlem tarafından değiştirildi.", "error")
        return redirect(url_for("index", tab="requests"))


    updated_row = dict(
        db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    )
    webhook_status, _ = _record_event_and_dispatch(
        db=db,
        req_row=updated_row,
        event_type="TALEP_ONAYLANDI",
        actor_email=user["email"],
    )
    db.commit()

    logger.info("Access request approved: %s by %s", updated_row["request_code"], user["email"])
    flash(
        f"{updated_row['request_code']} talebi onaylandı (Adaptive Card: {webhook_status}).",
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
        abort(404, description="Talep bulunamadı.")
    if row["status"] != STATUS_PENDING:
        flash(f"{row['request_code']} talebi zaten '{row['status']}' durumunda.", "error")
        return redirect(url_for("index", tab="requests"))

    rejection_reason = request.form.get("rejection_reason", "").strip()[:600]
    if not rejection_reason or len(rejection_reason) < 5:
        flash("Reddetme işlemi için en az 5 karakterlik net bir red sebebi girilmelidir.", "error")
        return redirect(url_for("index", tab="requests"))

    decision_at = _utc_now_iso()
    decision = db.execute(
        """
        UPDATE access_requests
        SET status = ?, decision_by = ?, decision_at = ?, rejection_reason = ?, decision_note = NULL
        WHERE id = ? AND status = ?
        """,
        (STATUS_REJECTED, user["email"], decision_at, rejection_reason, req_id, STATUS_PENDING),
    )
    if decision.rowcount != 1:
        flash("Talebin durumu başka bir işlem tarafından değiştirildi.", "error")
        return redirect(url_for("index", tab="requests"))


    updated_row = dict(
        db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    )
    webhook_status, _ = _record_event_and_dispatch(
        db=db,
        req_row=updated_row,
        event_type="TALEP_REDDEDILDI",
        actor_email=user["email"],
    )
    db.commit()

    logger.info("Access request rejected: %s by %s", updated_row["request_code"], user["email"])
    flash(
        f"{updated_row['request_code']} talebi reddedildi ve olay günlüğüne işlendi ({webhook_status}).",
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
        abort(404, description="Olay kaydı bulunamadı.")

    payload = json.loads(ev["adaptive_card_json"])
    webhook_status, webhook_detail = dispatch_teams_webhook(payload)

    db.execute(
        """
        UPDATE event_logs
        SET webhook_status = ?, webhook_detail = ?
        WHERE id = ?
        """,
        (webhook_status, f"[Yeniden Test · {_utc_now_iso()}] {webhook_detail}", event_id),
    )
    db.commit()

    flash(f"{ev['request_code']} Adaptive Card gönderim testi sonucu: {webhook_status}", "success")
    return redirect(url_for("index", tab="teams"))


# ---------------------------------------------------------------------------
# Kurumsal HTML / CSS / JS Arayüz Şablonu
# ---------------------------------------------------------------------------

PORTAL_HTML = r"""<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{{ app_title }} · Azure Cloud Portal</title>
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

    /* Üst Kurumsal Başlık */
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

    /* Sekme Çubuğu */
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

    .tab-count {
      font-size: 0.72rem;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 999px;
      background: var(--slate-bg);
      color: var(--text-secondary);
    }

    .tab-link.active .tab-count {
      background: var(--azure-50);
      color: var(--azure-600);
    }

    /* Ana Konteyner */
    .main {
      flex: 1;
      max-width: 1440px;
      width: 100%;
      margin: 0 auto;
      padding: 24px 28px 36px;
    }

    /* Bildirim Kutuları */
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

    /* KPI Kartları */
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

    .kpi-sub {
      margin-top: 6px;
      font-size: 0.78rem;
      color: var(--text-muted);
    }

    /* Ana İş Grid'i */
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

    /* Form Elemanları */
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

    /* Filtre Çubuğu & Tablo */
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

    .priority-tag.acil { background: #FEE2E2; color: #991B1B; }
    .priority-tag.yuksek { background: #FEF3C7; color: #92400E; }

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

    /* Teams Adaptive Card & Olay Günlüğü Sekmesi */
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

    /* Mimari Özeti Sekmesi */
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
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.55);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 20px;
      z-index: 1000;
    }

    .modal-backdrop.open { display: flex; }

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

    @media (max-width: 1120px) {
      .workspace-grid,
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
  <!-- Üst Kurumsal Başlık -->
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
            Yetkili
          </span>
        {% else %}
          <span class="role-badge user">Kullanıcı</span>
        {% endif %}
      </div>
    </div>
  </header>

  <!-- Sekme Çubuğu -->
  <nav class="tabbar-wrap" aria-label="Portal Sekmeleri">
    <div class="tabbar">
      <a href="{{ url_for('index', tab='requests') }}" class="tab-link {% if active_tab == 'requests' %}active{% endif %}">
        Talep &amp; Onay Yönetimi
        <span class="tab-count">{{ kpi.total }}</span>
      </a>
      {% if user.is_approver %}
        <a href="{{ url_for('index', tab='teams') }}" class="tab-link {% if active_tab == 'teams' %}active{% endif %}">
          Teams Adaptive Card &amp; Olay Günlüğü
          <span class="tab-count">{{ events|length }}</span>
        </a>
        <a href="{{ url_for('index', tab='architecture') }}" class="tab-link {% if active_tab == 'architecture' %}active{% endif %}">
          Azure &amp; Microsoft Mimari Özeti
        </a>
      {% endif %}
    </div>
  </nav>

  <!-- Ana İçerik -->
  <main class="main">
    {% with messages = get_flashed_messages(with_categories=true) %}
      {% if messages %}
        <div class="flash-stack">
          {% for category, msg in messages %}
            <div class="flash {{ category }}">{{ msg }}</div>
          {% endfor %}
        </div>
      {% endif %}
    {% endwith %}

    {% if active_tab == 'requests' %}
      <!-- 4 KPI Kartı -->
      <section class="kpi-grid" aria-label="Talep Özeti">
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">Toplam Talep</span>
            <span class="kpi-icon">Σ</span>
          </div>
          <div class="kpi-value">{{ kpi.total }}</div>
          <div class="kpi-sub">Kayıtlı tüm erişim &amp; destek talepleri</div>
        </div>
        <div class="kpi-card pending">
          <div class="kpi-head">
            <span class="kpi-label">Bekleyen</span>
            <span class="kpi-icon">◷</span>
          </div>
          <div class="kpi-value">{{ kpi.pending }}</div>
          <div class="kpi-sub">Yönetici onayı bekleyen işlemler</div>
        </div>
        <div class="kpi-card approved">
          <div class="kpi-head">
            <span class="kpi-label">Onaylanan</span>
            <span class="kpi-icon">✓</span>
          </div>
          <div class="kpi-value">{{ kpi.approved }}</div>
          <div class="kpi-sub">Yetkilendirmesi onaylanmış kayıtlar</div>
        </div>
        <div class="kpi-card rejected">
          <div class="kpi-head">
            <span class="kpi-label">Reddedilen</span>
            <span class="kpi-icon">✕</span>
          </div>
          <div class="kpi-value">{{ kpi.rejected }}</div>
          <div class="kpi-sub">Gerekçeli olarak reddedilen talepler</div>
        </div>
      </section>

      <!-- Form ve Talep Tablosu Grid -->
      <section class="workspace-grid">
        <!-- Yeni Erişim Talebi Formu -->
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Yeni Erişim Talebi</h2>
              <p class="card-subtitle">Talep oluşturulduğunda otomatik Teams Adaptive Card v1.4 üretilir</p>
            </div>
          </div>
          <div class="card-body">
            <form method="POST" action="{{ url_for('create_request') }}">
              <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />

              <div class="form-group">
                <label for="target_system">Hedef Sistem / Bulut Kaynağı</label>
                <select id="target_system" name="target_system" required>
                  {% for sys_opt in target_systems %}
                    <option value="{{ sys_opt }}">{{ sys_opt }}</option>
                  {% endfor %}
                </select>
              </div>

              <div class="form-group">
                <label for="resource_detail">Kaynak / Abonelik / Entra ID Grubu</label>
                <input
                  id="resource_detail"
                  name="resource_detail"
                  type="text"
                  maxlength="180"
                  placeholder="Örn: sub-prod-emea / SG-Cloud-Platform"
                  required
                />
              </div>

              <div class="form-row-2">
                <div class="form-group">
                  <label for="access_level">Erişim Seviyesi</label>
                  <select id="access_level" name="access_level" required>
                    {% for lvl in access_levels %}
                      <option value="{{ lvl }}">{{ lvl }}</option>
                    {% endfor %}
                  </select>
                </div>
                <div class="form-group">
                  <label for="duration">Geçerlilik Süresi</label>
                  <select id="duration" name="duration" required>
                    {% for dur in durations %}
                      <option value="{{ dur }}">{{ dur }}</option>
                    {% endfor %}
                  </select>
                </div>
              </div>

              <div class="form-group">
                <label for="priority">Öncelik Seviyesi</label>
                <select id="priority" name="priority" required>
                  {% for pri in priorities %}
                    <option value="{{ pri }}">{{ pri }}</option>
                  {% endfor %}
                </select>
              </div>

              <div class="form-group">
                <label for="justification">İş Gerekçesi &amp; Kapsam</label>
                <textarea
                  id="justification"
                  name="justification"
                  maxlength="1000"
                  placeholder="Erişimin neden gerekli olduğunu, etki alanını ve ilgili iş/ticket numarasını açıklayın..."
                  required
                ></textarea>
              </div>

              <button type="submit" class="btn btn-primary">
                Erişim Talebi Oluştur
              </button>
            </form>
          </div>
        </div>

        <!-- Talep Tablosu -->
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Erişim &amp; Destek Talepleri</h2>
              <p class="card-subtitle">
                {% if user.is_approver %}
                  Kurum geneli tüm talepleri görüntüleyebilir, onaylayabilir veya gerekçeli reddedebilirsiniz.
                {% else %}
                  Yalnızca kendi adınıza açılmış erişim talepleri listelenmektedir.
                {% endif %}
              </p>
            </div>
          </div>

          {% if user.is_approver %}
            <div class="filter-bar">
              <span>Audit Export · Tüm talepler</span>
              <div class="filter-pills">
                <a class="btn btn-secondary" href="{{ url_for('audit_export', export_format='csv') }}">CSV indir</a>
                <a class="btn btn-secondary" href="{{ url_for('audit_export', export_format='json') }}">JSON indir</a>
              </div>
            </div>
          {% endif %}

          <div class="filter-bar">
            <div class="filter-pills">
              {% for st in ['Tümü', 'Bekleyen', 'Onaylanan', 'Reddedilen'] %}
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
                placeholder="Kod, kullanıcı veya kaynak ara..."
              />
              <button type="submit" class="btn btn-secondary" style="padding: 6px 12px; font-size: 0.8rem;">Ara</button>
            </form>
          </div>

          <div class="table-wrap">
            {% if requests_list %}
              <table>
                <thead>
                  <tr>
                    <th>Talep</th>
                    <th>Talep Eden</th>
                    <th>Hedef Kaynak &amp; Yetki</th>
                    <th>İş Gerekçesi</th>
                    <th>Durum &amp; Karar Detayı</th>
                    {% if user.is_approver %}
                      <th>İşlemler</th>
                    {% endif %}
                  </tr>
                </thead>
                <tbody>
                  {% for r in requests_list %}
                    <tr>
                      <td>
                        <span class="req-code">{{ r.request_code }}</span>
                        <span class="sub-text mono">{{ r.created_at }}</span>
                      </td>
                      <td>
                        <strong>{{ r.requester_email }}</strong>
                        {% if r.priority == 'Acil (SLA)' %}
                          <span class="priority-tag acil">{{ r.priority }}</span>
                        {% elif r.priority == 'Yüksek' %}
                          <span class="priority-tag yuksek">{{ r.priority }}</span>
                        {% else %}
                          <span class="priority-tag">{{ r.priority }}</span>
                        {% endif %}
                      </td>
                      <td>
                        <strong>{{ r.target_system }}</strong>
                        <span class="sub-text mono">{{ r.resource_detail }}</span>
                        <span class="sub-text">{{ r.access_level }} · {{ r.duration }}</span>
                        <details class="sub-text">
                          <summary>Azure RBAC / PIM Güvenlik ve Süre Notu</summary>
                          <p>{{ r.security_note }} {{ r.duration_note }}</p>
                        </details>
                        {% if r.estimated_end_utc %}
                          <span class="sub-text">Tahmini bitiş · {{ r.estimated_end_utc }}</span>
                        {% endif %}
                      </td>
                      <td style="max-width: 260px;">
                        {{ r.justification }}
                      </td>
                      <td style="min-width: 240px;">
                        {% if r.status == 'Bekleyen' %}
                          <span class="status-badge status-pending"><span class="status-dot"></span>Bekleyen</span>
                        {% elif r.status == 'Onaylanan' %}
                          <span class="status-badge status-approved"><span class="status-dot"></span>Onaylanan</span>
                          <div class="decision-box approved">
                            <div><strong>Onaylayan:</strong> {{ r.decision_by }}</div>
                            {% if r.decision_note %}
                              <div><strong>Not:</strong> {{ r.decision_note }}</div>
                            {% endif %}
                            <div class="mono" style="margin-top:2px; opacity:0.8;">{{ r.decision_at }}</div>
                          </div>
                        {% else %}
                          <span class="status-badge status-rejected"><span class="status-dot"></span>Reddedilen</span>
                          <div class="decision-box rejected">
                            <div><strong>Reddeden:</strong> {{ r.decision_by }}</div>
                            <div><strong>Red Sebebi:</strong> {{ r.rejection_reason }}</div>
                            <div class="mono" style="margin-top:2px; opacity:0.8;">{{ r.decision_at }}</div>
                          </div>
                        {% endif %}
                      </td>
                      {% if user.is_approver %}
                        <td>
                          {% if r.status == 'Bekleyen' %}
                            <div class="action-stack">
                              <button
                                type="button"
                                class="btn btn-approve"
                                data-id="{{ r.id }}"
                                data-code="{{ r.request_code }}"
                                data-requester="{{ r.requester_email }}"
                                data-resource="{{ r.resource_detail }}"
                                onclick="openApproveModal(this)"
                              >Onayla</button>
                              <button
                                type="button"
                                class="btn btn-reject"
                                data-id="{{ r.id }}"
                                data-code="{{ r.request_code }}"
                                data-requester="{{ r.requester_email }}"
                                data-resource="{{ r.resource_detail }}"
                                onclick="openRejectModal(this)"
                              >Reddet</button>
                            </div>
                          {% else %}
                            <span class="sub-text">Karar tamamlandı</span>
                          {% endif %}
                        </td>
                      {% endif %}
                    </tr>
                  {% endfor %}
                </tbody>
              </table>
            {% else %}
              <div class="empty-state">
                Seçili filtreye uygun erişim talebi bulunamadı.
              </div>
            {% endif %}
          </div>
        </div>
      </section>

    {% elif active_tab == 'teams' and user.is_approver %}
      <!-- Teams Adaptive Card & Olay Günlüğü Sekmesi -->
      <section class="teams-grid">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Olay Günlüğü · {{ arch.db_engine }}</h2>
              <p class="card-subtitle">Her talep, onay ve ret işlemi Adaptive Card v1.4 üretir</p>
            </div>
          </div>
          <div class="event-list" id="event-list">
            {% if events %}
              {% for ev in events %}
                <div
                  class="event-item {% if loop.first %}selected{% endif %}"
                  data-event-index="{{ loop.index0 }}"
                  onclick="selectEvent({{ loop.index0 }})"
                >
                  <div class="event-top">
                    <div>
                      {% if ev.event_type == 'TALEP_OLUSTURULDU' %}
                        <span class="event-badge create">Yeni Talep</span>
                      {% elif ev.event_type == 'TALEP_ONAYLANDI' %}
                        <span class="event-badge approve">Onay</span>
                      {% else %}
                        <span class="event-badge reject">Ret</span>
                      {% endif %}
                      <span class="req-code" style="margin-left: 6px;">{{ ev.request_code }}</span>
                    </div>
                    {% if 'Gönderildi' in ev.webhook_status %}
                      <span class="webhook-pill sent">{{ ev.webhook_status }}</span>
                    {% elif 'Hata' in ev.webhook_status %}
                      <span class="webhook-pill err">{{ ev.webhook_status }}</span>
                    {% else %}
                      <span class="webhook-pill ready">{{ ev.webhook_status }}</span>
                    {% endif %}
                  </div>
                  <div style="font-size: 0.8rem; color: var(--text-secondary);">
                    <strong>İşlem Yapan:</strong> {{ ev.actor_email }}
                  </div>
                  <div class="mono" style="font-size: 0.72rem; color: var(--text-muted); margin-top: 3px;">
                    {{ ev.created_at }}
                  </div>
                </div>
              {% endfor %}
            {% else %}
              <div class="empty-state">Henüz kaydedilmiş bir olay bulunmuyor.</div>
            {% endif %}
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title" id="inspector-title">Microsoft Teams Adaptive Card v1.4 Şeması</h2>
              <p class="card-subtitle" id="inspector-subtitle">Soldaki olaylardan birini seçerek JSON yükünü ve gönderim durumunu inceleyin</p>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <button type="button" id="copy-json-btn" class="btn btn-secondary" onclick="copyAdaptiveJson()" style="padding:6px 12px; font-size:0.78rem;">
                JSON Kopyala
              </button>
              <form id="replay-form" method="POST" action="" style="margin:0;">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
                <button type="submit" class="btn btn-secondary" style="padding:6px 12px; font-size:0.78rem;">
                  Webhook Test / Yeniden Gönder
                </button>
              </form>
            </div>
          </div>
          <div class="card-body">
            <div id="webhook-status-banner" style="padding: 10px 14px; border-radius: 8px; background: var(--azure-50); border: 1px solid #BFDBFE; font-size: 0.82rem; margin-bottom: 16px; color: #1E3A8A;">
              Webhook Durumu yükleniyor...
            </div>

            <!-- Teams Görsel Kart Önizlemesi -->
            <div style="margin-bottom: 16px;">
              <div style="font-size: 0.76rem; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 8px;">
                Microsoft Teams Kanal Kartı Önizlemesi
              </div>
              <div class="teams-preview-shell">
                <div class="teams-card-mock" id="teams-visual-preview"></div>
              </div>
            </div>

            <!-- Ham Adaptive Card v1.4 JSON -->
            <div style="font-size: 0.76rem; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 8px;">
              Üretilen Adaptive Card v1.4 JSON Payload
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
            ev.request_code + " · Adaptive Card v1.4 (" + ev.event_type + ")";
          document.getElementById("inspector-subtitle").textContent =
            "Kayıt #" + ev.id + " · " + ev.created_at + " · " + ev.actor_email;

          const banner = document.getElementById("webhook-status-banner");
          banner.textContent = "Webhook Durumu: " + ev.webhook_status + " — " + ev.webhook_detail;

          document.getElementById("replay-form").action = REPLAY_BASE + ev.id + "/replay";

          const viewer = document.getElementById("adaptive-json-viewer");
          viewer.textContent = ev.adaptive_card_json;

          // Teams görsel önizleme (XSS güvenli DOM üretimi)
          const preview = document.getElementById("teams-visual-preview");
          preview.innerHTML = "";
          if (ev.event_type === "TALEP_ONAYLANDI") {
            preview.style.borderLeftColor = "#10B981";
          } else if (ev.event_type === "TALEP_REDDEDILDI") {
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
            preview.textContent = "Önizleme oluşturulamadı.";
          }
        }

        function copyAdaptiveJson() {
          const txt = document.getElementById("adaptive-json-viewer").textContent;
          const btn = document.getElementById("copy-json-btn");
          if (!txt) return;
          const markCopied = () => {
            if (!btn) return;
            const prev = btn.textContent;
            btn.textContent = "Kopyalandı ✓";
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
      <!-- Azure & Microsoft Mimari Özeti Sekmesi -->
      <section class="arch-banner">
        <div>
          <h2 style="margin: 0 0 6px; font-size: 1.12rem;">Düşük Maliyetli &amp; Kredi Dostu Azure Kurumsal Mimarisi</h2>
          <p style="margin: 0; font-size: 0.85rem; color: #CBD5E1; max-width: 680px;">
            Linux App Service üzerinde Python 3.11 ve Gunicorn çalışır. Portal, Azure SQL Database veya
            yerel SQLite ile Microsoft Entra ID ve Teams entegrasyonunu aynı uygulama üzerinden sunar.
          </p>
        </div>
        <div class="arch-flow" aria-label="Mimari Akışı">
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
              <span class="status-badge status-approved"><span class="status-dot"></span>Aktif</span>
            {% else %}
              <span class="status-badge status-pending"><span class="status-dot"></span>Yerel Mod</span>
            {% endif %}
          </div>
          <p>
            Kimlik doğrulama uygulama koduna yük bindirmeden Azure App Service platform katmanında yönetilir;
            kullanıcı kimliği <code class="mono">X-MS-CLIENT-PRINCIPAL-NAME</code> üzerinden okunur.
          </p>
          <ul class="arch-meta-list">
            <li><span>Yetkili Liste (<code class="mono">APPROVER_EMAILS</code>)</span><strong>{{ arch.approver_count }} kişi</strong></li>
            <li><span>Çıkış Uç Noktası</span><strong class="mono">/.auth/logout</strong></li>
            <li><span>RBAC Zorlaması</span><strong>UI + Sunucu (@approver_required)</strong></li>
          </ul>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>2. Microsoft Graph API Hazırlığı</h3>
            {% if arch.graph_configured %}
              <span class="status-badge status-approved"><span class="status-dot"></span>Bağlı</span>
            {% else %}
              <span class="status-badge status-pending"><span class="status-dot"></span>Hazır Mod</span>
            {% endif %}
          </div>
          <p>
            Onaylanan taleplerin otomatik Entra ID güvenlik grubu üyeliğine veya PIM rol atamasına
            dönüştürülmesi için <code class="mono">GRAPH_TENANT_ID</code> ve <code class="mono">GRAPH_CLIENT_ID</code> bağlantısına hazırdır.
          </p>
          <ul class="arch-meta-list">
            <li><span>Hedef İşlem</span><strong class="mono">POST /groups/{id}/members</strong></li>
            <li><span>Ek SDK Bağımlılığı</span><strong>Yok (Stdlib / Managed ID)</strong></li>
            <li><span>Maliyet Etkisi</span><strong>$0 / Kredi Tüketmez</strong></li>
          </ul>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>3. Azure Key Vault &amp; App Settings</h3>
            {% if arch.key_vault_configured or arch.custom_secret_configured %}
              <span class="status-badge status-approved"><span class="status-dot"></span>Güvenli</span>
            {% else %}
              <span class="status-badge status-pending"><span class="status-dot"></span>Hazır Mod</span>
            {% endif %}
          </div>
          <p>
            Kod içinde hiçbir parola veya gizli anahtar tutulmaz. Tüm webhook, onaylayıcı ve oturum anahtarları
            App Settings / <code class="mono">@Microsoft.KeyVault(...)</code> referanslarıyla enjekte edilir.
          </p>
          <ul class="arch-meta-list">
            <li><span>CSRF &amp; Session</span><strong>HttpOnly + SameSite=Lax</strong></li>
            <li><span>SQL Enjeksiyon Koruması</span><strong>Parametreli Sorgular</strong></li>
            <li><span>Key Vault Referansı</span><strong>{{ 'Algılandı' if arch.key_vault_configured else 'Hazır' }}</strong></li>
          </ul>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>4. /health İzleme &amp; App Insights</h3>
            <span class="status-badge status-approved"><span class="status-dot"></span>Çalışıyor</span>
          </div>
          <p>
            Azure App Service Health Check ve standart çıktı JSON/yapılandırılmış loglama ile sıfır ek
            maliyetli izlenebilirlik sağlar. İstenirse temel Application Insights bağlantısı eklenebilir.
          </p>
          <ul class="arch-meta-list">
            <li><span>Sağlık Ucu</span><strong class="mono">GET /health (JSON)</strong></li>
            <li><span>App Insights</span><strong>{{ 'Yapılandırıldı' if arch.app_insights_configured else 'Hazır Mod' }}</strong></li>
            <li><span>Çalışma Süresi</span><strong>{{ arch.uptime_sec }} sn</strong></li>
          </ul>
          <button type="button" class="btn btn-secondary" onclick="runLiveHealthCheck()" style="margin-top:4px;">
            Canlı /health Kontrolü Çalıştır
          </button>
          <pre id="live-health-output" class="json-viewer" style="display:none; max-height:200px; font-size:0.74rem;"></pre>
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>5. FinOps &amp; Maliyet Koruma</h3>
            <span class="status-badge status-approved"><span class="status-dot"></span>{{ arch.db_engine }}</span>
          </div>
          <ul class="arch-meta-list">
            <li><span>Azure SQL Free Offer</span><strong>$0 · aylık kota içinde</strong></li>
            <li><span>Azure SQL Basic 5 DTU</span><strong>~$1.65 / 10 gün</strong></li>
            <li><span>Linux App Service B1</span><strong>~$4.30 / 10 gün</strong></li>
            <li><span>10 günlük altyapı tahmini</span><strong>Free Offer ile ~$4.30 · Basic ile ~$5.95</strong></li>
            <li><span>Yerel geliştirme</span><strong>SQLite (portal.db) · ek veritabanı ücreti $0</strong></li>
          </ul>
          <p>
            $200 Azure deneme kredisini korumak için Free Offer kotası dolduğunda ay sonuna kadar otomatik
            duraklatmayı seçin veya sabit maliyetli Basic 5 DTU kullanın. Tahminler bölgeye göre değişebilir
            ve ek hizmetleri kapsamaz.
          </p>
          {% if arch.db_engine == 'sqlite' %}
            <p>Yerel veritabanı dosyası · {{ arch.db_size_kb }} KB</p>
          {% endif %}
        </div>

        <div class="arch-card">
          <div class="arch-card-top">
            <h3>6. Teams Adaptive Card &amp; Çalışma Zamanı</h3>
            {% if arch.webhook_configured %}
              <span class="status-badge status-approved"><span class="status-dot"></span>Canlı Webhook</span>
            {% else %}
              <span class="status-badge status-pending"><span class="status-dot"></span>Hazır Mod</span>
            {% endif %}
          </div>
          <p>
            Service Bus veya Logic Apps maliyeti olmadan, Python <code class="mono">urllib.request</code> ile
            doğrudan Microsoft Teams Workflows / Webhook uç noktasına Adaptive Card v1.4 JSON iletir.
          </p>
          <ul class="arch-meta-list">
            <li><span>Çalışma Ortamı</span><strong>Python {{ arch.python_version }} · Gunicorn</strong></li>
            <li><span>App Service</span><strong>{{ arch.azure_site_name }}</strong></li>
            <li><span>SKU Hedefi</span><strong>{{ arch.azure_sku }}</strong></li>
          </ul>
        </div>
      </section>

      <script>
        async function runLiveHealthCheck() {
          const box = document.getElementById("live-health-output");
          box.style.display = "block";
          box.textContent = "Sorgulanıyor...";
          try {
            const resp = await fetch("/health", { headers: { "Accept": "application/json" } });
            const data = await resp.json();
            box.textContent = JSON.stringify(data, null, 2);
          } catch (err) {
            box.textContent = "Health check hatası: " + err;
          }
        }
      </script>
    {% endif %}
  </main>

  <!-- Onay Modalı -->
  <div class="modal-backdrop" id="approve-modal" role="dialog" aria-modal="true" aria-labelledby="approve-modal-title">
    <div class="modal-card">
      <div class="modal-header">
        <h3 id="approve-modal-title">Erişim Talebini Onayla</h3>
        <button type="button" class="modal-close" onclick="closeModals()" aria-label="Kapat">×</button>
      </div>
      <form id="approve-form" method="POST" action="">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
        <div class="modal-body">
          <p id="approve-summary" style="margin-top:0; font-size:0.86rem; color:var(--text-secondary);"></p>
          <div class="form-group" style="margin-bottom:0;">
            <label for="decision_note">Onay Notu (Opsiyonel)</label>
            <textarea id="decision_note" name="decision_note" maxlength="500" placeholder="Örn: PIM üzerinden geçici erişim onaylandı."></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" onclick="closeModals()">Vazgeç</button>
          <button type="submit" class="btn btn-approve" style="padding:8px 16px; font-size:0.85rem;">Onayı Tamamla</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Red Modalı -->
  <div class="modal-backdrop" id="reject-modal" role="dialog" aria-modal="true" aria-labelledby="reject-modal-title">
    <div class="modal-card">
      <div class="modal-header">
        <h3 id="reject-modal-title">Erişim Talebini Reddet</h3>
        <button type="button" class="modal-close" onclick="closeModals()" aria-label="Kapat">×</button>
      </div>
      <form id="reject-form" method="POST" action="">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
        <div class="modal-body">
          <p id="reject-summary" style="margin-top:0; font-size:0.86rem; color:var(--text-secondary);"></p>
          <div class="chip-row">
            <button type="button" class="reason-chip" onclick="setRejectReason('En az yetki (Least Privilege) ilkesine aykırı; daha düşük rol veya JIT süresi talep ediniz.')">En az yetki ilkesi</button>
            <button type="button" class="reason-chip" onclick="setRejectReason('İş gerekçesi ve kapsam bilgisi yetersiz; lütfen ilgili proje/ticket kodunu ekleyiniz.')">Eksik iş gerekçesi</button>
            <button type="button" class="reason-chip" onclick="setRejectReason('Üretim ortamı için birim yöneticisi ön onayı bulunmamaktadır.')">Yönetici onayı eksik</button>
          </div>
          <div class="form-group" style="margin-bottom:0;">
            <label for="rejection_reason">Red Sebebi (Zorunlu)</label>
            <textarea id="rejection_reason" name="rejection_reason" maxlength="600" placeholder="Reddetme gerekçesini açıkça yazınız..." required></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" onclick="closeModals()">Vazgeç</button>
          <button type="submit" class="btn btn-reject" style="padding:8px 16px; font-size:0.85rem;">Talebi Reddet</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Alt Bilgi (Footer) -->
  <footer class="footer">
    <div class="footer-inner">
      <div>
        Kurumsal Bulut Erişim Yönetimi · Azure SQL / SQLite &amp; Entra ID Easy Auth ile Kredi Dostu Mimari
      </div>
      <div class="footer-right">
        <span class="version-tag">{{ footer_label }}</span>
        <a href="/.auth/logout?post_logout_redirect_uri=/" class="btn-logout">Çıkış Yap</a>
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
        reqCode + " (" + requester + " → " + resource + ") talebini onaylamak üzeresiniz.";
      document.getElementById("decision_note").value = "";
      document.getElementById("approve-modal").classList.add("open");
    }

    function openRejectModal(btn) {
      const reqId = btn.dataset.id;
      const reqCode = btn.dataset.code;
      const requester = btn.dataset.requester;
      const resource = btn.dataset.resource;
      document.getElementById("reject-form").action = "/requests/" + reqId + "/reject";
      document.getElementById("reject-summary").textContent =
        reqCode + " (" + requester + " → " + resource + ") talebini reddetmek için gerekçe belirtin.";
      document.getElementById("rejection_reason").value = "";
      document.getElementById("reject-modal").classList.add("open");
    }

    function setRejectReason(text) {
      document.getElementById("rejection_reason").value = text;
    }

    function closeModals() {
      document.getElementById("approve-modal").classList.remove("open");
      document.getElementById("reject-modal").classList.remove("open");
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeModals();
    });
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    debug_mode = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
