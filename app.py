"""
Enterprise Access Portal
Flask application for Azure App Service and local development.
Supports Azure SQL Database and SQLite.
"""

from __future__ import annotations

import base64
import csv
import http.client
import io
import json
import logging
import os
import re
import secrets
import smtplib
import ssl
import sqlite3
import sys
import time
from statistics import median
import urllib.parse
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import cache, wraps
from threading import Lock
from typing import Any

from werkzeug.exceptions import ServiceUnavailable

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    has_request_context,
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
SQL_MANAGED_IDENTITY = os.environ.get("AZURE_SQL_AUTH", "").lower() == "managed-identity"
DB_ENGINE = "azure-sql" if SQL_MANAGED_IDENTITY or all(
    value.strip() for value in AZURE_SQL_SETTINGS.values()
) else "sqlite"
DEMO_MODE = os.environ.get("PORTAL_DEMO_MODE") == "1"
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
    event["event_label"] = tr(EVENT_LABELS.get(event["event_type"], event["event_type"]))
    title, separator, suffix = event["webhook_status"].partition(" (")
    event["webhook_status"] = LEGACY_WEBHOOK_STATUS.get(title, title) + separator + suffix
    event["webhook_label"] = _webhook_label(event["webhook_status"])
    event["email_label"] = tr(event.get("email_status") or "Not configured")
    event["webhook_display_detail"] = tr(event["webhook_detail"])
    return event

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False
if hasattr(app, "json") and hasattr(app.json, "ensure_ascii"):
    app.json.ensure_ascii = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
app.config["MAX_FORM_MEMORY_SIZE"] = 32 * 1024


@app.before_request
def initialize_response_security():
    g.csp_nonce = secrets.token_urlsafe(24)
    g.http_started = time.perf_counter()


@app.after_request
def secure_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    # Easy Auth uses the form request's origin to validate same-site POSTs.
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if response.mimetype == "text/html" and hasattr(g, "csp_nonce"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            f"script-src 'nonce-{g.csp_nonce}'; style-src 'unsafe-inline'; "
            "img-src 'self'; connect-src 'self'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
    _record_http_metric(response.status_code)
    return response


if os.environ.get("WEBSITE_SITE_NAME"):
    app.config["SESSION_COOKIE_SECURE"] = True


# Keep stored request values and export headers independent of the display language.
TURKISH_TEXT = {
    "Enterprise Access Portal": "Kurumsal Erişim Portalı",
    "Cloud access management": "Bulut erişim yönetimi",
    "Skip to content": "İçeriğe geç",
    "Approver": "Onay yetkilisi",
    "Approval workspace": "Onay paneli",
    "Requester workspace": "Talep paneli",
    "Auditor": "Denetçi",
    "A portal application role is required.": "Portal uygulama rolü gerekli.",
    "This action requires the approver or auditor role.": "Bu işlem için onay yetkilisi veya denetçi rolü gerekir.",
    "This role cannot submit access requests.": "Bu rol erişim talebi oluşturamaz.",
    "You cannot decide your own request.": "Kendi talebiniz hakkında karar veremezsiniz.",
    "Governance overview": "Erişim denetimi özeti",
    "Elevated or permanent requests awaiting review": "İnceleme bekleyen yüksek yetkili veya kalıcı talepler",
    "Estimated expirations in the next seven days": "Önümüzdeki yedi gün içinde tahmini bitişler",
    "Median decision time (minutes)": "Medyan karar süresi (dakika)",
    "Audit timeline": "Denetim zaman çizelgesi",
    "Database authentication": "Veritabanı kimlik doğrulaması",
    "Managed identity": "Yönetilen kimlik",
    "SQL authentication": "SQL kimlik doğrulaması",
    "Local database file": "Yerel veritabanı dosyası",
    "Pending delivery": "Teslimat bekleniyor",
    "Email": "E-posta",
    "Requester": "Talep sahibi",
    "Portal navigation": "Portal menüsü",
    "Requests": "Talepler",
    "Teams activity": "Teams etkinliği",
    "Architecture": "Mimari",
    "Access requests": "Erişim talepleri",
    "My access requests": "Erişim taleplerim",
    "Review requests and manage decisions across your organization.": "Kurumunuzdaki erişim taleplerini inceleyin ve sonuçlandırın.",
    "Request access to cloud resources and track your approvals.": "Bulut kaynaklarına erişim isteyin ve talebinizin durumunu takip edin.",
    "New request": "Yeni talep",
    "Request summary": "Talep özeti",
    "Total requests": "Toplam talep",
    "Pending": "Bekleyen",
    "Approved": "Onaylanan",
    "Rejected": "Reddedilen",
    "New access request": "Yeni erişim talebi",
    "Close": "Kapat",
    "Target system": "Hedef sistem",
    "Resource, subscription, or Entra ID group": "Kaynak, abonelik veya Entra ID grubu",
    "e.g. sub-prod-emea / SG-Cloud-Platform": "Örn. sub-prod-emea / SG-Cloud-Platform",
    "Access role": "Erişim rolü",
    "Duration": "Süre",
    "Priority": "Öncelik",
    "Business justification": "İş gerekçesi",
    "Explain why access is needed and include a ticket reference if available.": "Erişim nedenini ve varsa ilgili kayıt numarasını belirtin.",
    "Cancel": "İptal",
    "Submit request": "Talebi gönder",
    "Request queue": "Talep kuyruğu",
    "Request history": "Talep geçmişi",
    "Export audit data": "Denetim verisini dışa aktar",
    "Download all requests": "Tüm talepleri indir",
    "Download CSV": "CSV indir",
    "Download JSON": "JSON indir",
    "All": "Tümü",
    "Search requests": "Taleplerde ara",
    "Search": "Ara",
    "Request": "Talep",
    "Resource and access": "Kaynak ve erişim",
    "Decision": "Karar",
    "Actions": "İşlemler",
    "RBAC / PIM guidance": "RBAC / PIM rehberi",
    "Estimated expiry": "Tahmini bitiş",
    "Approved by:": "Onaylayan:",
    "Note:": "Not:",
    "Rejected by:": "Reddeden:",
    "Rejection reason:": "Ret gerekçesi:",
    "Approve": "Onayla",
    "Reject": "Reddet",
    "No requests match the current filters.": "Filtrelere uyan talep bulunamadı.",
    "No requests yet.": "Henüz talep yok.",
    "Event log": "Olay günlüğü",
    "Submission and decision events with Teams delivery status.": "Talep ve karar kayıtlarını Teams teslim durumuyla birlikte inceleyin.",
    "Submitted": "Gönderildi",
    "Actor:": "İşlemi yapan:",
    "No events have been recorded.": "Henüz olay kaydı yok.",
    "Adaptive Card inspector": "Adaptive Card inceleyici",
    "Select an event to inspect its payload and delivery status.": "İçeriği ve teslim durumunu görmek için bir olay seçin.",
    "Copy JSON": "JSON’u kopyala",
    "Replay webhook": "Webhook’u yeniden gönder",
    "Select an event to view its delivery status.": "Teslim durumunu görmek için bir olay seçin.",
    "Teams message preview": "Teams mesaj önizlemesi",
    "Event #": "Olay #",
    "Delivery status: ": "Teslim durumu: ",
    "Preview unavailable.": "Önizleme kullanılamıyor.",
    "Copied ✓": "Kopyalandı ✓",
    "Azure architecture": "Azure mimarisi",
    "Identity and access": "Kimlik ve erişim",
    "Microsoft Entra ID authenticates users. The approver list controls decisions and audit exports.": "Microsoft Entra ID kullanıcıların kimliğini doğrular. Onay listesi karar verme ve denetim dışa aktarma yetkilerini belirler.",
    "Approvers": "Onay yetkilileri",
    "Identity provider": "Kimlik sağlayıcı",
    "Verified session": "Doğrulanmış oturum",
    "Local session": "Yerel oturum",
    "Database and runtime": "Veritabanı ve çalışma ortamı",
    "Database engine": "Veritabanı motoru",
    "Runtime": "Çalışma ortamı",
    "App Service tier": "App Service katmanı",
    "Hosting": "Uygulama barındırma",
    "Run health check": "Sağlığı kontrol et",
    "Health endpoint": "Sağlık uç noktası",
    "Uptime": "Çalışma süresi",
    "Checking...": "Kontrol ediliyor...",
    "Health check failed: ": "Sağlık kontrolü başarısız: ",
    "Teams notifications": "Teams bildirimleri",
    "Adaptive Card v1.4 messages are recorded in the event log and sent when a webhook is configured.": "Adaptive Card v1.4 mesajları olay günlüğüne kaydedilir. Webhook yapılandırıldığında ayrıca Teams’e gönderilir.",
    "Webhook configured": "Webhook yapılandırıldı",
    "Log only": "Yalnızca kayıt",
    "The card was saved to the event log. No webhook URL is configured.": "Kart olay günlüğüne kaydedildi. Webhook adresi yapılandırılmadı.",
    "Sample event. Configure NOTIFY_WEBHOOK_URL to deliver future events.": "Örnek olay. Yeni olayları göndermek için NOTIFY_WEBHOOK_URL ayarını yapılandırın.",
    "FinOps and cost controls": "FinOps ve maliyet kontrolü",
    "Azure SQL Free Offer": "Azure SQL Ücretsiz Teklif",
    "$0 within the monthly allowance": "Aylık kota içinde $0",
    "~$1.65 / 10 days": "10 gün / ~$1.65",
    "~$4.30 / 10 days": "10 gün / ~$4.30",
    "Estimated 10-day total": "10 günlük tahmini toplam",
    "Free Offer ~$4.30 · Basic ~$5.95": "Ücretsiz Teklif ~$4.30 · Basic ~$5.95",
    "Estimates vary by region. To avoid overage charges on the Free Offer, choose automatic pause at the monthly limit.": "Tahminler bölgeye göre değişir. Ücretsiz Teklifte kota aşımı ücretinden kaçınmak için aylık sınırda otomatik duraklatmayı seçin.",
    "Access provisioning": "Erişim atama",
    "Approvals record a decision. Role assignment and PIM activation are managed separately.": "Onay, kararı kayda geçirir. Rol ataması ve PIM etkinleştirmesi ayrıca yönetilir.",
    "Configuration": "Yapılandırma",
    "Key Vault reference": "Key Vault referansı",
    "Application Insights": "Application Insights",
    "Configured": "Yapılandırıldı",
    "Not configured": "Yapılandırılmadı",
    "Approve request": "Talebi onayla",
    "Decision note (optional)": "Karar notu (isteğe bağlı)",
    "e.g. Approved temporary access through PIM.": "Örn. PIM üzerinden geçici erişim onaylandı.",
    "Confirm approval": "Onayı tamamla",
    "Reject request": "Talebi reddet",
    "Request a less privileged role or a shorter JIT activation.": "Daha düşük yetkili bir rol veya daha kısa JIT süresi isteyin.",
    "Least privilege": "En az yetki",
    "Add a clear business justification, resource scope, and ticket reference.": "İş gerekçesini, kaynak kapsamını ve ilgili kayıt numarasını ekleyin.",
    "Insufficient justification": "Yetersiz gerekçe",
    "Manager approval is required for production access.": "Üretim ortamına erişim için yönetici onayı gerekiyor.",
    "Manager approval required": "Yönetici onayı gerekli",
    "Rejection reason (required)": "Ret gerekçesi (zorunlu)",
    "Explain why this request was rejected.": "Talebin neden reddedildiğini açıklayın.",
    "Confirm rejection": "Reddi tamamla",
    "Sign out": "Oturumu kapat",
    "Language": "Dil",
    "Appearance": "Görünüm",
    "Light": "Açık",
    "Dark": "Koyu",
    "Apply preferences": "Tercihleri uygula",
    "Local development": "Yerel geliştirme",
    "Local demo": "Yerel demo",
    "Azure Subscription (Contributor)": "Azure Aboneliği (Contributor)",
    "Microsoft Entra ID group": "Microsoft Entra ID grubu",
    "Azure SQL / Storage account": "Azure SQL / Depolama hesabı",
    "Other enterprise resource": "Diğer kurumsal kaynak",
    "Reader": "Okuyucu (Reader)",
    "Contributor": "Katkıda Bulunan (Contributor)",
    "Owner": "Sahip (Owner)",
    "7 days": "7 gün",
    "30 days": "30 gün",
    "90 days": "90 gün",
    "Permanent": "Kalıcı",
    "High": "Yüksek",
    "Urgent": "Acil",
    "Delivered": "Teslim edildi",
    "Error": "Hata",
    "Configuration error": "Yapılandırma hatası",
    "Connection error": "Bağlantı hatası",
    "Reader can view resources. Assign access at the required resource scope.": "Reader kaynakları görüntüleyebilir. Erişimi yalnızca gerekli kaynak kapsamına atayın.",
    "Contributor can change and delete resources. Use the narrowest scope.": "Contributor kaynakları değiştirebilir ve silebilir. En dar kapsamı kullanın.",
    "Owner can manage resources and assign roles. Use a narrow scope and prefer PIM.": "Owner kaynakları yönetebilir ve rol atayabilir. Kapsamı dar tutun ve PIM’i tercih edin.",
    "Set a PIM activation limit and require MFA and approval.": "PIM etkinleştirme süresini sınırlayın, MFA ve onay isteyin.",
    "Verify the role and resource scope.": "Rolü ve kaynak kapsamını doğrulayın.",
    "The {days}-day estimate uses the {basis} date.": "{days} günlük tahmin {basis} tarihine göre hesaplanır.",
    "approval": "onay",
    "request": "talep",
    "The date shown is hypothetical for a rejected request.": "Reddedilen talep için gösterilen tarih varsayımsaldır.",
    "The PIM policy sets the activation duration.": "Etkinleştirme süresi PIM ilkesiyle belirlenir.",
    "Permanent access requires justification and regular access reviews.": "Kalıcı erişim gerekçe ve düzenli erişim incelemesi gerektirir.",
    "PIM activations are time-limited even for permanent eligibility.": "Kalıcı uygunlukta bile PIM etkinleştirme süresi sınırlıdır.",
    "Verify the requested duration.": "Talep edilen süreyi doğrulayın.",
    "Security verification failed. Refresh the page and try again.": "Güvenlik doğrulaması başarısız oldu. Sayfayı yenileyip tekrar deneyin.",
    "This action requires the approver role.": "Bu işlem için onay yetkisi gerekir.",
    "Azure SQL is temporarily unavailable.": "Azure SQL geçici olarak kullanılamıyor.",
    "The database may be starting. Wait a few seconds and open the requests page again.": "Veritabanı başlatılıyor olabilir. Birkaç saniye bekleyip talepler sayfasını tekrar açın.",
    "Back to requests": "Taleplere dön",
    "Enter a resource, subscription, or Entra ID group name.": "Bir kaynak, abonelik veya Entra ID grup adı girin.",
    "Enter a business justification of at least 10 characters.": "En az 10 karakterlik iş gerekçesi girin.",
    "Request {code} submitted. Teams delivery: {status}.": "{code} numaralı talep gönderildi. Teams teslim durumu: {status}.",
    "Request not found.": "Talep bulunamadı.",
    "{code} is already {status}.": "{code} numaralı talebin mevcut durumu: {status}.",
    "Someone else already updated this request. Refresh to view the latest status.": "Bu talep başka bir işlemle güncellendi. Son durumu görmek için sayfayı yenileyin.",
    "{code} approved. Teams delivery: {status}.": "{code} numaralı talep onaylandı. Teams teslim durumu: {status}.",
    "{code} rejected. Teams delivery: {status}.": "{code} numaralı talep reddedildi. Teams teslim durumu: {status}.",
    "Enter a rejection reason of at least five characters.": "En az beş karakterlik ret gerekçesi girin.",
    "Event not found.": "Olay bulunamadı.",
    "{code} Teams delivery: {status}": "{code} Teams teslim durumu: {status}",
    "{code} will be approved.": "{code} numaralı talep onaylanacak.",
    "Enter a reason to reject {code}.": "{code} numaralı talebi reddetmek için gerekçe girin.",
}


def _locale() -> str:
    return "tr" if has_request_context() and session.get("locale") == "tr" else "en"


def tr(message: str, **values: Any) -> str:
    localized = TURKISH_TEXT.get(message, message) if _locale() == "tr" else message
    return localized.format(**values) if values else localized


def _webhook_label(status: str) -> str:
    prefix, separator, suffix = status.partition(" (")
    return tr(prefix) + separator + suffix


# Export low-cardinality metrics without request bodies, identities, or URLs.
_metrics_lock = Lock()
_http_metrics = None


def _record_http_metric(status_code: int):
    connection_string = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING")
    if not connection_string or not hasattr(g, "http_started"):
        return
    global _http_metrics
    try:
        if _http_metrics is None:
            with _metrics_lock:
                if _http_metrics is None:
                    from azure.monitor.opentelemetry.exporter import AzureMonitorMetricExporter
                    from opentelemetry.sdk.metrics import MeterProvider
                    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

                    exporter = AzureMonitorMetricExporter(
                        connection_string=connection_string, disable_offline_storage=True,
                    )
                    meter = MeterProvider(metric_readers=[
                        PeriodicExportingMetricReader(exporter, export_interval_millis=60000)
                    ]).get_meter("enterprise-access-portal")
                    _http_metrics = (
                        meter.create_counter("portal.http.requests"),
                        meter.create_histogram("portal.http.duration", unit="ms"),
                    )
        attributes = {"endpoint": request.endpoint or "unknown", "status_class": f"{status_code // 100}xx"}
        _http_metrics[0].add(1, attributes)
        _http_metrics[1].record((time.perf_counter() - g.http_started) * 1000, attributes)
    except Exception:
        logger.warning("Azure Monitor metrics could not be recorded.")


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


@cache
def _managed_identity_driver():
    import mssql_python

    mssql_python.pooling(enabled=False)
    return mssql_python


class MssqlRows:
    def __init__(self, cursor):
        self.cursor = cursor

    @property
    def rowcount(self):
        return self.cursor.rowcount

    def fetchone(self):
        row = self.cursor.fetchone()
        return self._as_dict(row) if row is not None else None

    def fetchall(self):
        return [self._as_dict(row) for row in self.cursor.fetchall()]

    def _as_dict(self, row):
        return dict(zip((column[0] for column in self.cursor.description), row))

    def nextset(self):
        return self.cursor.nextset()

    def close(self):
        self.cursor.close()


class AzureSqlUnavailable(ServiceUnavailable):
    """The app could not open an Azure SQL connection."""


_SQL_CONNECT_DELAYS = (0, 5, 10, 20, 20)


def _connect_azure_sql(connect, driver_error):
    for index, delay in enumerate(_SQL_CONNECT_DELAYS):
        if delay:
            time.sleep(delay)
        try:
            return connect()
        except driver_error as exc:
            message = str(exc).casefold()
            resuming = bool(re.search(r"\b40613\b", message)) or (
                "is not currently available" in message and "retry the connection" in message
            )
            if not resuming or index == len(_SQL_CONNECT_DELAYS) - 1:
                logger.warning("Azure SQL connection unavailable (resume retry: %s).", resuming)
                raise AzureSqlUnavailable() from None


class AzureSqlConnection:
    def __init__(self):
        if SQL_MANAGED_IDENTITY:
            mssql_python = _managed_identity_driver()
            server = AZURE_SQL_SETTINGS["server"]
            database = AZURE_SQL_SETTINGS["database"]
            if not re.fullmatch(r"[a-zA-Z0-9-]+\.database\.windows\.net", server):
                raise ValueError("Managed identity requires the Azure SQL server hostname.")
            if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", database):
                raise ValueError("Invalid Azure SQL database name.")
            connection_string = (
                f"Server=tcp:{server},1433;Database={database};Authentication=ActiveDirectoryMSI;"
                "Encrypt=Yes;TrustServerCertificate=No;"
            )
            self.connection = _connect_azure_sql(
                lambda: mssql_python.connect(connection_string, timeout=15),
                mssql_python.Error,
            )
            return

        import pymssql

        self.connection = _connect_azure_sql(
            lambda: pymssql.connect(
                **AZURE_SQL_SETTINGS,
                encryption="require",
                tds_version="7.4",
                charset="UTF-8",
                login_timeout=8,
                timeout=15,
                as_dict=True,
            ),
            pymssql.Error,
        )

    def execute(self, sql: str, params: tuple = ()):
        cursor = self.connection.cursor()
        try:
            if SQL_MANAGED_IDENTITY:
                if params:
                    cursor.execute(sql, params)
                else:
                    cursor.execute(sql)
                return MssqlRows(cursor)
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
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return (
            "Configuration error",
            "NOTIFY_WEBHOOK_URL must be a valid HTTPS URL.",
        )

    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    connection = None
    try:
        connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=5)
        destination = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        connection.request("POST", destination, body=encoded, headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"EnterpriseAccessPortal/{APP_VERSION}",
        })
        status_code = connection.getresponse().status
        if 200 <= status_code < 300:
            return (
                f"Delivered (HTTP {status_code})",
                f"Delivered to the Teams webhook (HTTP {status_code}).",
            )
        return f"Error (HTTP {status_code})", f"The webhook returned HTTP {status_code}."
    except (http.client.HTTPException, OSError, ValueError):
        logger.warning("Teams webhook delivery failed.")
        return "Connection error", "The Teams webhook could not be reached."
    finally:
        if connection is not None:
            connection.close()


def dispatch_email_notification(request_code: str, event_type: str) -> str:
    smtp_user = os.environ.get("PORTAL_SMTP_USER")
    smtp_password = os.environ.get("PORTAL_SMTP_PASSWORD")
    recipient = os.environ.get("PORTAL_EMAIL_TO")
    if not all((smtp_user, smtp_password, recipient)):
        return "Not configured"

    event = EVENT_LABELS.get(event_type, "Updated")
    try:
        message = EmailMessage()
        message["Subject"] = f"Access portal · {request_code} · {event}"
        message["From"] = smtp_user
        message["To"] = recipient
        message.set_content(
            f"Access request {request_code}: {event}.\n"
            f"Open the portal to review the request: {_portal_base_url()}{url_for('review_panel')}\n"
        )
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=5) as smtp:
            smtp.starttls(context=ssl.create_default_context())
            smtp.login(smtp_user, smtp_password)
            refused = smtp.send_message(message)
        return "Error" if refused else "Delivered"
    except (smtplib.SMTPException, OSError, ValueError):
        logger.warning("Request email delivery failed.")
        return "Error"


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

            _ensure_column(conn, "event_logs", "email_status", "TEXT")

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
        if SQL_MANAGED_IDENTITY:
            # Azure administrators apply schema changes separately from the runtime identity.
            row = db.execute("SELECT value FROM dbo.portal_meta WHERE [key] = 'session_secret'").fetchone()
            if not row:
                raise RuntimeError("Provision the Azure SQL schema and session metadata first.")
            return row["value"]
        # Serialize schema initialization and session secret creation across workers.
        schema = db.execute("""
            SET XACT_ABORT ON;
            IF @@TRANCOUNT = 0 BEGIN TRANSACTION;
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
            IF COL_LENGTH(N'dbo.event_logs', 'email_status') IS NULL
                ALTER TABLE dbo.event_logs ADD email_status nvarchar(40) NULL;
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


def _seed_demo_requests(db: DatabaseConnection) -> None:
    """Add one batch of fictional requests without sending notifications."""
    prefix = "DEMO-ACCESS-"
    if isinstance(db, AzureSqlConnection):
        # Serialize the existence check and inserts across App Service workers.
        db.execute("IF @@TRANCOUNT = 0 BEGIN TRANSACTION").close()
        existing = db.execute(
            "SELECT id FROM dbo.access_requests WITH (TABLOCKX, HOLDLOCK) WHERE request_code LIKE ?",
            (prefix + "%",),
        )
    else:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute(
            "SELECT id FROM access_requests WHERE request_code LIKE ?", (prefix + "%",)
        )
    try:
        seeded = existing.fetchone() is not None
    finally:
        existing.close()
    if not seeded:
        scenarios = (
            ("Azure Key Vault", "Reader", "Review secret metadata for the deployment checklist."),
            ("Microsoft Entra ID group", "Reader", "Validate pilot group membership for onboarding."),
            ("Azure Subscription (Contributor)", "Contributor", "Configure monitoring in a sandbox resource group."),
            ("Azure SQL / Storage account", "JIT / PIM", "Investigate a synthetic database performance alert."),
            ("Azure DevOps / GitHub Enterprise", "Reader", "Review release evidence for the demo audit."),
        )
        for number in range(1, 21):
            target, level, justification = scenarios[(number - 1) % len(scenarios)]
            db.execute(
                """
                INSERT INTO access_requests (
                    request_code, requester_email, target_system, resource_detail,
                    access_level, duration, priority, justification, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"{prefix}{number:02d}", f"demo.requester{number:02d}@example.test",
                    target, f"demo-resource-{number:02d}", level,
                    DURATIONS[(number - 1) // len(scenarios)],
                    PRIORITIES[(number - 1) % len(PRIORITIES)],
                    f"[Demo] {justification}", STATUS_PENDING, _utc_now_iso(),
                ),
            ).close()
    db.commit()


app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.environ.get("SECRET_KEY")
if DB_ENGINE == "sqlite":
    sqlite_secret = init_db_and_secret()
    app.secret_key = app.secret_key or sqlite_secret
    if DEMO_MODE:
        with app.app_context():
            _seed_demo_requests(get_db())
else:
    # Initialize before Flask opens its session. Retry transient failures on the next request.
    azure_schema_ready = False
    azure_init_lock = Lock()
    flask_wsgi_app = app.wsgi_app

    def azure_wsgi_app(environ, start_response):
        global azure_schema_ready
        environ["portal.db_started"] = time.perf_counter()
        if (
            os.environ.get("WEBSITE_SITE_NAME")
            and environ.get("PATH_INFO") != "/health"
            and not environ.get("HTTP_X_MS_CLIENT_PRINCIPAL_NAME")
        ):
            # App Service warms the container before authenticated traffic arrives.
            return flask_wsgi_app(environ, start_response)
        if not azure_schema_ready:
            with azure_init_lock:
                if not azure_schema_ready:
                    try:
                        azure_secret = _init_azure_schema()
                        app.secret_key = app.secret_key or azure_secret
                        if DEMO_MODE:
                            with app.app_context():
                                _seed_demo_requests(get_db())
                        azure_schema_ready = True
                    except Exception as exc:
                        logger.warning("Azure SQL schema initialization failed (%s).", type(exc).__name__)
                        environ["portal.db_unavailable"] = True
        return flask_wsgi_app(environ, start_response)

    app.wsgi_app = azure_wsgi_app


@app.before_request
def check_database_startup():
    if request.environ.get("portal.db_unavailable") and request.endpoint != "health":
        raise AzureSqlUnavailable()


@app.errorhandler(AzureSqlUnavailable)
def azure_sql_unavailable(_error):
    response = Response(render_template_string(
        """<!doctype html>
        <html lang="{{ locale }}"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
        <title>{{ title }}</title>
        <main><h1>{{ title }}</h1><p>{{ guidance }}</p><a href="{{ url_for('index') }}">{{ retry }}</a></main>
        </html>""",
        locale=_locale(),
        title=tr("Azure SQL is temporarily unavailable."),
        guidance=tr("The database may be starting. Wait a few seconds and open the requests page again."),
        retry=tr("Back to requests"),
    ), status=503, mimetype="text/html")
    response.headers["Retry-After"] = "10"
    return response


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
        roles = set()
        for claim in data.get("claims", []):
            typ = claim.get("typ", "")
            val = claim.get("val", "")
            if typ in {"roles", "role", "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"}:
                if isinstance(val, str):
                    roles.add(val)
            if typ and val and typ not in claims_map:
                claims_map[typ] = val
        return {
            "auth_typ": data.get("auth_typ", "aad"),
            "roles": roles,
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
    hosted = bool(os.environ.get("WEBSITE_SITE_NAME"))
    trust_headers = hosted or app.testing
    principal_name = request.headers.get("X-MS-CLIENT-PRINCIPAL-NAME", "").strip() if trust_headers else ""
    principal_header = request.headers.get("X-MS-CLIENT-PRINCIPAL", "").strip()
    principal_idp = request.headers.get("X-MS-CLIENT-PRINCIPAL-IDP", "").strip()
    claims_info = _decode_easy_auth_principal(principal_header) if trust_headers else {}
    if hosted and not principal_name:
        abort(401)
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
    roles = claims_info.get("roles", set())
    entra_roles_required = os.environ.get("PORTAL_AUTH_MODE") == "entra"
    if hosted and entra_roles_required and not roles.intersection({"Requester", "Approver", "Auditor"}):
        abort(403, description=tr("A portal application role is required."))
    is_approver = "Approver" in roles or (not entra_roles_required and email.lower() in approvers)
    is_auditor = "Auditor" in roles
    can_request = not is_auditor or "Requester" in roles or is_approver

    return {
        "email": email,
        "display_name": claims_info.get("display_name") or email.split("@")[0],
        "is_approver": is_approver,
        "can_review": is_approver or is_auditor,
        "can_request": can_request,
        "role_label": "Approver" if is_approver else "Auditor" if is_auditor else "Requester",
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
        abort(400, description=tr("Security verification failed. Refresh the page and try again."))


def approver_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user["is_approver"]:
            abort(403, description=tr("This action requires the approver role."))
        return fn(*args, **kwargs)

    return wrapper


def auditor_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not get_current_user()["can_review"]:
            abort(403, description=tr("This action requires the approver or auditor role."))
        return fn(*args, **kwargs)

    return wrapper


def _portal_base_url() -> str:
    hostname = os.environ.get("WEBSITE_HOSTNAME", "")
    if hostname and re.fullmatch(r"[a-zA-Z0-9.-]+", hostname):
        return f"https://{hostname}"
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
        portal_url=_portal_base_url() + url_for("review_panel", request_id=req_row["id"]),
    )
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
            "Pending delivery",
            "The decision is committed before notification delivery.",
            json.dumps(card_payload, ensure_ascii=False, indent=2),
            _utc_now_iso(),
        ),
    )
    db.commit()
    webhook_status, webhook_detail = dispatch_teams_webhook(card_payload)
    email_status = dispatch_email_notification(req_row["request_code"], event_type)
    db.execute(
        """UPDATE event_logs SET webhook_status = ?, webhook_detail = ?, email_status = ?
           WHERE request_id = ? AND event_type = ? AND webhook_status = 'Pending delivery'""",
        (webhook_status, webhook_detail, email_status, req_row["id"], event_type),
    )
    db.commit()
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
        "db_auth": (
            "Managed identity" if SQL_MANAGED_IDENTITY
            else "SQL authentication" if DB_ENGINE == "azure-sql"
            else "Local database file"
        ),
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


def _access_timing(row: dict[str, Any], *, localized: bool = False) -> dict[str, Any]:
    def label(message, **values):
        return tr(message, **values) if localized else message.format(**values)

    role_note = label(ROLE_SECURITY_NOTES.get(row["access_level"], "Verify the role and resource scope."))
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
        duration_note = label("The {days}-day estimate uses the {basis} date.", days=days, basis=label(basis))
        if row["status"] == STATUS_REJECTED:
            duration_note += " " + label("The date shown is hypothetical for a rejected request.")
        if row["access_level"] == ACCESS_LEVELS[3]:
            duration_note += " " + label("The PIM policy sets the activation duration.")
    elif row["duration"] == DURATIONS[3]:
        duration_note = label("Permanent access requires justification and regular access reviews.")
        if row["access_level"] == ACCESS_LEVELS[3]:
            duration_note += " " + label("PIM activations are time-limited even for permanent eligibility.")
    else:
        duration_note = label("Verify the requested duration.")
    return {
        "security_note": role_note,
        "duration_note": duration_note,
        "estimated_end_utc": estimated_end,
    }


def _management_overview(rows: list[dict[str, Any]]) -> dict[str, int | str]:
    now = datetime.now(timezone.utc).date()
    decision_minutes = []
    expiring = 0
    for row in rows:
        if row["decision_at"]:
            try:
                decided = datetime.strptime(row["decision_at"], "%Y-%m-%d %H:%M:%S UTC")
                created = datetime.strptime(row["created_at"], "%Y-%m-%d %H:%M:%S UTC")
                if decided >= created:
                    decision_minutes.append((decided - created).total_seconds() / 60)
            except (ValueError, TypeError):
                pass
        if row["status"] == STATUS_APPROVED:
            end = _access_timing(row)["estimated_end_utc"]
            if end and now.isoformat() <= end[:10] <= (now + timedelta(days=7)).isoformat():
                expiring += 1
    return {
        "high_risk": sum(
            row["status"] == STATUS_PENDING
            and (row["access_level"] in {"Owner", "Contributor"} or row["duration"] == "Permanent")
            for row in rows
        ),
        "expiring": expiring,
        "decision_minutes": round(median(decision_minutes)) if decision_minutes else "—",
    }


def _csv_cell(value: Any) -> Any:
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))
    ):
        return "'" + value
    return value


@app.route("/audit/export/<export_format>", methods=["GET"])
@auditor_required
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


@app.post("/preferences")
def set_preferences():
    verify_csrf_token()
    locale = request.form.get("locale")
    theme = request.form.get("theme")
    if locale in {"en", "tr"}:
        session["locale"] = locale
    if theme in {"light", "dark"}:
        session["theme"] = theme
    panel_endpoint = "index"
    if request.form.get("panel") == "review" and get_current_user()["can_review"]:
        panel_endpoint = "review_panel"
    return redirect(url_for(
        panel_endpoint,
        request_id=request.form.get("request_id", type=int),
        tab=request.form.get("tab", "requests"),
        status=request.form.get("status", "All"),
        q=request.form.get("q", ""),
    ), code=303)


@app.route("/", methods=["GET"])
def index():
    return _render_workspace(review_mode=False)


@app.get("/onay")
@auditor_required
def review_panel():
    return _render_workspace(review_mode=True)


def _render_workspace(*, review_mode: bool):
    user = get_current_user()
    db = get_db()

    requested_tab = request.args.get("tab", "requests").strip()
    allowed_tabs = {"requests", "teams", "architecture"} if review_mode else {"requests"}
    active_tab = requested_tab if requested_tab in allowed_tabs else "requests"

    status_filter = _request_value("status", request.args.get("status", "All").strip())
    search_query = request.args.get("q", "").strip()

    if review_mode:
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
            or q_lower in tr(r["target_system"]).lower()
            or q_lower in r["resource_detail"].lower()
            or q_lower in r["justification"].lower()
            or q_lower in (r["rejection_reason"] or "").lower()
        ]

    for row in filtered_requests:
        row.update(_access_timing(row, localized=True))

    events: list[dict[str, Any]] = []
    if active_tab == "teams":
        event_rows = db.execute(
            "SELECT TOP (100) * FROM event_logs ORDER BY id DESC"
            if DB_ENGINE == "azure-sql"
            else "SELECT * FROM event_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()
        events = [_event_view(row) for row in event_rows]

    arch_status = _collect_architecture_status(user) if active_tab == "architecture" else {}
    overview = _management_overview(all_requests) if review_mode and active_tab == "requests" else {}
    request_id = request.args.get("request_id", type=int)
    timeline_request = next((row for row in all_requests if row["id"] == request_id), None)
    timeline = []
    if active_tab == "requests" and timeline_request is not None:
        timeline = [_event_view(row) for row in db.execute(
            "SELECT * FROM event_logs WHERE request_id = ? ORDER BY id",
            (request_id,),
        ).fetchall()]
        if not review_mode:
            for event in timeline:
                event.pop("webhook_display_detail", None)

    return render_template_string(
        PORTAL_HTML,
        tr=tr,
        csp_nonce=g.csp_nonce,
        overview=overview,
        timeline=timeline,
        timeline_request=timeline_request,
        locale=_locale(),
        theme="dark" if session.get("theme") == "dark" else "light",
        app_title=APP_TITLE,
        app_subtitle=APP_SUBTITLE,
        footer_label=FOOTER_LABEL,
        user=user,
        review_mode=review_mode,
        demo_mode=DEMO_MODE,
        panel_endpoint="review_panel" if review_mode else "index",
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
    if not user["can_request"]:
        abort(403, description=tr("This role cannot submit access requests."))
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
        flash(tr("Enter a resource, subscription, or Entra ID group name."), "error")
        return redirect(url_for("index", tab="requests", compose=1))

    if not justification or len(justification) < 10:
        flash(tr("Enter a business justification of at least 10 characters."), "error")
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

    logger.info("Access request created: %s (webhook=%s)", req_code, webhook_status)
    flash(
        tr("Request {code} submitted. Teams delivery: {status}.", code=req_code, status=_webhook_label(webhook_status)),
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
        abort(404, description=tr("Request not found."))
    if not DEMO_MODE and row["requester_email"].casefold() == user["email"].casefold():
        abort(403, description=tr("You cannot decide your own request."))
    current_status = _request_value("status", row["status"])
    if current_status != STATUS_PENDING:
        flash(tr("{code} is already {status}.", code=row["request_code"], status=tr(current_status).lower()), "error")
        return redirect(url_for("review_panel", tab="requests"))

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
        flash(tr("Someone else already updated this request. Refresh to view the latest status."), "error")
        return redirect(url_for("review_panel", tab="requests"))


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

    logger.info("Access request approved: %s", updated_row["request_code"])
    flash(
        tr("{code} approved. Teams delivery: {status}.", code=updated_row["request_code"], status=_webhook_label(webhook_status)),
        "success",
    )
    return redirect(url_for("review_panel", tab="requests"))


@app.route("/requests/<int:req_id>/reject", methods=["POST"])
@approver_required
def reject_request(req_id: int):
    verify_csrf_token()
    user = get_current_user()
    db = get_db()

    row = db.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
    if not row:
        abort(404, description=tr("Request not found."))
    if row["requester_email"].casefold() == user["email"].casefold():
        abort(403, description=tr("You cannot decide your own request."))
    current_status = _request_value("status", row["status"])
    if current_status != STATUS_PENDING:
        flash(tr("{code} is already {status}.", code=row["request_code"], status=tr(current_status).lower()), "error")
        return redirect(url_for("review_panel", tab="requests"))

    rejection_reason = request.form.get("rejection_reason", "").strip()[:600]
    if not rejection_reason or len(rejection_reason) < 5:
        flash(tr("Enter a rejection reason of at least five characters."), "error")
        return redirect(url_for("review_panel", tab="requests"))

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
        flash(tr("Someone else already updated this request. Refresh to view the latest status."), "error")
        return redirect(url_for("review_panel", tab="requests"))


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

    logger.info("Access request rejected: %s", updated_row["request_code"])
    flash(
        tr("{code} rejected. Teams delivery: {status}.", code=updated_row["request_code"], status=_webhook_label(webhook_status)),
        "success",
    )
    return redirect(url_for("review_panel", tab="requests"))


@app.route("/events/<int:event_id>/replay", methods=["POST"])
@approver_required
def replay_event_webhook(event_id: int):
    verify_csrf_token()
    db = get_db()
    ev = db.execute("SELECT * FROM event_logs WHERE id = ?", (event_id,)).fetchone()
    if not ev:
        abort(404, description=tr("Event not found."))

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

    flash(tr("{code} Teams delivery: {status}", code=ev["request_code"], status=_webhook_label(webhook_status)), "success")
    return redirect(url_for("review_panel", tab="teams"))


# ---------------------------------------------------------------------------
# Portal template
# ---------------------------------------------------------------------------

PORTAL_HTML = r"""<!DOCTYPE html>
<html lang="{{ locale }}" data-theme="{{ theme }}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{{ tr(app_title) }}</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f3f6f5;
      --surface: #fff;
      --subtle: #f6f8f7;
      --hover: #edf3f0;
      --line: #dbe4df;
      --strong-line: #bfcfc7;
      --text-primary: #172821;
      --text-secondary: #40564c;
      --text-muted: #536a60;
      --accent: #06654f;
      --accent-hover: #074f40;
      --accent-soft: #dfeee8;
      --on-accent: #fff;
      --focus: #04785c;
      --success: #136248;
      --success-bg: #e8f4ed;
      --warning: #76520c;
      --warning-bg: #fbf2d9;
      --danger: #9b302e;
      --danger-bg: #fae9e7;
      --shadow: 0 12px 34px rgb(21 45 35 / 9%);
      --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Consolas, monospace;
    }

    :root[data-theme="dark"] {
      color-scheme: dark;
      --bg: #111916;
      --surface: #18241f;
      --subtle: #1d2b25;
      --hover: #23382e;
      --line: #34483e;
      --strong-line: #4e685a;
      --text-primary: #eef6f1;
      --text-secondary: #bfcec5;
      --text-muted: #a0b5aa;
      --accent: #96d7bd;
      --accent-hover: #b5e8d2;
      --accent-soft: #223f34;
      --on-accent: #12271d;
      --focus: #a2e2c9;
      --success: #a0ddbb;
      --success-bg: #213c2f;
      --warning: #f1d08a;
      --warning-bg: #40351e;
      --danger: #ffc0b9;
      --danger-bg: #482c2a;
      --shadow: 0 12px 36px rgb(0 0 0 / 24%);
    }

    *, *::before, *::after { box-sizing: border-box; }
    [hidden] { display: none !important; }
    html { background: var(--bg); }
    body {
      display: grid;
      grid-template: auto 1fr auto / 228px minmax(0, 1fr);
      min-height: 100dvh;
      margin: 0;
      color: var(--text-primary);
      font: 0.9rem/1.5 var(--font-sans);
    }

    a { color: var(--accent); }
    :focus-visible { outline: 2px solid var(--focus); outline-offset: 3px; }
    .skip-link { position: absolute; inset: 12px auto auto 12px; transform: translateY(-200%); z-index: 10; padding: 10px 16px; background: var(--surface); }
    .skip-link:focus { transform: none; }
    .topbar {
      grid-column: 1 / -1;
      border-bottom: 1px solid var(--line);
      background: var(--surface);
      position: relative;
      z-index: 3;
    }

    .topbar-inner { min-height: 72px; padding: 12px 32px; display: flex; justify-content: space-between; align-items: center; gap: 20px; }
    .brand-group, .user-panel, .user-chip { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .brand-logo { display: grid; place-items: center; flex: 0 0 36px; height: 36px; background: var(--accent); color: var(--on-accent); border-radius: 8px; }
    .brand-title { margin: 0; font-size: 0.98rem; font-weight: 700; letter-spacing: -0.016em; }
    .brand-subtitle { margin: 0; color: var(--text-muted); font-size: 0.73rem; }
    .user-panel { gap: 18px; }
    .user-avatar { display: grid; place-items: center; width: 34px; height: 34px; background: var(--accent-soft); color: var(--accent); border-radius: 50%; font-weight: 700; font-size: 0.72rem; text-transform: uppercase; flex: none; }
    .user-meta { display: grid; min-width: 0; }
    .user-email { font-weight: 600; font-size: 0.81rem; overflow-wrap: anywhere; }
    .user-auth-source { font-size: 0.72rem; color: var(--text-muted); }
    .role-badge { color: var(--accent); background: var(--accent-soft); border-radius: 5px; font-size: 0.72rem; font-weight: 650; padding: 3px 7px; justify-self: start; }
    .preferences { display: flex; gap: 9px; align-items: center; }
    .preferences select { width: auto; min-height: 36px; padding: 5px 9px; font-size: 0.78rem; }
    .preference-button { min-height: 36px; padding: 4px 10px; }
    .tabbar-wrap { grid-row: 2 / 4; background: var(--surface); border-right: 1px solid var(--line); }
    .tabbar { display: grid; gap: 4px; padding: 25px 14px; position: sticky; top: 0; }
    .tab-link {
      display: flex;
      align-items: center;
      gap: 11px;
      min-height: 43px;
      padding: 10px 13px;
      border: 1px solid transparent;
      border-radius: 7px;
      color: var(--text-secondary);
      font-size: 0.84rem;
      font-weight: 600;
      text-decoration: none;
    }
    .tab-link svg { width: 17px; height: 17px; flex: none; }
    .tab-link:hover { background: var(--hover); }
    .tab-link.active { border-color: var(--line); color: var(--accent); background: var(--accent-soft); }
    .main { width: 100%; max-width: 1550px; margin: 0 auto; padding: 38px clamp(22px, 3.3vw, 54px); }
    .workspace-header { display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 16px 25px; margin: 0 0 26px; }
    .workspace-header h2 { font-size: clamp(2rem, 4vw, 3.1rem); letter-spacing: -0.055em; line-height: 1.05; margin: 0; font-weight: 700; }
    .workspace-header p { color: var(--text-secondary); margin: 9px 0 0; max-width: 58ch; }
    .flash-stack { display: grid; gap: 8px; margin-bottom: 18px; }
    .flash { padding: 11px 14px; border: 1px solid var(--line); border-radius: 7px; }
    .flash.success { background: var(--success-bg); color: var(--success); }
    .flash.error { background: var(--danger-bg); color: var(--danger); }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid var(--line); border-radius: 12px; background: var(--surface); margin: 0 0 28px; }
    .kpi-card { padding: 16px clamp(14px, 2.4vw, 25px); min-width: 0; border-inline-end: 1px solid var(--line); }
    .kpi-card:last-child { border-inline-end: 0; }
    .kpi-label { color: var(--text-secondary); font-size: 0.79rem; font-weight: 630; }
    .kpi-value { font-size: 2rem; font-weight: 690; line-height: 1.2; letter-spacing: -0.04em; font-variant-numeric: tabular-nums; margin-top: 5px; }
    .kpi-head { display: flex; align-items: center; justify-content: space-between; gap: 5px; }
    .kpi-card.pending .kpi-value { color: var(--warning); }
    .kpi-card.approved .kpi-value { color: var(--success); }
    .kpi-card.rejected .kpi-value { color: var(--danger); }
    .card, .arch-card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; min-width: 0; }
    .card-header, .modal-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; padding: 18px 20px; border-bottom: 1px solid var(--line); }
    .card-title, .modal-header h3, .arch-card h3 { margin: 0; font-size: 1.04rem; line-height: 1.3; letter-spacing: -0.015em; }
    .card-subtitle { margin: 5px 0 0; color: var(--text-secondary); font-size: 0.8rem; }
    .card-body, .modal-body { padding: 20px; }
    .form-group { margin-bottom: 14px; min-width: 0; }
    .form-row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    label { display: block; margin-bottom: 5px; color: var(--text-primary); font-size: 0.82rem; font-weight: 630; }
    input[type="text"], textarea, select {
      width: 100%;
      border: 1px solid var(--strong-line);
      border-radius: 6px;
      min-height: 40px;
      padding: 8px 10px;
      background: var(--surface);
      color: var(--text-primary);
      font: inherit;
    }
    input::placeholder, textarea::placeholder { color: var(--text-muted); }
    textarea { min-height: 86px; resize: vertical; }
    .btn, .reason-chip, .btn-logout {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      min-height: 38px;
      padding: 7px 12px;
      border: 1px solid transparent;
      border-radius: 6px;
      font: 650 0.82rem/1.3 var(--font-sans);
      text-decoration: none;
      cursor: pointer;
    }
    .workspace-action { min-height: 42px; padding-inline: 17px; background: var(--accent); color: var(--on-accent); }
    .workspace-action:hover { background: var(--accent-hover); }
    .workspace-action span { font-size: 1.2em; }
    .btn-secondary, .reason-chip, .btn-logout { border-color: var(--strong-line); background: var(--surface); color: var(--text-primary); }
    .btn-secondary:hover, .reason-chip:hover, .btn-logout:hover { background: var(--hover); }
    .btn-approve { background: var(--success-bg); color: var(--success); }
    .btn-reject { background: var(--danger-bg); color: var(--danger); }
    .btn-approve:hover, .btn-reject:hover { border-color: currentColor; }
    button:disabled { cursor: not-allowed; opacity: 0.55; }
    .export-menu { position: relative; }
    .export-menu summary { list-style: none; }
    .export-menu summary::-webkit-details-marker { display: none; }
    .export-menu summary::after { content: "▾"; }
    .export-options { position: absolute; z-index: 2; inset: calc(100% + 7px) 0 auto auto; min-width: 150px; padding: 5px; background: var(--surface); border: 1px solid var(--line); border-radius: 7px; box-shadow: var(--shadow); }
    .export-options a { display: block; padding: 8px 9px; border-radius: 5px; text-decoration: none; font-weight: 600; }
    .export-options a:hover { background: var(--hover); }
    .filter-bar, .filter-pills, .search-form { display: flex; align-items: center; gap: 8px; }
    .filter-bar { flex-wrap: wrap; justify-content: space-between; padding: 12px 20px; }
    .filter-pills { flex-wrap: wrap; }
    .pill { color: var(--text-secondary); border: 1px solid transparent; border-radius: 6px; padding: 6px 10px; text-decoration: none; font-size: 0.8rem; font-weight: 630; }
    .pill.active { color: var(--accent); background: var(--accent-soft); }
    .pill:hover { border-color: var(--strong-line); }
    .search-form .search-input { width: min(19vw, 220px); min-width: 120px; min-height: 38px; font-size: 0.82rem; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.81rem; }
    thead th { text-align: left; padding: 10px 14px; border-block: 1px solid var(--line); background: var(--subtle); color: var(--text-secondary); font-size: 0.73rem; font-weight: 680; }
    tbody td { padding: 13px 14px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
    tbody tr:last-child td { border-bottom: 0; }
    tbody tr:hover { background: var(--subtle); }
    .mono, .req-code { font-family: var(--font-mono); font-size: 0.73rem; }
    .req-code { white-space: nowrap; font-weight: 700; color: var(--accent); }
    .sub-text { display: block; margin-top: 3px; color: var(--text-muted); font-size: 0.73rem; }
    .request-table summary { cursor: pointer; color: var(--accent); }
    .request-table details p { margin: 4px 0; }
    .justification-cell { max-width: 245px; }
    .decision-cell { min-width: 140px; }
    .status-badge, .priority-tag, .event-badge, .webhook-pill {
      display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 5px;
      font-size: 0.72rem; line-height: 1.4; font-weight: 650; color: var(--text-secondary); background: var(--subtle);
    }
    .priority-tag { margin-top: 3px; }
    .status-dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
    .status-approved, .event-badge.approve, .webhook-pill.sent { color: var(--success); background: var(--success-bg); }
    .status-pending, .priority-tag.high { color: var(--warning); background: var(--warning-bg); }
    .status-rejected, .priority-tag.urgent, .event-badge.reject, .webhook-pill.err { color: var(--danger); background: var(--danger-bg); }
    .event-badge.create, .webhook-pill.ready { color: var(--accent); background: var(--accent-soft); }
    .decision-box { margin-top: 6px; color: var(--text-secondary); font-size: 0.75rem; }
    .action-stack { display: flex; flex-wrap: wrap; gap: 5px; }
    .action-stack .btn { min-height: 29px; padding: 4px 7px; font-size: 0.74rem; }
    .oversight { margin: 0 0 18px; }
    .oversight-stats { padding: 0 20px; }
    .timeline-list { margin: 0; padding: 14px 28px 14px 42px; display: grid; gap: 8px; }
    .empty-state { padding: 34px 18px; text-align: center; color: var(--text-secondary); }
    .teams-grid { display: grid; grid-template-columns: minmax(245px, 1fr) minmax(0, 1.65fr); gap: 18px; align-items: start; }
    .event-list { max-height: 560px; overflow: auto; }
    .event-item { display: block; width: 100%; padding: 12px 16px; font: inherit; text-align: left; background: var(--surface); color: var(--text-primary); border: 0; border-bottom: 1px solid var(--line); cursor: pointer; }
    .event-item:hover, .event-item.selected { background: var(--hover); }
    .event-item.selected { box-shadow: inset 3px 0 var(--accent); }
    .event-top { display: flex; align-items: center; justify-content: space-between; gap: 5px; flex-wrap: wrap; }
    .teams-preview-shell { padding: 14px; border: 1px solid var(--line); border-radius: 7px; background: var(--subtle); }
    .teams-card-mock { padding: 12px; border-inline-start: 3px solid var(--accent); border-radius: 5px; background: var(--surface); }
    .teams-card-kicker { color: var(--text-muted); font-size: 0.68rem; font-weight: 700; }
    .teams-card-title { margin: 5px 0 10px; font-size: 0.95rem; font-weight: 650; }
    .teams-facts { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 2fr); gap: 4px 8px; font-size: 0.75rem; margin-bottom: 8px; }
    .teams-fact-k { color: var(--text-muted); }
    .teams-fact-v { overflow-wrap: anywhere; }
    .json-viewer { background: var(--subtle); color: var(--text-primary); font: 0.76rem/1.6 var(--font-mono); border: 1px solid var(--line); border-radius: 7px; padding: 12px; overflow: auto; max-height: 330px; margin-bottom: 0; }
    .arch-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); align-items: start; gap: 16px; }
    .arch-card { padding: 19px; }
    .arch-card-top { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; }
    .arch-card p { color: var(--text-secondary); font-size: 0.85rem; }
    .arch-meta-list { margin: 12px 0; font-size: 0.81rem; }
    .arch-meta-list div { display: flex; justify-content: space-between; gap: 14px; padding: 7px 0; border-bottom: 1px solid var(--line); }
    .arch-meta-list dt { color: var(--text-secondary); }
    .arch-meta-list dd { margin: 0; font-weight: 600; text-align: right; overflow-wrap: anywhere; }
    .request-dialog, .decision-dialog { width: min(550px, calc(100% - 30px)); max-height: calc(100dvh - 30px); padding: 0; color: var(--text-primary); background: var(--surface); border: 1px solid var(--line); border-radius: 13px; box-shadow: var(--shadow); }
    .request-dialog::backdrop, .decision-dialog::backdrop { background: rgb(9 22 16 / 64%); }
    .modal-close { width: 34px; height: 34px; border: 1px solid var(--line); border-radius: 6px; background: var(--surface); color: var(--text-primary); font-size: 1.2rem; cursor: pointer; }
    .modal-footer, .composer-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
    .modal-footer { border-top: 1px solid var(--line); padding: 13px 20px; }
    .chip-row { display: flex; flex-wrap: wrap; gap: 5px; margin: 0 0 13px; }
    .reason-chip { min-height: 30px; font-size: 0.75rem; padding: 4px 8px; }
    .footer { grid-column: 2; border-top: 1px solid var(--line); }
    .footer-inner { padding: 12px clamp(22px, 3.3vw, 54px); }
    .footer-right { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .version-tag { font-size: 0.72rem; color: var(--text-muted); }
    .btn-logout { min-height: 33px; font-size: 0.75rem; }
    .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0; }

    @media (max-width: 1080px) {
      body { grid-template-columns: 176px minmax(0, 1fr); }
      .topbar-inner { padding-inline: 20px; }
      .teams-grid { grid-template-columns: 1fr; }
      .event-list { max-height: 300px; }
    }

    @media (max-width: 820px) {
      body { grid-template: auto auto 1fr auto / minmax(0, 1fr); }
      .tabbar-wrap { grid-row: 2; border-right: 0; border-bottom: 1px solid var(--line); }
      .tabbar { display: flex; gap: 5px; overflow: auto; padding: 6px 13px; }
      .tab-link { white-space: nowrap; min-height: 38px; padding: 7px 10px; }
      .main { padding: 24px 16px; }
      .footer { grid-column: 1; }
      .footer-inner { padding-inline: 16px; }
      .arch-grid { grid-template-columns: 1fr; }
    }

    @media (max-width: 640px) {
      .topbar-inner { flex-wrap: wrap; padding: 12px 16px; gap: 12px; }
      .user-panel { width: 100%; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
      .topbar .user-avatar { display: none; }
      .workspace-header { margin-bottom: 18px; }
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); margin-bottom: 19px; }
      .kpi-card:nth-child(2) { border-inline-end: 0; }
      .kpi-card:nth-child(-n+2) { border-bottom: 1px solid var(--line); }
      .kpi-value { font-size: 1.7rem; }
      .card-header, .filter-bar { padding-inline: 13px; }
      .search-form, .search-form .search-input { width: 100%; }
      .request-table thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
      .request-table tbody, .request-table tbody tr { display: block; }
      .request-table tbody tr { border-top: 1px solid var(--line); padding: 7px 0; }
      .request-table tbody td { display: block; min-width: 0; max-width: none; padding: 5px 13px; border: 0; }
      .request-table td::before { display: block; content: attr(data-label); color: var(--text-muted); font-size: 0.69rem; font-weight: 650; }
      .request-table td[data-actions]:not(:has(button)) { display: none; }
    }
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">{{ tr("Skip to content") }}</a>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand-group">
        <div class="brand-logo" aria-hidden="true">
          <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="3" width="18" height="18" rx="4"/>
            <path d="M7.5 12l3 3 6-6"/>
          </svg>
        </div>
        <div>
          <h1 class="brand-title">{{ tr(app_title) }}</h1>
          <p class="brand-subtitle">{{ tr(app_subtitle) }}</p>
        </div>
      </div>

      <div class="user-panel">
        <form class="preferences" method="POST" action="{{ url_for('set_preferences') }}">
          <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
          <input type="hidden" name="tab" value="{{ active_tab }}">
          {% if review_mode %}<input type="hidden" name="panel" value="review">{% endif %}
          {% if timeline_request %}<input type="hidden" name="request_id" value="{{ timeline_request.id }}">{% endif %}
          <input type="hidden" name="status" value="{{ status_filter }}">
          <input type="hidden" name="q" value="{{ search_query }}">
          <label class="sr-only" for="locale">{{ tr("Language") }}</label>
          <select id="locale" name="locale" data-submit-preferences>
            <option value="en" lang="en" {% if locale == 'en' %}selected{% endif %}>English</option>
            <option value="tr" lang="tr" {% if locale == 'tr' %}selected{% endif %}>Türkçe</option>
          </select>
          <label class="sr-only" for="theme">{{ tr("Appearance") }}</label>
          <select id="theme" name="theme" data-submit-preferences>
            <option value="light" {% if theme == 'light' %}selected{% endif %}>{{ tr("Light") }}</option>
            <option value="dark" {% if theme == 'dark' %}selected{% endif %}>{{ tr("Dark") }}</option>
          </select>
          <noscript><button type="submit" class="btn btn-secondary preference-button">{{ tr("Apply preferences") }}</button></noscript>
        </form>
        <div class="user-chip">
          <div class="user-avatar" aria-hidden="true">{{ user.display_name[:2] }}</div>
          <div class="user-meta">
            <span class="user-email">{{ user.email }}</span>
            <span class="role-badge">{{ tr(user.role_label) }}</span>
          </div>
        </div>
      </div>
    </div>
  </header>

  <nav class="tabbar-wrap" aria-label="{{ tr('Portal navigation') }}">
    <div class="tabbar">
      <a href="{{ url_for(panel_endpoint, tab='requests') }}" class="tab-link {% if active_tab == 'requests' %}active{% endif %}" {% if active_tab == 'requests' %}aria-current="page"{% endif %}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" aria-hidden="true"><rect x="5" y="4" width="14" height="16" rx="2"/><path d="M8 9h8M8 13h8M8 17h5"/></svg>
        {{ tr("Approval workspace" if review_mode else "Requests") }}
      </a>
      {% if review_mode %}
        <a href="{{ url_for(panel_endpoint, tab='teams') }}" class="tab-link {% if active_tab == 'teams' %}active{% endif %}" {% if active_tab == 'teams' %}aria-current="page"{% endif %}>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" aria-hidden="true"><path d="M5 6h14v10h-7l-4 3v-3H5zM8 10h8M8 13h5"/></svg>
          {{ tr("Teams activity") }}
        </a>
        <a href="{{ url_for(panel_endpoint, tab='architecture') }}" class="tab-link {% if active_tab == 'architecture' %}active{% endif %}" {% if active_tab == 'architecture' %}aria-current="page"{% endif %}>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" aria-hidden="true"><rect x="9" y="3" width="6" height="6" rx="1"/><rect x="3" y="15" width="6" height="6" rx="1"/><rect x="15" y="15" width="6" height="6" rx="1"/><path d="M12 9v3m-6 3v-3h12v3"/></svg>
          {{ tr("Architecture") }}
        </a>
        <a href="{{ url_for('index') }}" class="tab-link">{{ tr("Requester workspace") }}</a>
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
          <h2 id="workspace-title">{{ tr('Access requests' if review_mode else 'My access requests') }}</h2>
          <p>{{ tr('Review requests and manage decisions across your organization.' if review_mode
                 else 'Request access to cloud resources and track your approvals.') }}</p>
        </div>
        {% if not review_mode and user.can_request %}
        <button class="btn workspace-action" type="button" id="new-request-button">
          <span aria-hidden="true">+</span> {{ tr("New request") }}
        </button>
        {% endif %}
      </section>

      <!-- Request summary -->
      <section class="kpi-grid" aria-label="{{ tr('Request summary') }}">
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">{{ tr("Total requests") }}</span>
          </div>
          <div class="kpi-value">{{ kpi.total }}</div>
        </div>
        <div class="kpi-card pending">
          <div class="kpi-head">
            <span class="kpi-label">{{ tr("Pending") }}</span>
          </div>
          <div class="kpi-value">{{ kpi.pending }}</div>
        </div>
        <div class="kpi-card approved">
          <div class="kpi-head">
            <span class="kpi-label">{{ tr("Approved") }}</span>
          </div>
          <div class="kpi-value">{{ kpi.approved }}</div>
        </div>
        <div class="kpi-card rejected">
          <div class="kpi-head">
            <span class="kpi-label">{{ tr("Rejected") }}</span>
          </div>
          <div class="kpi-value">{{ kpi.rejected }}</div>
        </div>
      </section>

      {% if not review_mode and user.can_request %}
      <dialog class="request-dialog" id="request-dialog" aria-labelledby="composer-title">
        <div class="card-header">
          <h2 class="card-title" id="composer-title">{{ tr("New access request") }}</h2>
          <button type="button" class="modal-close" aria-label="{{ tr('Close') }}" data-close-composer>×</button>
        </div>
        <div class="card-body">
            <form method="POST" action="{{ url_for('create_request') }}">
              <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />

              <div class="form-group">
                <label for="target_system">{{ tr("Target system") }}</label>
                <select id="target_system" name="target_system" required autofocus>
                  {% for sys_opt in target_systems %}
                    <option value="{{ sys_opt }}">{{ tr(sys_opt) }}</option>
                  {% endfor %}
                </select>
              </div>

              <div class="form-group">
                <label for="resource_detail">{{ tr("Resource, subscription, or Entra ID group") }}</label>
                <input
                  id="resource_detail"
                  name="resource_detail"
                  type="text"
                  minlength="2"
                  maxlength="180"
                  placeholder="{{ tr('e.g. sub-prod-emea / SG-Cloud-Platform') }}"
                  required
                />
              </div>

              <div class="form-row-2">
                <div class="form-group">
                  <label for="access_level">{{ tr("Access role") }}</label>
                  <select id="access_level" name="access_level" required>
                    {% for lvl in access_levels %}
                      <option value="{{ lvl }}">{{ tr(lvl) }}</option>
                    {% endfor %}
                  </select>
                </div>
                <div class="form-group">
                  <label for="duration">{{ tr("Duration") }}</label>
                  <select id="duration" name="duration" required>
                    {% for dur in durations %}
                      <option value="{{ dur }}">{{ tr(dur) }}</option>
                    {% endfor %}
                  </select>
                </div>
              </div>

              <div class="form-group">
                <label for="priority">{{ tr("Priority") }}</label>
                <select id="priority" name="priority" required>
                  {% for pri in priorities %}
                    <option value="{{ pri }}">{{ tr(pri) }}</option>
                  {% endfor %}
                </select>
              </div>

              <div class="form-group">
                <label for="justification">{{ tr("Business justification") }}</label>
                <textarea
                  id="justification"
                  name="justification"
                  minlength="10"
                  maxlength="1000"
                  placeholder="{{ tr('Explain why access is needed and include a ticket reference if available.') }}"
                  required
                ></textarea>
              </div>

              <div class="composer-actions">
                <button type="button" class="btn btn-secondary" data-close-composer>{{ tr("Cancel") }}</button>
                <button type="submit" class="btn workspace-action">{{ tr("Submit request") }}</button>
              </div>
            </form>
        </div>
      </dialog>
      <script nonce="{{ csp_nonce }}">
        const composer = document.getElementById("request-dialog");
        document.getElementById("new-request-button")?.addEventListener("click", () => composer.showModal());
        composer.querySelectorAll("[data-close-composer]").forEach((button) => {
          button.addEventListener("click", () => composer.close());
        });
        {% if compose %}composer.showModal();{% endif %}
      </script>

      {% endif %}

      {% if overview %}
        <section class="card oversight" aria-labelledby="oversight-title">
          <div class="card-header"><h2 id="oversight-title" class="card-title">{{ tr("Governance overview") }}</h2></div>
          <dl class="arch-meta-list oversight-stats">
            <div><dt>{{ tr("Elevated or permanent requests awaiting review") }}</dt><dd>{{ overview.high_risk }}</dd></div>
            <div><dt>{{ tr("Estimated expirations in the next seven days") }}</dt><dd>{{ overview.expiring }}</dd></div>
            <div><dt>{{ tr("Median decision time (minutes)") }}</dt><dd>{{ overview.decision_minutes }}</dd></div>
          </dl>
        </section>
      {% endif %}

      {% if timeline_request %}
        <section class="card oversight" id="request-timeline" aria-labelledby="timeline-title">
          <div class="card-header">
            <h2 id="timeline-title" class="card-title">{{ tr("Audit timeline") }} · {{ timeline_request.request_code }}</h2>
            <a class="btn btn-secondary" href="{{ url_for(panel_endpoint, status=status_filter, q=search_query) }}">{{ tr("Close") }}</a>
          </div>
          {% if timeline %}
            <ol class="timeline-list">
              {% for event in timeline %}
                <li>
                  <strong>{{ event.event_label }}</strong> · {{ event.created_at }}
                  {% if review_mode %}<span class="sub-text">{{ event.actor_email }} · Teams: {{ event.webhook_label }} · {{ tr("Email") }}: {{ event.email_label }}</span>{% endif %}
                </li>
              {% endfor %}
            </ol>
          {% else %}
            <p class="empty-state">{{ tr("No events have been recorded.") }}</p>
          {% endif %}
          <p class="oversight-stats">{{ tr("Approvals record a decision. Role assignment and PIM activation are managed separately.") }}</p>
        </section>
      {% endif %}

      <section class="workspace-grid" aria-labelledby="request-list-title">
        <div class="card">
          <div class="card-header request-list-header">
            <h2 class="card-title" id="request-list-title">{{ tr('Request queue' if review_mode else 'Request history') }}</h2>
            {% if review_mode %}
              <details class="export-menu">
                <summary class="btn btn-secondary">{{ tr("Export audit data") }}</summary>
                <div class="export-options" aria-label="{{ tr('Download all requests') }}">
                  <a href="{{ url_for('audit_export', export_format='csv') }}">{{ tr("Download CSV") }}</a>
                  <a href="{{ url_for('audit_export', export_format='json') }}">{{ tr("Download JSON") }}</a>
                </div>
              </details>
            {% endif %}
          </div>

          <div class="filter-bar">
            <div class="filter-pills">
              {% for st in ['All', 'Pending', 'Approved', 'Rejected'] %}
                <a
                  href="{{ url_for(panel_endpoint, tab='requests', status=st, q=search_query) }}"
                  class="pill {% if status_filter == st %}active{% endif %}"
                >{{ tr(st) }}</a>
              {% endfor %}
            </div>
            <form class="search-form" method="GET" action="{{ url_for(panel_endpoint) }}">
              <input type="hidden" name="tab" value="requests" />
              <input type="hidden" name="status" value="{{ status_filter }}" />
              <input
                class="search-input"
                type="text"
                name="q"
                value="{{ search_query }}"
                aria-label="{{ tr('Search requests') }}"
                placeholder="{{ tr('Search requests') }}"
              />
              <button type="submit" class="btn btn-secondary" style="padding: 6px 12px; font-size: 0.8rem;">{{ tr("Search") }}</button>
            </form>
          </div>

          <div class="table-wrap request-table">
            {% if requests_list %}
              <table aria-label="{{ tr('Access requests') }}">
                <thead>
                  <tr>
                    <th scope="col">{{ tr("Request") }}</th>
                    <th scope="col">{{ tr("Requester") }}</th>
                    <th scope="col">{{ tr("Resource and access") }}</th>
                    <th scope="col">{{ tr("Business justification") }}</th>
                    <th scope="col">{{ tr("Decision") }}</th>
                    {% if review_mode and user.is_approver %}
                      <th scope="col">{{ tr("Actions") }}</th>
                    {% endif %}
                  </tr>
                </thead>
                <tbody>
                  {% for r in requests_list %}
                    <tr>
                      <td data-label="{{ tr('Request') }}">
                        <a class="req-code" href="{{ url_for(panel_endpoint, request_id=r.id, status=status_filter, q=search_query) }}#request-timeline">{{ r.request_code }}</a>
                        <span class="sub-text mono">{{ r.created_at }}</span>
                      </td>
                      <td data-label="{{ tr('Requester') }}">
                        <strong>{{ r.requester_email }}</strong>
                        {% if r.priority == 'Urgent' %}
                          <span class="priority-tag urgent">{{ tr(r.priority) }}</span>
                        {% elif r.priority == 'High' %}
                          <span class="priority-tag high">{{ tr(r.priority) }}</span>
                        {% else %}
                          <span class="priority-tag">{{ tr(r.priority) }}</span>
                        {% endif %}
                      </td>
                      <td data-label="{{ tr('Resource and access') }}">
                        <strong>{{ tr(r.target_system) }}</strong>
                        <span class="sub-text mono">{{ r.resource_detail }}</span>
                        <span class="sub-text">{{ tr(r.access_level) }} · {{ tr(r.duration) }}</span>
                        <details class="sub-text">
                          <summary>{{ tr("RBAC / PIM guidance") }}</summary>
                          <p>{{ r.security_note }} {{ r.duration_note }}</p>
                        </details>
                        {% if r.estimated_end_utc %}
                          <span class="sub-text">{{ tr("Estimated expiry") }} · {{ r.estimated_end_utc }}</span>
                        {% endif %}
                      </td>
                      <td data-label="{{ tr('Business justification') }}" class="justification-cell">
                        {{ r.justification }}
                      </td>
                      <td data-label="{{ tr('Decision') }}" class="decision-cell">
                        {% if r.status == 'Pending' %}
                          <span class="status-badge status-pending"><span class="status-dot"></span>{{ tr("Pending") }}</span>
                        {% elif r.status == 'Approved' %}
                          <span class="status-badge status-approved"><span class="status-dot"></span>{{ tr("Approved") }}</span>
                          <div class="decision-box approved">
                            <div><strong>{{ tr("Approved by:") }}</strong> {{ r.decision_by }}</div>
                            {% if r.decision_note %}
                              <div><strong>{{ tr("Note:") }}</strong> {{ r.decision_note }}</div>
                            {% endif %}
                            <div class="mono" style="margin-top:2px; opacity:0.8;">{{ r.decision_at }}</div>
                          </div>
                        {% else %}
                          <span class="status-badge status-rejected"><span class="status-dot"></span>{{ tr("Rejected") }}</span>
                          <div class="decision-box rejected">
                            <div><strong>{{ tr("Rejected by:") }}</strong> {{ r.decision_by }}</div>
                            <div><strong>{{ tr("Rejection reason:") }}</strong> {{ r.rejection_reason }}</div>
                            <div class="mono" style="margin-top:2px; opacity:0.8;">{{ r.decision_at }}</div>
                          </div>
                        {% endif %}
                      </td>
                      {% if review_mode and user.is_approver %}
                        <td data-actions data-label="{{ tr('Actions') }}">
                          {% if r.status == 'Pending' and (demo_mode or r.requester_email|lower != user.email|lower) %}
                            <div class="action-stack">
                              <button
                                type="button"
                                class="btn btn-approve"
                                data-id="{{ r.id }}"
                                data-code="{{ r.request_code }}"
                                data-requester="{{ r.requester_email }}"
                                data-resource="{{ r.resource_detail }}"
                                data-action="approve"
                              >{{ tr("Approve") }}</button>
                              {% if r.requester_email|lower != user.email|lower %}
                              <button
                                type="button"
                                class="btn btn-reject"
                                data-id="{{ r.id }}"
                                data-code="{{ r.request_code }}"
                                data-requester="{{ r.requester_email }}"
                                data-resource="{{ r.resource_detail }}"
                                data-action="reject"
                              >{{ tr("Reject") }}</button>
                              {% endif %}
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
                {{ tr('No requests match the current filters.' if status_filter != 'All' or search_query else 'No requests yet.') }}
              </div>
            {% endif %}
          </div>
        </div>
      </section>

    {% elif active_tab == 'teams' and review_mode %}
      <section class="workspace-header">
        <div><h2>{{ tr("Teams activity") }}</h2></div>
      </section>
      <section class="teams-grid">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">{{ tr("Event log") }} · {{ arch.db_engine }}</h2>
              <p class="card-subtitle">{{ tr("Submission and decision events with Teams delivery status.") }}</p>
            </div>
          </div>
          <div class="event-list" id="event-list">
            {% if events %}
              {% for ev in events %}
                <button type="button"
                  class="event-item {% if loop.first %}selected{% endif %}"
                  data-event-index="{{ loop.index0 }}"
                 
                >
                  <div class="event-top">
                    <div>
                      {% if ev.event_type == 'REQUEST_CREATED' %}
                        <span class="event-badge create">{{ tr("Submitted") }}</span>
                      {% elif ev.event_type == 'REQUEST_APPROVED' %}
                        <span class="event-badge approve">{{ tr("Approved") }}</span>
                      {% else %}
                        <span class="event-badge reject">{{ tr("Rejected") }}</span>
                      {% endif %}
                      <span class="req-code" style="margin-left: 6px;">{{ ev.request_code }}</span>
                    </div>
                    {% if 'Delivered' in ev.webhook_status %}
                      <span class="webhook-pill sent">{{ ev.webhook_label }}</span>
                    {% elif 'Error' in ev.webhook_status %}
                      <span class="webhook-pill err">{{ ev.webhook_label }}</span>
                    {% else %}
                      <span class="webhook-pill ready">{{ ev.webhook_label }}</span>
                    {% endif %}
                  </div>
                  <div style="font-size: 0.8rem; color: var(--text-secondary);">
                    <strong>{{ tr("Actor:") }}</strong> {{ ev.actor_email }}
                  </div>
                  <div class="mono" style="font-size: 0.72rem; color: var(--text-muted); margin-top: 3px;">
                    {{ ev.created_at }}
                  </div>
                </button>
              {% endfor %}
            {% else %}
              <div class="empty-state">{{ tr("No events have been recorded.") }}</div>
            {% endif %}
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title" id="inspector-title">{{ tr("Adaptive Card inspector") }}</h2>
              <p class="card-subtitle" id="inspector-subtitle">{{ tr("Select an event to inspect its payload and delivery status.") }}</p>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <button type="button" id="copy-json-btn" {% if not events %}disabled{% endif %} class="btn btn-secondary" data-action="copy" style="padding:6px 12px; font-size:0.78rem;">
                {{ tr("Copy JSON") }}
              </button>
              {% if review_mode and user.is_approver %}
              <form id="replay-form" method="POST" action="" style="margin:0;">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
                <button type="submit" {% if not events %}disabled{% endif %} class="btn btn-secondary" style="padding:6px 12px; font-size:0.78rem;">
                  {{ tr("Replay webhook") }}
                </button>
              </form>
              {% endif %}
            </div>
          </div>
          <div class="card-body">
            <div id="webhook-status-banner" style="padding: 10px 14px; border-radius: 8px; background: var(--accent-soft); border: 1px solid var(--line); font-size: 0.82rem; margin-bottom: 16px; color: var(--text-secondary);">
              {{ tr("Select an event to view its delivery status.") }}
            </div>

            <!-- Teams card preview -->
            <div style="margin-bottom: 16px;">
              <div style="font-size: 0.76rem; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 8px;">
                {{ tr("Teams message preview") }}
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

      <script nonce="{{ csp_nonce }}">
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
            {{ tr("Event #")|tojson }} + ev.id + " · " + ev.created_at + " · " + ev.actor_email;

          const banner = document.getElementById("webhook-status-banner");
          banner.textContent = {{ tr("Delivery status: ")|tojson }} + ev.webhook_label + " — " + ev.webhook_display_detail;

          const replay = document.getElementById("replay-form");
          if (replay) replay.action = REPLAY_BASE + ev.id + "/replay";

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
              j.style.color = "var(--text-secondary)";
              j.style.borderTop = "1px solid var(--line)";
              j.style.paddingTop = "8px";
              j.textContent = justText;
              preview.appendChild(j);
            }
          } catch (e) {
            preview.textContent = {{ tr("Preview unavailable.")|tojson }};
          }
        }

        function copyAdaptiveJson() {
          const txt = document.getElementById("adaptive-json-viewer").textContent;
          const btn = document.getElementById("copy-json-btn");
          if (!txt) return;
          const markCopied = () => {
            if (!btn) return;
            const prev = btn.textContent;
            btn.textContent = {{ tr("Copied ✓")|tojson }};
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

    {% elif active_tab == 'architecture' and review_mode %}
      <section class="workspace-header">
        <div><h2>{{ tr("Azure architecture") }}</h2></div>
      </section>
      <section class="arch-grid">
        <article class="arch-card">
          <div class="arch-card-top">
            <h3>{{ tr("Identity and access") }}</h3>
            <span class="status-badge status-approved">{{ tr("Verified session" if arch.easy_auth_active else "Local session") }}</span>
          </div>
          <p>{{ tr("Microsoft Entra ID authenticates users. The approver list controls decisions and audit exports.") }}</p>
          <dl class="arch-meta-list">
            <div><dt>{{ tr("Identity provider") }}</dt><dd>Microsoft Entra ID</dd></div>
            <div><dt>{{ tr("Approvers") }}</dt><dd>{{ arch.approver_count }}</dd></div>
          </dl>
        </article>
        <article class="arch-card">
          <div class="arch-card-top"><h3>{{ tr("Database and runtime") }}</h3></div>
          <dl class="arch-meta-list">
            <div><dt>{{ tr("Database engine") }}</dt><dd>{{ arch.db_engine }}</dd></div>
            <div><dt>{{ tr("Database authentication") }}</dt><dd>{{ tr(arch.db_auth) }}</dd></div>
            <div><dt>{{ tr("Hosting") }}</dt><dd>{{ arch.azure_site_name }}</dd></div>
            <div><dt>{{ tr("Runtime") }}</dt><dd>Python {{ arch.python_version }} · Gunicorn</dd></div>
            <div><dt>{{ tr("App Service tier") }}</dt><dd>{{ arch.azure_sku }}</dd></div>
            <div><dt>{{ tr("Uptime") }}</dt><dd>{{ arch.uptime_sec }} s</dd></div>
          </dl>
          <button type="button" class="btn btn-secondary" data-action="health">{{ tr("Run health check") }}</button>
          <pre id="live-health-output" class="json-viewer" hidden aria-live="polite"></pre>
        </article>
        <article class="arch-card">
          <div class="arch-card-top">
            <h3>{{ tr("Teams notifications") }}</h3>
            <span class="status-badge status-pending">{{ tr("Webhook configured" if arch.webhook_configured else "Log only") }}</span>
          </div>
          <p>{{ tr("Adaptive Card v1.4 messages are recorded in the event log and sent when a webhook is configured.") }}</p>
          <h3>{{ tr("Access provisioning") }}</h3>
          <p>{{ tr("Approvals record a decision. Role assignment and PIM activation are managed separately.") }}</p>
        </article>
        <article class="arch-card">
          <div class="arch-card-top"><h3>{{ tr("FinOps and cost controls") }}</h3></div>
          <dl class="arch-meta-list">
            <div><dt>{{ tr("Azure SQL Free Offer") }}</dt><dd>{{ tr("$0 within the monthly allowance") }}</dd></div>
            <div><dt>Azure SQL Basic 5 DTU</dt><dd>{{ tr("~$1.65 / 10 days") }}</dd></div>
            <div><dt>Linux App Service B1</dt><dd>{{ tr("~$4.30 / 10 days") }}</dd></div>
            <div><dt>{{ tr("Estimated 10-day total") }}</dt><dd>{{ tr("Free Offer ~$4.30 · Basic ~$5.95") }}</dd></div>
          </dl>
          <p>{{ tr("Estimates vary by region. To avoid overage charges on the Free Offer, choose automatic pause at the monthly limit.") }}</p>
        </article>
        <article class="arch-card">
          <div class="arch-card-top"><h3>{{ tr("Configuration") }}</h3></div>
          <dl class="arch-meta-list">
            <div><dt>{{ tr("Key Vault reference") }}</dt><dd>{{ tr("Configured" if arch.key_vault_configured else "Not configured") }}</dd></div>
            <div><dt>{{ tr("Application Insights") }}</dt><dd>{{ tr("Configured" if arch.app_insights_configured else "Not configured") }}</dd></div>
            <div><dt>{{ tr("Health endpoint") }}</dt><dd><code>GET /health</code></dd></div>
          </dl>
        </article>
      </section>
      <script nonce="{{ csp_nonce }}">
        async function runLiveHealthCheck() {
          const output = document.getElementById("live-health-output");
          output.hidden = false;
          output.textContent = {{ tr("Checking...")|tojson }};
          try {
            const response = await fetch({{ url_for("health")|tojson }}, { headers: { Accept: "application/json" } });
            output.textContent = JSON.stringify(await response.json(), null, 2);
          } catch (error) {
            output.textContent = {{ tr("Health check failed: ")|tojson }} + error.message;
          }
        }
      </script>
    {% endif %}
  </main>

  {% if review_mode and user.is_approver and active_tab == "requests" %}
  <!-- Approval dialog -->
  <dialog class="decision-dialog" id="approve-modal" aria-labelledby="approve-modal-title">
    <div class="modal-card">
      <div class="modal-header">
        <h3 id="approve-modal-title">{{ tr("Approve request") }}</h3>
        <button type="button" class="modal-close" data-action="close" aria-label="{{ tr('Close') }}">×</button>
      </div>
      <form id="approve-form" method="POST" action="">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
        <div class="modal-body">
          <p id="approve-summary" style="margin-top:0; font-size:0.86rem; color:var(--text-secondary);"></p>
          <div class="form-group" style="margin-bottom:0;">
            <label for="decision_note">{{ tr("Decision note (optional)") }}</label>
            <textarea id="decision_note" name="decision_note" maxlength="500" placeholder="{{ tr('e.g. Approved temporary access through PIM.') }}"></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" data-action="close">{{ tr("Cancel") }}</button>
          <button type="submit" class="btn btn-approve" style="padding:8px 16px; font-size:0.85rem;">{{ tr("Confirm approval") }}</button>
        </div>
      </form>
    </div>
  </dialog>

  <!-- Rejection dialog -->
  <dialog class="decision-dialog" id="reject-modal" aria-labelledby="reject-modal-title">
    <div class="modal-card">
      <div class="modal-header">
        <h3 id="reject-modal-title">{{ tr("Reject request") }}</h3>
        <button type="button" class="modal-close" data-action="close" aria-label="{{ tr('Close') }}">×</button>
      </div>
      <form id="reject-form" method="POST" action="">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
        <div class="modal-body">
          <p id="reject-summary" style="margin-top:0; font-size:0.86rem; color:var(--text-secondary);"></p>
          <div class="chip-row">
            <button type="button" class="reason-chip" data-reason='{{ tr("Request a less privileged role or a shorter JIT activation.") }}' data-action="reason">{{ tr("Least privilege") }}</button>
            <button type="button" class="reason-chip" data-reason='{{ tr("Add a clear business justification, resource scope, and ticket reference.") }}' data-action="reason">{{ tr("Insufficient justification") }}</button>
            <button type="button" class="reason-chip" data-reason='{{ tr("Manager approval is required for production access.") }}' data-action="reason">{{ tr("Manager approval required") }}</button>
          </div>
          <div class="form-group" style="margin-bottom:0;">
            <label for="rejection_reason">{{ tr("Rejection reason (required)") }}</label>
            <textarea id="rejection_reason" name="rejection_reason" maxlength="600" placeholder="{{ tr('Explain why this request was rejected.') }}" required></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" data-action="close">{{ tr("Cancel") }}</button>
          <button type="submit" class="btn btn-reject" style="padding:8px 16px; font-size:0.85rem;">{{ tr("Confirm rejection") }}</button>
        </div>
      </form>
    </div>
  </dialog>

  {% endif %}

  <!-- Footer -->
  <footer class="footer">
    <div class="footer-inner">
      <div class="footer-right">
        <span class="version-tag">{{ footer_label }}</span>
        <a href="/.auth/logout?post_logout_redirect_uri=/" class="btn-logout">{{ tr("Sign out") }}</a>
      </div>
    </div>
  </footer>

  <script nonce="{{ csp_nonce }}">
    document.querySelectorAll("[data-submit-preferences]").forEach((select) => {
      select.addEventListener("change", () => select.form.requestSubmit());
    });

    document.querySelectorAll("[data-event-index]").forEach((item) => {
      item.addEventListener("click", () => selectEvent(Number(item.dataset.eventIndex)));
    });

    const actions = {
      approve: openApproveModal,
      reject: openRejectModal,
      close: closeModals,
      copy: () => copyAdaptiveJson(),
      health: () => runLiveHealthCheck(),
      reason: (button) => setRejectReason(button.dataset.reason)
    };
    document.querySelectorAll("[data-action]").forEach((button) => {
      button.addEventListener("click", () => actions[button.dataset.action](button));
    });

    function openApproveModal(btn) {
      const reqId = btn.dataset.id;
      const reqCode = btn.dataset.code;
      const requester = btn.dataset.requester;
      const resource = btn.dataset.resource;
      document.getElementById("approve-form").action = "/requests/" + reqId + "/approve";
      document.getElementById("approve-summary").textContent =
        {{ tr("{code} will be approved.")|tojson }}.replace("{code}", reqCode) + " (" + requester + " → " + resource + ")";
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
        {{ tr("Enter a reason to reject {code}.")|tojson }}.replace("{code}", reqCode) + " (" + requester + " → " + resource + ")";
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
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
