import base64
import json
import os
import re
import tempfile
import unittest
from unittest.mock import Mock, patch

_test_db = tempfile.TemporaryDirectory()
os.environ["PORTAL_DB_PATH"] = os.path.join(_test_db.name, "test.db")

import app as portal

portal.app.testing = True


def identity(email, *roles):
    principal = json.dumps({
        "auth_typ": "aad",
        "claims": [{"typ": "roles", "val": role} for role in roles],
    }).encode()
    return {
        "X-MS-CLIENT-PRINCIPAL-NAME": email,
        "X-MS-CLIENT-PRINCIPAL": base64.b64encode(principal).decode(),
    }


def csrf(response):
    return re.search(rb'name="csrf_token" value="([^"]+)"', response.data)[1].decode()


class PortalSecurityTests(unittest.TestCase):
    def setUp(self):
        self.client = portal.app.test_client()
        self.requester = identity("requester@example.test", "Requester", "Approver")
        self.reviewer = identity("reviewer@example.test", "Approver")
        self.auditor = identity("auditor@example.test", "Auditor")
        config = patch.dict(os.environ, {"PORTAL_AUTH_MODE": "entra", "NOTIFY_WEBHOOK_URL": ""})
        config.start()
        self.addCleanup(config.stop)

    def test_decision_separation_and_auditor_permissions(self):
        token = csrf(self.client.get("/", headers=self.requester))
        submission = self.client.post("/requests", headers=self.requester, data={
            "csrf_token": token,
            "resource_detail": "demo-resource",
            "justification": "Integration test for role isolation.",
            "target_system": "Azure Key Vault",
            "access_level": "Reader",
            "duration": "7 days",
            "priority": "Normal",
        })
        self.assertEqual(submission.status_code, 302)
        export = self.client.get("/audit/export/json", headers=self.auditor)
        self.assertEqual(export.status_code, 200)
        request_id = export.json[0]["id"]
        requester_page = self.client.get("/?tab=teams", headers=self.reviewer)
        self.assertIn(b"My access requests", requester_page.data)
        self.assertIn(b'id="request-dialog"', requester_page.data)
        self.assertNotIn(b"demo-resource", requester_page.data)
        self.assertNotIn(b'id="approve-modal"', requester_page.data)
        self.assertNotIn(b"Download CSV", requester_page.data)
        self.assertEqual(self.client.get("/onay", headers=identity("x@example.test", "Requester")).status_code, 403)

        reviewer_page = self.client.get("/onay", headers=self.reviewer)
        self.assertIn(b"Request queue", reviewer_page.data)
        self.assertIn(b"demo-resource", reviewer_page.data)
        self.assertIn(b'data-action="approve"', reviewer_page.data)
        self.assertNotIn(b'id="request-dialog"', reviewer_page.data)
        self.assertIn(b'action="/onay"', reviewer_page.data)
        teams = self.client.get("/onay?tab=teams", headers=self.reviewer)
        self.assertIn(f"/onay?request_id={request_id}".encode(), teams.data)
        review = f"/requests/{request_id}/approve"
        self.assertEqual(self.client.post(review, headers=self.requester, data={"csrf_token": token}).status_code, 403)
        self.assertEqual(self.client.post(review, headers=self.auditor, data={"csrf_token": token}).status_code, 403)
        self.assertEqual(self.client.post("/requests", headers=self.auditor, data={"csrf_token": token}).status_code, 403)
        self.assertEqual(self.client.post(review, headers=self.reviewer).status_code, 400)
        decision = self.client.post(review, headers=self.reviewer, data={"csrf_token": token})
        self.assertEqual(decision.status_code, 302)
        self.assertTrue(decision.location.startswith("/onay"))
        detail = self.client.get(f"/onay?request_id={request_id}", headers=self.auditor)
        self.assertNotIn(b'id="approve-modal"', detail.data)
        self.assertIn(b"Audit timeline", detail.data)
        self.assertIn(b"Approved", detail.data)
        self.assertEqual(self.client.get("/audit/export/json", headers=identity("x@example.test", "Requester")).status_code, 403)

    def test_demo_seeding_and_self_approval(self):
        with portal.app.app_context():
            db = portal.get_db()
            portal._seed_demo_requests(db)
            portal._seed_demo_requests(db)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM access_requests WHERE request_code LIKE 'DEMO-ACCESS-%'"
            ).fetchone()[0], 20)

        with patch.object(portal, "DEMO_MODE", True):
            page = self.client.get("/", headers=self.requester)
            token = csrf(page)
            self.assertEqual(self.client.post("/requests", headers=self.requester, data={
                "csrf_token": token,
                "resource_detail": "demo-self-approval",
                "justification": "Verify that demo self-approval works.",
            }).status_code, 302)
            queue = self.client.get("/onay?q=demo-self-approval", headers=self.requester)
            self.assertIn(b'data-action="approve"', queue.data)
            self.assertNotIn(b'data-action="reject"', queue.data)
            export = self.client.get("/audit/export/json", headers=self.requester)
            request_id = next(row["id"] for row in export.json if row["resource_detail"] == "demo-self-approval")
            response = self.client.post(
                f"/requests/{request_id}/approve", headers=self.requester,
                data={"csrf_token": token}, follow_redirects=True,
            )
            self.assertIn(b"approved. Teams delivery:", response.data)

    def test_sql_resume_retries_only_connection_open(self):
        class DriverError(Exception):
            pass

        connection = object()
        open_connection = Mock(side_effect=[
            DriverError("40613"),
            DriverError("Database is not currently available. Please retry the connection later."),
            connection,
        ])
        with patch.object(portal.time, "sleep") as sleep:
            self.assertIs(portal._connect_azure_sql(open_connection, DriverError), connection)
            self.assertEqual([call.args[0] for call in sleep.call_args_list], [5, 10])

        unrelated = Mock(side_effect=DriverError("Login failed"))
        with self.assertRaises(portal.AzureSqlUnavailable), patch.object(portal.time, "sleep") as sleep:
            portal._connect_azure_sql(unrelated, DriverError)
        unrelated.assert_called_once()
        sleep.assert_not_called()

    def test_azure_sql_outage_response(self):
        with patch.object(portal, "get_db", side_effect=portal.AzureSqlUnavailable):
            response = self.client.get("/", headers=self.reviewer)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.headers["Retry-After"], "10")
            self.assertIn(b"Back to requests", response.data)
            health = self.client.get("/health")
            self.assertEqual(health.status_code, 503)
            self.assertEqual(health.json["database"]["status"], "error")

    def test_theme_switch_preserves_session_and_csrf(self):
        page = self.client.get("/onay", headers=self.reviewer)
        for theme in ("dark", "light"):
            update = self.client.post("/preferences", headers=self.reviewer, data={
                "csrf_token": csrf(page), "theme": theme, "locale": "tr", "tab": "requests", "panel": "review",
            }, follow_redirects=True)
            self.assertEqual(update.status_code, 200)
            self.assertIn(f'data-theme="{theme}"'.encode(), update.data)
            self.assertIn(b'lang="tr"', update.data)
            self.assertEqual(update.request.path, "/onay")
            page = update

    def test_hosted_identity_and_response_headers(self):
        with patch.dict(os.environ, {"WEBSITE_SITE_NAME": "demo"}):
            self.assertEqual(self.client.get("/").status_code, 401)
            self.assertEqual(self.client.get("/", headers=identity("x@example.test")).status_code, 403)
            self.assertEqual(self.client.get("/health").status_code, 200)
        response = self.client.get("/", headers=self.reviewer)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")
        csp = response.headers["Content-Security-Policy"]
        nonce = re.search(r"script-src 'nonce-([^']+)'", csp)[1]
        self.assertEqual(set(re.findall(rb'<script nonce="([^"]+)">', response.data)), {nonce.encode()})
        self.assertNotIn(b"onclick=", response.data)
        self.assertEqual(
            self.client.post("/preferences", headers=self.reviewer, data={"locale": "tr"}).status_code, 400
        )


if __name__ == "__main__":
    unittest.main()
