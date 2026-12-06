import base64
import json
import os
import re
import tempfile
import unittest
from unittest.mock import patch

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
        review = f"/requests/{request_id}/approve"
        self.assertEqual(self.client.post(review, headers=self.requester, data={"csrf_token": token}).status_code, 403)
        self.assertEqual(self.client.post(review, headers=self.auditor, data={"csrf_token": token}).status_code, 403)
        self.assertEqual(self.client.post("/requests", headers=self.auditor, data={"csrf_token": token}).status_code, 403)
        self.assertEqual(self.client.post(review, headers=self.reviewer).status_code, 400)
        self.assertEqual(self.client.post(review, headers=self.reviewer, data={"csrf_token": token}).status_code, 302)
        detail = self.client.get(f"/?request_id={request_id}", headers=self.auditor)
        self.assertIn(b"Audit timeline", detail.data)
        self.assertIn(b"Approved", detail.data)
        self.assertEqual(self.client.get("/audit/export/json", headers=identity("x@example.test", "Requester")).status_code, 403)

    def test_hosted_identity_and_response_headers(self):
        with patch.dict(os.environ, {"WEBSITE_SITE_NAME": "demo"}):
            self.assertEqual(self.client.get("/").status_code, 401)
            self.assertEqual(self.client.get("/", headers=identity("x@example.test")).status_code, 403)
            self.assertEqual(self.client.get("/health").status_code, 200)
        response = self.client.get("/", headers=self.reviewer)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        csp = response.headers["Content-Security-Policy"]
        nonce = re.search(r"script-src 'nonce-([^']+)'", csp)[1]
        self.assertEqual(set(re.findall(rb'<script nonce="([^"]+)">', response.data)), {nonce.encode()})
        self.assertNotIn(b"onclick=", response.data)
        self.assertEqual(
            self.client.post("/preferences", headers=self.reviewer, data={"locale": "tr"}).status_code, 400
        )


if __name__ == "__main__":
    unittest.main()
