# Enterprise Access Portal

[![Azure deployment](https://github.com/ekremguvendiren/enterprise-access-portal/actions/workflows/deploy-azure.yml/badge.svg)](https://github.com/ekremguvendiren/enterprise-access-portal/actions/workflows/deploy-azure.yml)

A Flask application for submitting, reviewing, and auditing cloud access requests. The portal runs on Linux Azure App Service with Microsoft Entra ID and supports Azure SQL Database and SQLite.

[Open the portal](https://access-request-portal-demo-eybjethwdkf3ena0.swedencentral-01.azurewebsites.net/.auth/login/aad?post_login_redirect_uri=/) · [Deployment workflow](../../actions/workflows/deploy-azure.yml)

## Features

- **Language and appearance** — Switch between English and Turkish and between light and dark themes from the header. Preferences are stored in the portal session. Audit exports and historical message payloads retain their original format.

- **Request workspace** — Submit access requests, search by resource or requester, and track decisions.
- **Requester workspace (`/`)** — Submit requests and track your own request history.
- **Approval workspace (`/onay`)** — Approvers can review the queue, approve or reject requests, and add decision notes. Approvers and auditors can export all requests as CSV or JSON.
- **Azure RBAC and PIM guidance** — Review role scope and estimated expiration. Time-limited requests use the approval date when available and otherwise use the submission date. Provisioning is handled separately.
- **Teams activity** — Inspect and replay Adaptive Card v1.4 messages. Without a webhook, payloads stay in the event log.
- **Operations** — View the active database engine, connection status, and latency at `/health`. The Architecture tab includes deployment details and illustrative Azure costs.

## Run locally

Use Python 3.11 or later.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

export DEV_USER_EMAIL=approver@example.com
export APPROVER_EMAILS=approver@example.com
python app.py
```

Open [http://localhost:8000](http://localhost:8000). Local SQLite creates `portal.db` next to `app.py` and seeds sample requests on first initialization. Set `PORTAL_DB_PATH` to choose a different file. The development server and demo identity are intended for local use.

## Azure deployment

The GitHub Actions workflow deploys pushes to `main` to the Linux App Service `access-request-portal-demo`. It installs the dependencies, runs role isolation and application smoke tests, signs in through Azure OIDC, and deploys the application package.

1. Enable Microsoft Entra ID authentication on the App Service and require authentication for portal routes.
2. Grant the GitHub deployment identity **Website Contributor** on the target App Service and federate it with this repository's `main` branch. Use the subject emitted by GitHub Actions for that repository and branch.
3. In GitHub, configure `AZURE_RESOURCE_GROUP` as a repository variable. Configure `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and `AZURE_SUBSCRIPTION_ID` as repository secrets.
4. Configure application settings on App Service. Use a persistent path such as `/home/data/portal.db` for hosted SQLite. Review the deployment run and verify `/health` from an authenticated session or inside the container.

| Setting | Purpose |
| --- | --- |
| `PORTAL_AUTH_MODE` | Set to `entra` after granting the required Entra app roles. The portal then requires a recognized role from the authenticated Easy Auth principal. |
| `AZURE_SQL_AUTH` | Set to `managed-identity` with `AZURE_SQL_SERVER` and `AZURE_SQL_DATABASE` to use the App Service system-assigned identity. Provision the schema with a database administrator before switching; the runtime identity only needs scoped data permissions. |
| `PORTAL_SMTP_USER`, `PORTAL_SMTP_PASSWORD`, `PORTAL_EMAIL_TO` | Optional personal email delivery via Gmail SMTP with required TLS and a sender app password. Add the values in App Service settings. The message contains only a request ID, event status, and portal link. |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Optional Azure Monitor custom metrics. Metrics contain endpoint and status class, without identities, request bodies, or database credentials. |
| `APPROVER_EMAILS` | Comma- or semicolon-separated Entra account names allowed to review and export requests. |
| `AZURE_SQL_SERVER`, `AZURE_SQL_DATABASE`, `AZURE_SQL_USER`, `AZURE_SQL_PASSWORD` | Set all four to select Azure SQL. The app uses `pymssql` with required TLS encryption and initializes its tables on first connection. |
| `PORTAL_DB_PATH` | SQLite file location. Used when the Azure SQL settings are incomplete. |
| `NOTIFY_WEBHOOK_URL` | Optional Teams Workflows URL for Adaptive Card delivery. |
| `FLASK_SECRET_KEY` | Optional shared Flask session signing key. The selected database supplies a shared fallback. |

Azure SQL outages return a database error from `/health` with HTTP 503. SQLite records stay in the SQLite file when the engine changes. Plan a data migration if you need historical records in Azure SQL.

## Project layout

| Path | Purpose |
| --- | --- |
| `app.py` | Flask routes, database adapters, request workspace, and Teams integration. |
| `requirements.txt` | Runtime dependencies. |
| `.github/workflows/deploy-azure.yml` | Smoke check and Azure App Service deployment. |

## Governance and security

The portal supports Entra app roles for **Requester**, **Approver**, and **Auditor**. Approvers cannot decide their own requests by default. Set `PORTAL_DEMO_MODE=1` in a demo environment to allow self-approval and load 20 fictional pending requests without sending notifications. Auditors can read and export records and cannot make decisions, replay notifications, or submit requests unless also assigned a role that allows it. The request timeline shows recorded decisions and delivery outcomes. Role provisioning and PIM activation are separate Azure operations.

Store notification and database secrets in Azure App Service or Key Vault. The GitHub workflow uses a repository-and-branch-scoped Azure OIDC identity. Keep local databases, environment files, and publish profiles out of Git. [Report security issues privately](SECURITY.md).

Microsoft Teams Workflows requires a compatible organizational account. Personal Teams chat delivery is unavailable through this connector. Gmail SMTP is an independent optional channel.
