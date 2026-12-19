# Securenetes API (control plane)

Part of the one Go binary (`internal/api`): GitHub App webhooks, install binding, scan jobs, reports, tenants.

```bash
export GITHUB_WEBHOOK_SECRET=... SN_STATE_SECRET=... SN_ADMIN_TOKEN=...   # 32+ random characters each
securenetes api serve --host 127.0.0.1 --port 8000                         # put TLS in front
```

| Endpoint | Who | What |
|---|---|---|
| `POST /v1/github/webhook` | GitHub | Signed (`X-Hub-Signature-256`), de-duplicated by delivery id; installs and PR/push events queue scan jobs |
| `GET /v1/github/install-url` | dashboard | Install link with a signed, 1-hour `state` for this tenant |
| `POST /v1/github/setup` | dashboard | Binds an installation once: valid fresh state + signed install webhook + not claimed before |
| `GET /v1/repos` | dashboard | Repos with latest holes and queued scans |
| `POST /v1/reports` | runner | Store a scan report for a repo the tenant owns |
| `GET /v1/repos/{owner}/{name}/reports` | dashboard | Report history |
| `POST /v1/admin/tenants` | admin | Create a tenant; the API key is shown once and stored hashed |

Storage is SQLite (`SN_API_DB`, pure Go, no CGO). Tests: `go test ./internal/api`.

Next: GitHub OAuth sign-in (replace API-key sign-in and prove the user can see the installation), hosted worker
that pulls queued jobs, the hosted server (Enterprise edition) beside it.
