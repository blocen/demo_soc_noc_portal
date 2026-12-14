# NetOps Portal

A lightweight self-service portal for IT/Network Operations teams. Lets engineers query firewall policies, look up IPAM objects and address groups, and retrieve log history — without filing a ticket or waiting for a colleague.

**Stack:** FastAPI (backend) · htmx (frontend, no framework, no build step)
**i18n:** English · German · Spanish

---

## Quick Start

```bash
# Create and activate a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Start the dev server (with hot-reload)
uvicorn main:app --reload
```

Open **http://localhost:8000** in your browser and log in with the demo credentials `demo` / `demo4you`.
Interactive API docs (Swagger UI with pre-populated examples) are available at **http://localhost:8000/docs**.

### Tests

```bash
pip install -r requirements-dev.txt
pytest
```

`tests/test_smoke.py` checks status codes only: Basic auth on every path (page, `/static/*`, `/docs`, `/openapi.json`, `/api/*`), every POST endpoint rejects or accepts an empty body without crashing, and every Swagger example returns 200. It does not check response content or the frontend. GitHub Actions (`.github/workflows/tests.yml`) runs it on every push and pull request, on Python 3.13.

---

## Project Structure

```
.
├── main.py              # App setup, Basic-auth middleware, router registration
├── mcp_tools.py         # MCP server: the lookups as read-only tools at /mcp
├── requirements.txt
├── requirements-dev.txt # + pytest
├── pytest.ini
├── .github/workflows/tests.yml  # CI: runs pytest on push / PR
├── tests/test_smoke.py  # Smoke tests (auth + every endpoint)
├── tests/test_mcp.py    # MCP tests (auth + every Swagger example via its tool)
├── services/            # One package per use case
│   ├── firewall/        #   models.py (Pydantic) + routes.py (APIRouter)
│   ├── logs/
│   ├── cert/
│   ├── changefreeze/
│   └── dns/
├── static/
│   ├── index.html       # Single-page frontend (HTML + htmx, no npm, no build)
│   ├── style.css
│   └── vendor/htmx-1.9.10/  # Self-hosted htmx + json-enc extension
└── README.md
```

---

## Features

| Tab | Endpoint | Description |
|-----|----------|-------------|
| Connectivity Check | `POST /api/firewall/check` | Test whether traffic from a source IP to a destination IP:port would be allowed or denied by the active firewall policy |
| Object Lookup | `POST /api/firewall/object` | Resolve an IP address or hostname to its firewall object, group memberships, referencing rules, owner, and last-seen timestamp |
| Group Lookup | `POST /api/firewall/group` | Inspect an address group — its members (including nested groups), tags, description, and the rules that reference it |
| Log Query | `POST /api/logs/query` | Self-service log search for VPN sessions, Active Directory authentication events, and DNS queries |
| Certificate Lookup | `POST /api/cert/lookup` | Inspect a TLS certificate by hostname — validity status, expiry, days remaining (color-coded), issuer, serial, and Subject Alternative Names |
| Change Freeze | `POST /api/changefreeze/list` | View upcoming change freeze windows with type, period, reason, and affected systems; active freezes are highlighted with a banner |
| DNS Resolver | `POST /api/dns/resolve` | Resolve any hostname or IP against the internal DNS server — supports A, AAAA, CNAME, MX, PTR, and TXT record types |

**Cross-tab linking:** group name chips in the Object Lookup and Group Lookup results are clickable — they switch to the Group Lookup tab, pre-fill the input, and fire the query automatically.

**Demo mode:** the `DEMO` button in the header auto-fills forms with example values so you can run through all tabs without typing.

---

## MCP Server (AI assistants)

The same lookups are exposed as an [MCP (Model Context Protocol)](https://modelcontextprotocol.io) server at **`/mcp`** (Streamable HTTP, stateless), so an AI assistant can chain them, e.g. *"Can 10.0.1.5 reach 10.0.2.10 on 443, and is a change freeze active?"* → `firewall_check` + `changefreeze_list`.

| Tool | Same as |
|------|---------|
| `firewall_check` | `POST /api/firewall/check` |
| `firewall_object` | `POST /api/firewall/object` |
| `firewall_group` | `POST /api/firewall/group` |
| `logs_query` | `POST /api/logs/query` |
| `cert_lookup` | `POST /api/cert/lookup` |
| `changefreeze_list` | `POST /api/changefreeze/list` |
| `dns_resolve` | `POST /api/dns/resolve` |

Each tool calls the REST route function, so both return the same data. All tools are marked read-only.

Connect Claude Code (Basic auth goes in a header):

```bash
claude mcp add --transport http netops http://localhost:8000/mcp \
  --header "Authorization: Basic $(printf 'demo:demo4you' | base64 | tr -d '\n')"
```

**Limits — read before pointing it at real backends:**
- `/mcp` is behind the same Basic-auth middleware as every other path: one shared credential, no per-user authorization. An assistant holding it can query any user's VPN and AD (Active Directory) logs. Replace with SSO (single sign-on) and per-user authorization first (MCP's own auth model is OAuth 2.1).
- Tool output contains text an attacker can control (DNS TXT records, certificate fields, log lines). That is a prompt-injection path into the assistant. Keep the tools read-only; do not add tools that change firewall rules or freeze windows without a human approval step.
- The SDK's DNS-rebinding Host check is disabled (it only allows `localhost`); Basic auth is the protection.

---

## Architecture

**Backend** — `main.py` sets up the app, the auth middleware and the routers. Each use case lives in `services/<name>/` with its own `models.py` and `routes.py`. Every endpoint currently returns mock data; each function body contains a `# TODO` comment with example code for the real backend call. Pydantic models enforce input validation and document the API schema automatically.

**Frontend (`static/index.html`)** — a single-page app with seven tabs. Uses htmx (with the `json-enc` extension) to POST JSON to the API. Responses are JSON — not HTML fragments. An `htmx:afterRequest` listener parses each response and dispatches to the matching render function (`renderFwCheck`, `renderFwObject`, `renderFwGroup`, `renderLogs`, `renderCert`, `renderFreeze`, `renderDns`), which build result HTML via template strings.

**i18n** — translations are embedded as a JS object in `index.html`. Elements carry `data-i18n` attributes; language switching iterates the DOM at runtime. Supported: English (`en`), German (`de`), Spanish (`es`).

---

## Connecting Real Backends

All integration points are marked with `# TODO` in `services/*/routes.py` (the MCP tools call the same functions, so wiring a backend there covers both). Recommended libraries:

### Firewall (Palo Alto Panorama)
```python
from pan.xapi import PanXapi
client = PanXapi(hostname=PANORAMA_HOST, api_key=PANORAMA_API_KEY)
# or: use pan-python / pandevice for higher-level abstractions
```
Other supported platforms: Fortinet (`fortigate-api`), Check Point (`cp_mgmt_api_sdk`)

### IPAM / Object Lookup (NetBox)
```python
import pynetbox
nb = pynetbox.api(NETBOX_URL, token=NETBOX_TOKEN)
ip = nb.ipam.ip_addresses.get(address=query)
```
Alternative: Infoblox REST API

### Logs (Splunk)
```python
import splunklib.client as splunk
service = splunk.connect(host=SPLUNK_HOST, splunkToken=SPLUNK_TOKEN)
job = service.jobs.create(f'search index=vpn user={target} earliest=-{days}d')
```
Alternative: `elasticsearch-py`

### Certificate Lookup
```python
# Option 1 — inspect live TLS cert
import ssl, socket
ctx = ssl.create_default_context()
with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
    s.connect((hostname, 443))
    cert = s.getpeercert()
# Option 2 — query internal PKI (HashiCorp Vault)
import hvac
client = hvac.Client(url=VAULT_ADDR, token=VAULT_TOKEN)
certs = client.secrets.pki.list_certificates(mount_point='pki')
```

### Change Freeze Calendar
```python
# ServiceNow
import pysnow
sn = pysnow.Client(instance=SN_INSTANCE, user=SN_USER, password=SN_PASS)
table = sn.resource(api_path='/table/change_request')
result = table.get(query={'type': 'freeze', 'active': True})
# Alternatively: Jira Service Management
jira.search_issues('project=CHG AND issuetype="Change Freeze" AND status!=Done')
```

### DNS Resolver
```python
import dns.resolver
resolver = dns.resolver.Resolver()
resolver.nameservers = [INTERNAL_DNS_SERVER]
answers = resolver.resolve(query, record_type)
```
Library: `dnspython`

### Required Environment Variables

Add a `.env` file (or set these in your deployment environment) when wiring up real backends:

```
PANORAMA_HOST=
PANORAMA_API_KEY=

NETBOX_URL=
NETBOX_TOKEN=

SPLUNK_HOST=
SPLUNK_TOKEN=

# Certificate Lookup — choose one
VAULT_ADDR=
VAULT_TOKEN=

# Change Freeze Calendar — choose one
SN_INSTANCE=
SN_USER=
SN_PASS=

# DNS Resolver
INTERNAL_DNS_SERVER=

# Azure AD / Entra ID (for SSO — see Authentication section below)
CLIENT_ID=
TENANT_ID=
```

---

## Authentication

The demo protects **every path** (the page, `/api/*`, `/static/*`, `/docs`, `/openapi.json`) with HTTP Basic auth, implemented as a middleware in `main.py`. A middleware is used because route dependencies do not cover mounted static files or FastAPI's built-in docs routes.

The default credentials (`demo` / `demo4you`) are public. For any hosted instance, override them:

```bash
export PORTAL_USER=...
export PORTAL_PASSWORD=...
```

Basic auth gives every user the same rights. It has no per-user authorization: for example, any user can query any colleague's VPN and AD logs. Before wiring in real backends, replace it with SSO and restrict sensitive queries (e.g. log queries to the caller's own account, or to an analyst role).

For any non-demo deployment, add SSO via Azure AD / Entra ID using `fastapi-azure-auth`:

```python
from fastapi_azure_auth import SingleTenantAzureAuthorizationCodeBearer

azure_scheme = SingleTenantAzureAuthorizationCodeBearer(
    app_client_id=CLIENT_ID,
    tenant_id=TENANT_ID,
)

# Then add `Depends(azure_scheme)` to any endpoint you want to protect:
@app.post("/api/firewall/check")
async def check_connectivity(req: ConnectivityRequest, _=Depends(azure_scheme)):
    ...
```

Alternatively, use `python-jose` for JWT validation if you have a non-Azure identity provider.

---

## Adding a New Tab

1. **Backend** — create `services/<name>/` with `models.py` (Pydantic request/response models) and `routes.py` (an `APIRouter` with a `POST /api/<name>/...` endpoint), then register the router in `main.py`
2. **Nav** — add a `<button>` entry in the sidebar `<nav>` in `index.html`
3. **Form + renderer** — add a tab panel `<div>`, a `render*()` JS function, and wire it into the `htmx:afterRequest` listener (match on `event.detail.pathInfo.requestPath`)
4. **i18n** — add translation keys for the new tab to all three language objects (`en`, `de`, `es`) at the top of the `<script>` block

---

## Tech Choices & Trade-offs

| Decision | Rationale |
|----------|-----------|
| One package per use case under `services/` | Each tab's models and routes stay together; `main.py` only wires them up |
| htmx over React/Vue | No build step, no `node_modules`, trivially deployable; sufficient for a tool-internal portal |
| Self-hosted htmx with SRI | No runtime dependency on a third-party CDN; the `integrity` hash makes the browser reject a modified file |
| Mock data with `# TODO` | Makes the demo runnable without any infrastructure; the seams for real integration are explicit |
| No ORM / DB | This portal is read-only against external systems; no local state to persist |
