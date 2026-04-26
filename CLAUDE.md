# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Development Commands

```bash
# Install dependencies
pip install -r requirements.txt

# Run dev server (hot-reload)
uvicorn main:app --reload
```

Access at `http://localhost:8000`. Interactive API docs (Swagger UI with pre-populated examples) at `http://localhost:8000/docs`. No build step — frontend files are served as-is from `static/`.

## Architecture

**Backend** (`main.py`): Single-file FastAPI app with four endpoints:
- `POST /api/firewall/check` — connectivity policy check (src IP → dst IP:port)
- `POST /api/firewall/object` — IPAM/object lookup by IP or hostname
- `POST /api/firewall/group` — address-group membership and rule references lookup
- `POST /api/logs/query` — self-service log queries (VPN, AD auth, DNS)

All endpoints return **mock data** with `# TODO` markers for real backend wiring.

**Frontend** (`static/index.html`): Single-page app with four tabs. Uses **htmx** (with the `json-enc` extension) to POST JSON to the API. Responses are JSON — *not* HTML fragments. An `htmx:afterRequest` event listener parses each response and dispatches to the matching render function (`renderFwCheck`, `renderFwObject`, `renderFwGroup`, `renderLogs`), which build HTML via template strings and inject into the result `<div>`. No frontend framework, no build step.

**i18n**: Translations are embedded as a JS object in `index.html`. Elements carry `data-i18n` attributes; language switching iterates the DOM at runtime. Supported: English, German, Spanish.

**Cross-tab linking**: `lookupGroup(name)` in `index.html` switches to the Group Lookup tab, pre-fills the input, and fires the query programmatically. Group member cells rendered by `renderFwObject` and `renderFwGroup` call this function to let users drill into nested groups.

## Extending with New Use Cases

To add a new tab:
1. Add Pydantic request/response models and a `POST /api/...` endpoint in `main.py`
2. Add a tab entry in the sidebar nav in `index.html`
3. Add a form section, a `render*()` JS function, and wire it into the `htmx:afterRequest` listener (match on `event.detail.pathInfo.requestPath`)
4. Add i18n keys for the new tab to all three language objects (`en`, `de`, `es`)

## Real Backend Integration Points

Marked with `# TODO` in `main.py`. Recommended libraries per the README:
- **Firewall**: `pan-python` or `pandevice` (Palo Alto Panorama), `fortigate-api`, `cp_mgmt_api_sdk`
- **IPAM**: `pynetbox` (NetBox), Infoblox REST API
- **Logs**: `splunk-sdk` (`splunklib`), `elasticsearch-py`
- **SSO**: `fastapi-azure-auth` + `python-jose` for Azure AD/Entra ID

Environment variables to add when integrating (none required now):
- `PANORAMA_HOST`, `PANORAMA_API_KEY`
- `NETBOX_URL`, `NETBOX_TOKEN`
- `SPLUNK_HOST`, `SPLUNK_TOKEN`
- `CLIENT_ID`, `TENANT_ID` (Azure AD)
