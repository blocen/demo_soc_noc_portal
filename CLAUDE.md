# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Development Commands

```bash
# Install dependencies
pip install -r requirements.txt

# Run dev server (hot-reload)
uvicorn main:app --reload
```

Access at `http://localhost:8000`. No build step — frontend files are served as-is from `static/`.

## Architecture

**Backend** (`main.py`): Single-file FastAPI app with three endpoints:
- `POST /api/firewall/check` — firewall connectivity check (src IP → dst IP:port)
- `POST /api/firewall/object` — IPAM/object lookup by IP or hostname
- `POST /api/logs/query` — self-service log queries (VPN, AD auth, DNS)

All three endpoints currently return **mock data** with `# TODO` markers indicating where to wire in real backends (Panorama, NetBox/Infoblox, Splunk/Elasticsearch).

**Frontend** (`static/index.html`): Single-page app with three tabs. Uses **htmx** (with the `json-enc` extension for JSON request bodies) to POST to the API. Responses are JSON; client-side JavaScript functions (`renderFwCheck`, `renderFwObject`, `renderLogs`) transform them into HTML and insert into the DOM. No frontend framework, no build step.

**i18n**: Translations are embedded as a JS object in `index.html`. Elements carry `data-i18n` attributes; language switching iterates the DOM at runtime. Supported: English, German, Spanish.

## Extending with New Use Cases

To add a new tab:
1. Add a Pydantic request model and `POST /api/...` endpoint in `main.py`
2. Add a tab entry in the sidebar nav in `index.html`
3. Add a form section and a `render*()` JS function for the response
4. Add i18n keys for the new tab to all three language objects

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
