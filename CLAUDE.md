# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Development Commands

```bash
# Install dependencies
pip install -r requirements.txt

# Run dev server (hot-reload)
uvicorn main:app --reload

# Run smoke tests
pip install -r requirements-dev.txt
pytest
```

Access at `http://localhost:8000` (demo login `demo` / `demo4you`, override with `PORTAL_USER` / `PORTAL_PASSWORD`). Interactive API docs (Swagger UI with pre-populated examples) at `http://localhost:8000/docs`. No build step — frontend files are served as-is from `static/`.

## Architecture

**Backend**: FastAPI. `main.py` only does app setup, the auth middleware and router registration. Each use case is a package under `services/<name>/` with `models.py` (Pydantic request/response models) and `routes.py` (an `APIRouter` with `openapi_examples` for Swagger):

| Package | Endpoints |
|---|---|
| `firewall` | `POST /api/firewall/check` (connectivity policy check), `/object` (IPAM/object lookup), `/group` (address-group members and rule references) |
| `logs` | `POST /api/logs/query` (VPN, AD auth, DNS) |
| `cert` | `POST /api/cert/lookup` (TLS certificate by hostname) |
| `changefreeze` | `POST /api/changefreeze/list` (freeze windows) |
| `dns` | `POST /api/dns/resolve` (A, AAAA, CNAME, MX, PTR, TXT) |

All endpoints return **mock data** with `# TODO` markers for real backend wiring.

**MCP server** (`mcp_tools.py`, MCP = Model Context Protocol): one read-only tool per endpoint, served at exactly `/mcp` (stateless Streamable HTTP, JSON responses) with the official `mcp` 2.x SDK (`MCPServer`, formerly `FastMCP`). Each tool calls the route function from `services/*/routes.py`, so there is one implementation. Tool argument names match the request model fields. `/mcp` is a plain route on the FastAPI router (not a mount, which would redirect `/mcp` to `/mcp/`), so the Basic-auth middleware covers it. `mcp_lifespan()` (entered from `main.py`'s `lifespan`) creates a new session manager on every start, because one can run only once; `GET /mcp` returns 405. Tool argument limits (ranges, enums, defaults) are duplicated in the tool signature and the request model; `tests/test_mcp.py` fails if they differ, so change both. Keep tools read-only.

**Auth**: an HTTP middleware in `main.py` enforces Basic auth on **every** path, including `/static/*`, `/docs` and `/openapi.json`. Do not move it back to a route dependency: dependencies do not cover the `StaticFiles` mount or FastAPI's docs routes. There is no per-user authorization yet (see README "Authentication").

**Frontend** (`static/index.html`): single-page app with seven tabs. Uses **htmx** (with the `json-enc` extension) to POST JSON to the API. Responses are JSON — *not* HTML fragments. An `htmx:afterRequest` event listener parses each response and dispatches to the matching render function (`renderFwCheck`, `renderFwObject`, `renderFwGroup`, `renderLogs`, `renderCert`, `renderFreeze`, `renderDns`), which build HTML via template strings and inject into the result `<div>`. Pass every value that comes from user input or the API through `esc()` before interpolating it into those templates. No frontend framework, no build step.

**htmx is self-hosted** in `static/vendor/htmx-1.9.10/` with `integrity` (SRI) hashes on the `<script>` tags. Do not switch back to a CDN. If you upgrade, take the files from the npm tarball (`npm pack htmx.org@<version>`) and recompute the hashes: `openssl dgst -sha384 -binary <file> | openssl base64 -A`.

**i18n**: translations are embedded as a JS object in `index.html`. Elements carry `data-i18n` attributes; language switching iterates the DOM at runtime. Supported: English, German, Spanish.

**Cross-tab linking**: `lookupGroup(name)` in `index.html` switches to the Group Lookup tab, pre-fills the input, and fires the query programmatically. Group member cells rendered by `renderFwObject` and `renderFwGroup` call this function to let users drill into nested groups.

## UI Conventions

- **Form rows use explicit column counts.** Every `.field-row` with a fixed number of fields sets `grid-template-columns: repeat(N, 1fr)` (e.g. 3 fields → `repeat(3, 1fr)`). Never use `auto-fit` / `auto-fill`: German and Spanish labels are wider than the `minmax` minimum and wrap the inputs onto several lines.
- Inside an outer flex wrapper, pair `.field-row` with `flex:1; margin-bottom:0`, and give the button group `align-items:center` so the run button and the `?` button stay vertically aligned.
- Check every layout change in all three languages.

## Extending with New Use Cases

To add a new tab:
1. Create `services/<name>/` with `__init__.py`, `models.py` and `routes.py` (`APIRouter(prefix="/api/<name>")`, a `POST` endpoint with `openapi_examples` and mock data marked `# TODO`), then `app.include_router(...)` in `main.py`
2. Add a tab entry in the sidebar nav in `index.html`
3. Add a form section, a `render*()` JS function, and wire it into the `htmx:afterRequest` listener (match on `event.detail.pathInfo.requestPath`)
4. Add i18n keys for the new tab to all three language objects (`en`, `de`, `es`)
5. Add at least one `openapi_examples` entry: `tests/test_smoke.py` fails for a POST endpoint without one, and posts every example expecting 200
6. Add a read-only MCP tool in `mcp_tools.py` (arguments named like the request model fields) and map the path in `TOOL_FOR_PATH` in `tests/test_mcp.py`, which fails for an endpoint without a tool and calls the tool with every example
7. Update the endpoint table above, the Features table and the MCP tool table in `README.md`

## Real Backend Integration Points

Marked with `# TODO` in each `services/*/routes.py`. Recommended libraries per the README:
- **Firewall**: `pan-python` or `pandevice` (Palo Alto Panorama), `fortigate-api`, `cp_mgmt_api_sdk`
- **IPAM**: `pynetbox` (NetBox), Infoblox REST API
- **Logs**: `splunk-sdk` (`splunklib`), `elasticsearch-py`
- **Certificates**: live TLS handshake, or HashiCorp Vault PKI (`hvac`)
- **Change freeze**: ServiceNow (`pysnow`)
- **DNS**: `dnspython` against the internal resolver
- **SSO**: `fastapi-azure-auth` + `python-jose` for Azure AD/Entra ID

Before wiring any real backend, replace Basic auth with SSO and add per-user authorization (e.g. log queries limited to the caller's own account or an analyst role).

Environment variables:
- `PORTAL_USER`, `PORTAL_PASSWORD` (Basic auth; defaults are the public demo credentials)
- `PANORAMA_HOST`, `PANORAMA_API_KEY`
- `NETBOX_URL`, `NETBOX_TOKEN`
- `SPLUNK_HOST`, `SPLUNK_TOKEN`
- `VAULT_ADDR`, `VAULT_TOKEN`
- `SN_INSTANCE`, `SN_USER`, `SN_PASS`
- `INTERNAL_DNS_SERVER`
- `CLIENT_ID`, `TENANT_ID` (Azure AD)
