import base64
import binascii
import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from mcp_tools import mcp, mcp_app
from services.cert.routes import router as cert_router
from services.changefreeze.routes import router as changefreeze_router
from services.dns.routes import router as dns_router
from services.firewall.routes import router as firewall_router
from services.logs.routes import router as logs_router

log = logging.getLogger("netops")

# Demo credentials. Override with PORTAL_USER / PORTAL_PASSWORD for any hosted
# instance: the defaults are public (they are in this repo).
_DEMO_USER, _DEMO_PASSWORD = "demo", "demo4umb"
PORTAL_USER = os.getenv("PORTAL_USER", _DEMO_USER)
PORTAL_PASSWORD = os.getenv("PORTAL_PASSWORD", _DEMO_PASSWORD)
if (PORTAL_USER, PORTAL_PASSWORD) == (_DEMO_USER, _DEMO_PASSWORD):
    log.warning("Using the public demo credentials. Set PORTAL_USER and PORTAL_PASSWORD.")


def _authorized(header: str | None) -> bool:
    if not header or not header.lower().startswith("basic "):
        return False
    try:
        user, _, password = base64.b64decode(header[6:]).decode().partition(":")
    except (binascii.Error, UnicodeDecodeError):
        return False
    ok_user = secrets.compare_digest(user.encode(), PORTAL_USER.encode())
    ok_pass = secrets.compare_digest(password.encode(), PORTAL_PASSWORD.encode())
    return ok_user and ok_pass


_STATIC_DIR = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Only the MCP app's routes are added (see below), so its own lifespan never runs: start its session manager here.
    async with mcp.session_manager.run():
        yield


app = FastAPI(title="NetOps Portal", lifespan=lifespan)


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    """Require Basic auth on every path: the page, /api/*, /static/*, /docs and /openapi.json.

    A middleware rather than a route dependency, because route dependencies do
    not cover mounted apps (StaticFiles) or FastAPI's built-in docs routes.
    """
    if not _authorized(request.headers.get("Authorization")):
        return Response(
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="NetOps Portal"'},
        )
    return await call_next(request)


async def _mcp_get_not_allowed(_request: Request) -> Response:
    return Response(status_code=405, headers={"Allow": "POST"})


app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")
# MCP (Model Context Protocol) server at exactly /mcp, see mcp_tools.py. Its routes are added
# directly rather than mounted, because a mount answers /mcp with a redirect to /mcp/.
# In stateless mode the server never sends anything on the GET (SSE, Server-Sent Events) stream, which
# would only hold a connection open forever, so GET gets 405 as the MCP spec allows. Starlette picks
# this route for GET only; other methods fall through to the MCP route below.
app.router.add_route("/mcp", _mcp_get_not_allowed, methods=["GET"], include_in_schema=False)
app.router.routes.extend(mcp_app.routes)
app.include_router(firewall_router)
app.include_router(logs_router)
app.include_router(cert_router)
app.include_router(changefreeze_router)
app.include_router(dns_router)


@app.get("/", response_class=HTMLResponse)
async def root():
    return (_STATIC_DIR / "index.html").read_text()
