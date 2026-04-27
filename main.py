from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse

from services.cert.routes import router as cert_router
from services.changefreeze.routes import router as changefreeze_router
from services.dns.routes import router as dns_router
from services.firewall.routes import router as firewall_router
from services.logs.routes import router as logs_router

app = FastAPI(title="NetOps Portal")

app.mount("/static", StaticFiles(directory="static"), name="static")
app.include_router(firewall_router)
app.include_router(logs_router)
app.include_router(cert_router)
app.include_router(changefreeze_router)
app.include_router(dns_router)


_STATIC_DIR = Path(__file__).parent / "static"


@app.get("/", response_class=HTMLResponse)
async def root():
    with open(_STATIC_DIR / "index.html") as file:
        return file.read()
