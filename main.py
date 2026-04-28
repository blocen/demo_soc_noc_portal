from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse

from fastapi import Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
import secrets


from services.cert.routes import router as cert_router
from services.changefreeze.routes import router as changefreeze_router
from services.dns.routes import router as dns_router
from services.firewall.routes import router as firewall_router
from services.logs.routes import router as logs_router

security = HTTPBasic()


def check_auth(creds: HTTPBasicCredentials = Depends(security)):
    ok_user = secrets.compare_digest(creds.username, "demo")
    ok_pass = secrets.compare_digest(creds.password, "demo4umb")
    if not (ok_user and ok_pass):
        raise HTTPException(
            status_code=401, headers={"WWW-Authenticate": "Basic"}
        )


app = FastAPI(title="NetOps Portal")

app.mount("/static", StaticFiles(directory="static"), name="static")
app.include_router(firewall_router)
app.include_router(logs_router)
app.include_router(cert_router)
app.include_router(changefreeze_router)
app.include_router(dns_router)


_STATIC_DIR = Path(__file__).parent / "static"


@app.get("/", response_class=HTMLResponse, dependencies=[Depends(check_auth)])
async def root():
    with open(_STATIC_DIR / "index.html") as file:
        return file.read()
