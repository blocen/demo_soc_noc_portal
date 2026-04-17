from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from datetime import datetime

app = FastAPI(title="IT Self-Service Portal")

app.mount("/static", StaticFiles(directory="static"), name="static")


# ─── Models ────────────────────────────────────────────────────────────────────


class ConnectivityRequest(BaseModel):
    src: str
    dst: str
    port: int
    protocol: str = "tcp"


class ObjectLookupRequest(BaseModel):
    query: str  # IP or hostname


class LogRequest(BaseModel):
    type: str  # "vpn" | "dns" | "auth"
    target: str  # username or hostname
    days: int = 7


# ─── Root ───────────────────────────────────────────────────────────────────────


@app.get("/", response_class=HTMLResponse)
async def root():
    with open("static/index.html") as f:
        return f.read()


# ─── Phase 1: Firewall Connectivity Check ──────────────────────────────────────


@app.post("/api/firewall/check")
async def check_connectivity(req: ConnectivityRequest):
    """
    TODO: Replace mock with real firewall API call.
    Example for Palo Alto Panorama:
        client = PanoramaClient(host=PANORAMA_HOST, api_key=API_KEY)
        result = client.test_policy(src=req.src, dst=req.dst, port=req.port)
    """
    # --- MOCK ---
    mock_rules = [
        {
            "name": "ALLOW-WEB-OUT",
            "action": "allow",
            "zone_src": "LAN",
            "zone_dst": "DMZ",
        },
        {
            "name": "BLOCK-ALL-DEFAULT",
            "action": "deny",
            "zone_src": "*",
            "zone_dst": "*",
        },
    ]
    matched = mock_rules[0] if req.port in [80, 443, 8080] else mock_rules[1]
    return {
        "src": req.src,
        "dst": req.dst,
        "port": req.port,
        "protocol": req.protocol,
        "action": matched["action"],
        "rule_name": matched["name"],
        "zone_src": matched["zone_src"],
        "zone_dst": matched["zone_dst"],
        "checked_at": datetime.now().isoformat(),
    }


# ─── Phase 1: Firewall Object Lookup ───────────────────────────────────────────


@app.post("/api/firewall/object")
async def object_lookup(req: ObjectLookupRequest):
    """
    TODO: Replace mock with real IPAM/Firewall API.
    Example for NetBox:
        nb = pynetbox.api(NETBOX_URL, token=NETBOX_TOKEN)
        ip = nb.ipam.ip_addresses.get(address=req.query)
    """
    # --- MOCK ---
    return {
        "query": req.query,
        "found": True,
        "object_name": f"HOST-{req.query.replace('.', '-')}",
        "address": req.query,
        "groups": ["GRP-APP-SERVERS", "GRP-DMZ-HOSTS"],
        "rules_referencing": [
            {"name": "ALLOW-APP-TO-DB", "action": "allow"},
            {"name": "ALLOW-LB-TO-APP", "action": "allow"},
        ],
        "owner": "Team Infrastruktur",
        "last_seen": "2025-04-10",
    }


# ─── Phase 1: Log Self-Service ──────────────────────────────────────────────────


@app.post("/api/logs/query")
async def query_logs(req: LogRequest):
    """
    TODO: Replace mock with real Splunk/Elastic saved search call.
    Example for Splunk:
        client = splunklib.client.connect(host=SPLUNK_HOST, token=SPLUNK_TOKEN)
        job = client.jobs.create(f'search index=vpn user={req.target} earliest=-{req.days}d')
    """
    # --- MOCK ---
    templates = {
        "vpn": [
            {
                "ts": "2025-04-14 08:12:01",
                "event": "VPN connect",
                "user": req.target,
                "src_ip": "85.x.x.x",
                "status": "success",
            },
            {
                "ts": "2025-04-14 17:45:33",
                "event": "VPN disconnect",
                "user": req.target,
                "src_ip": "85.x.x.x",
                "status": "success",
            },
            {
                "ts": "2025-04-13 09:02:11",
                "event": "VPN connect",
                "user": req.target,
                "src_ip": "91.x.x.x",
                "status": "success",
            },
        ],
        "dns": [
            {
                "ts": "2025-04-14 10:00:01",
                "event": "DNS query",
                "host": req.target,
                "query": "api.internal.corp",
                "response": "10.0.5.22",
            },
            {
                "ts": "2025-04-14 10:00:05",
                "event": "DNS query",
                "host": req.target,
                "query": "db.internal.corp",
                "response": "10.0.6.10",
            },
        ],
        "auth": [
            {
                "ts": "2025-04-14 08:11:58",
                "event": "AD auth success",
                "user": req.target,
                "host": "ws-014.corp",
                "status": "success",
            },
            {
                "ts": "2025-04-13 07:55:12",
                "event": "AD auth fail",
                "user": req.target,
                "host": "ws-014.corp",
                "status": "failed",
            },
        ],
    }
    entries = templates.get(req.type, [])
    return {
        "type": req.type,
        "target": req.target,
        "days": req.days,
        "count": len(entries),
        "entries": entries,
        "query_logged": True,
    }
