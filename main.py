from pathlib import Path
from typing import Annotated
from datetime import datetime, timezone

from fastapi import FastAPI, Body
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse

from services.firewall.models import ConnectivityResponse, ConnectivityRequest
from services.firewall.routes import router as firewall_router
from services.logs.routes import router as logs_router
from services.firewall.models import (
    ObjectLookupResponse,
    ObjectLookupRequest,
    GroupLookupResponse,
    GroupLookupRequest,
)
from services.logs.models import LogResponse, LogRequest

app = FastAPI(title="NetOps Portal")

app.mount("/static", StaticFiles(directory="static"), name="static")
app.include_router(firewall_router)
app.include_router(logs_router)


_STATIC_DIR = Path(__file__).parent / "static"


@app.get("/", response_class=HTMLResponse)
async def root():
    with open(_STATIC_DIR / "index.html") as f:
        return f.read()


# ─── Phase 1: Firewall Connectivity Check ──────────────────────────────────────


@app.post("/api/firewall/check", response_model=ConnectivityResponse)
async def check_connectivity(
    req: Annotated[
        ConnectivityRequest,
        Body(
            openapi_examples={
                "https": {
                    "summary": "HTTPS – LAN to DMZ",
                    "value": {
                        "src": "10.0.1.5",
                        "dst": "10.0.2.10",
                        "port": 443,
                        "protocol": "tcp",
                    },
                },
                "ssh": {
                    "summary": "SSH – admin jump",
                    "value": {
                        "src": "10.0.0.10",
                        "dst": "10.0.5.20",
                        "port": 22,
                        "protocol": "tcp",
                    },
                },
                "dns_udp": {
                    "summary": "DNS – UDP",
                    "value": {
                        "src": "10.0.1.5",
                        "dst": "8.8.8.8",
                        "port": 53,
                        "protocol": "udp",
                    },
                },
            }
        ),
    ],
):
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
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


# ─── Phase 1: Firewall Object Lookup ───────────────────────────────────────────


@app.post("/api/firewall/object", response_model=ObjectLookupResponse)
async def object_lookup(
    req: Annotated[
        ObjectLookupRequest,
        Body(
            openapi_examples={
                "by_ip": {
                    "summary": "Lookup by IP",
                    "value": {"query": "10.0.2.10"},
                },
                "by_hostname": {
                    "summary": "Lookup by hostname",
                    "value": {"query": "app-server-01.corp"},
                },
                "dmz_host": {
                    "summary": "DMZ host",
                    "value": {"query": "10.0.5.12"},
                },
            }
        ),
    ],
):
    """
    TODO: Replace mock with real IPAM/Firewall API.
    Example for NetBox:
        nb = pynetbox.api(NETBOX_URL, token=NETBOX_TOKEN)
        ip = nb.ipam.ip_addresses.get(address=query)
    """
    # --- MOCK ---
    known_objects = {
        "10.0.2.10": {
            "object_name": "HOST-10-0-2-10",
            "address": "10.0.2.10",
            "groups": ["GRP-APP-SERVERS", "GRP-DMZ-HOSTS"],
            "rules_referencing": [
                {"name": "ALLOW-APP-TO-DB", "action": "allow"},
                {"name": "ALLOW-LB-TO-APP", "action": "allow"},
            ],
            "owner": "Team Infrastruktur",
            "last_seen": "2025-04-10",
        },
        "app-server-01.corp": {
            "object_name": "HOST-APP-SERVER-01",
            "address": "10.0.5.10",
            "groups": ["GRP-APP-SERVERS"],
            "rules_referencing": [
                {"name": "ALLOW-LB-TO-APP", "action": "allow"},
            ],
            "owner": "Team Backend",
            "last_seen": "2025-04-14",
        },
        "10.0.5.12": {
            "object_name": "HOST-10-0-5-12",
            "address": "10.0.5.12",
            "groups": ["GRP-APP-SERVERS", "GRP-DMZ-HOSTS"],
            "rules_referencing": [
                {"name": "ALLOW-APP-TO-DB", "action": "allow"},
                {"name": "BLOCK-INTERNET-IN", "action": "deny"},
            ],
            "owner": "Team Infrastruktur",
            "last_seen": "2025-04-12",
        },
    }
    obj = known_objects.get(req.query)
    if not obj:
        return {"query": req.query, "found": False}
    return {"query": req.query, "found": True, **obj}


# ─── Phase 2: Firewall Group Lookup ───────────────────────────────────────────


@app.post("/api/firewall/group", response_model=GroupLookupResponse)
async def group_lookup(
    req: Annotated[
        GroupLookupRequest,
        Body(
            openapi_examples={
                "app_servers": {
                    "summary": "Application server group",
                    "value": {"group_name": "GRP-APP-SERVERS"},
                },
                "dmz_hosts": {
                    "summary": "All DMZ hosts",
                    "value": {"group_name": "GRP-DMZ-HOSTS"},
                },
                "not_found": {
                    "summary": "Unknown group",
                    "value": {"group_name": "GRP-UNKNOWN"},
                },
            }
        ),
    ],
):
    """
    TODO: Replace mock with real firewall API call.
    Example for Palo Alto Panorama:
        client = PanoramaClient(host=PANORAMA_HOST, api_key=API_KEY)
        group = client.get_address_group(name=group_name)
    """
    # --- MOCK ---
    known_groups = {
        "GRP-APP-SERVERS": {
            "type": "address-group",
            "description": "All application-tier servers in DMZ",
            "tags": ["dmz", "app-tier"],
            "members": [
                {
                    "name": "HOST-10-0-5-10",
                    "type": "host",
                    "value": "10.0.5.10",
                },
                {
                    "name": "HOST-10-0-5-11",
                    "type": "host",
                    "value": "10.0.5.11",
                },
                {
                    "name": "HOST-10-0-5-12",
                    "type": "host",
                    "value": "10.0.5.12",
                },
                {
                    "name": "NET-APP-RANGE",
                    "type": "range",
                    "value": "10.0.5.20-10.0.5.30",
                },
            ],
            "rules_referencing": [
                {"name": "ALLOW-LB-TO-APP", "action": "allow"},
                {"name": "ALLOW-APP-TO-DB", "action": "allow"},
                {"name": "BLOCK-INTERNET-IN", "action": "deny"},
            ],
        },
        "GRP-DMZ-HOSTS": {
            "type": "address-group",
            "description": "All hosts in the DMZ segment",
            "tags": ["dmz"],
            "members": [
                {
                    "name": "GRP-APP-SERVERS",
                    "type": "group",
                    "value": "(nested group)",
                },
                {
                    "name": "HOST-10-0-5-50",
                    "type": "host",
                    "value": "10.0.5.50",
                },
                {
                    "name": "NET-DMZ",
                    "type": "network",
                    "value": "10.0.5.0/24",
                },
            ],
            "rules_referencing": [
                {"name": "ALLOW-MGMT-TO-DMZ", "action": "allow"},
            ],
        },
    }
    grp = known_groups.get(req.group_name.upper())
    if not grp:
        return {"group_name": req.group_name, "found": False}
    parent_groups = [
        g_name
        for g_name, g_data in known_groups.items()
        if any(
            m["name"] == req.group_name.upper() and m["type"] == "group"
            for m in g_data["members"]
        )
    ]
    return {
        "group_name": req.group_name.upper(),
        "found": True,
        **grp,
        "member_count": len(grp["members"]),
        "parent_groups": parent_groups,
    }


# ─── Phase 1: Log Self-Service ──────────────────────────────────────────────────


@app.post("/api/logs/query", response_model=LogResponse)
async def query_logs(
    req: Annotated[
        LogRequest,
        Body(
            openapi_examples={
                "vpn": {
                    "summary": "VPN logins – last 7 days",
                    "value": {
                        "type": "vpn",
                        "target": "max.muster",
                        "days": 7,
                    },
                },
                "auth": {
                    "summary": "AD auth failures – last day",
                    "value": {
                        "type": "auth",
                        "target": "jane.doe",
                        "days": 1,
                    },
                },
                "dns": {
                    "summary": "DNS queries – last 30 days",
                    "value": {
                        "type": "dns",
                        "target": "host-db-01",
                        "days": 30,
                    },
                },
            }
        ),
    ],
):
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
