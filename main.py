from pathlib import Path
from typing import Annotated, Literal

from fastapi import Body, FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from datetime import datetime, timezone

app = FastAPI(title="IT Self-Service Portal")

app.mount("/static", StaticFiles(directory="static"), name="static")


# ─── Models ────────────────────────────────────────────────────────────────────


class ConnectivityRequest(BaseModel):
    src: str
    dst: str
    port: int = Field(gt=0, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"


class ObjectLookupRequest(BaseModel):
    query: str  # IP or hostname


class LogRequest(BaseModel):
    type: Literal["vpn", "dns", "auth"]
    target: str  # username or hostname
    days: int = Field(default=7, ge=1, le=365)


class GroupLookupRequest(BaseModel):
    group_name: str


# ─── Response Models ───────────────────────────────────────────────────────────


class RuleRef(BaseModel):
    name: str
    action: str


class ConnectivityResponse(BaseModel):
    src: str
    dst: str
    port: int
    protocol: str
    action: str
    rule_name: str
    zone_src: str
    zone_dst: str
    checked_at: str


class ObjectLookupResponse(BaseModel):
    query: str
    found: bool
    object_name: str | None = None
    address: str | None = None
    groups: list[str] = []
    rules_referencing: list[RuleRef] = []
    owner: str | None = None
    last_seen: str | None = None


class GroupMember(BaseModel):
    name: str
    type: str
    value: str


class GroupLookupResponse(BaseModel):
    group_name: str
    found: bool
    type: str | None = None
    description: str | None = None
    tags: list[str] = []
    members: list[GroupMember] = []
    rules_referencing: list[RuleRef] = []
    member_count: int = 0
    parent_groups: list[str] = []


class CertLookupRequest(BaseModel):
    hostname: str


class CertSAN(BaseModel):
    type: str   # DNS, IP
    value: str


class CertLookupResponse(BaseModel):
    hostname: str
    found: bool
    common_name: str | None = None
    sans: list[CertSAN] = []
    issuer: str | None = None
    valid_from: str | None = None
    valid_until: str | None = None
    days_remaining: int | None = None
    serial: str | None = None
    status: str | None = None  # valid, expiring, expired


class ChangeFreezeRequest(BaseModel):
    show_past: bool = False


class FreezeWindow(BaseModel):
    id: str
    name: str
    start: str
    end: str
    reason: str
    affected_systems: list[str]
    type: str  # maintenance, release, holiday


class ChangeFreezeResponse(BaseModel):
    windows: list[FreezeWindow]
    count: int
    active_now: bool
    active_window: str | None = None


class DNSResolveRequest(BaseModel):
    query: str
    record_type: Literal["A", "AAAA", "MX", "CNAME", "PTR", "TXT"] = "A"


class DNSRecord(BaseModel):
    name: str
    type: str
    value: str
    ttl: int


class DNSResolveResponse(BaseModel):
    query: str
    record_type: str
    resolved: bool
    records: list[DNSRecord] = []
    resolver: str
    query_time_ms: int


class LogEntry(BaseModel):
    ts: str
    event: str
    user: str | None = None
    src_ip: str | None = None
    status: str | None = None
    host: str | None = None
    query: str | None = None
    response: str | None = None


class LogResponse(BaseModel):
    type: str
    target: str
    days: int
    count: int
    entries: list[LogEntry]
    query_logged: bool


# ─── Root ───────────────────────────────────────────────────────────────────────


_STATIC_DIR = Path(__file__).parent / "static"


@app.get("/", response_class=HTMLResponse)
async def root():
    with open(_STATIC_DIR / "index.html") as f:
        return f.read()


# ─── Phase 1: Firewall Connectivity Check ──────────────────────────────────────


@app.post("/api/firewall/check", response_model=ConnectivityResponse)
async def check_connectivity(req: Annotated[ConnectivityRequest, Body(openapi_examples={
    "https": {
        "summary": "HTTPS – LAN to DMZ",
        "value": {"src": "10.0.1.5", "dst": "10.0.2.10", "port": 443, "protocol": "tcp"},
    },
    "ssh": {
        "summary": "SSH – admin jump",
        "value": {"src": "10.0.0.10", "dst": "10.0.5.20", "port": 22, "protocol": "tcp"},
    },
    "dns_udp": {
        "summary": "DNS – UDP",
        "value": {"src": "10.0.1.5", "dst": "8.8.8.8", "port": 53, "protocol": "udp"},
    },
})]):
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
async def object_lookup(req: Annotated[ObjectLookupRequest, Body(openapi_examples={
    "by_ip":      {"summary": "Lookup by IP",       "value": {"query": "10.0.2.10"}},
    "by_hostname":{"summary": "Lookup by hostname", "value": {"query": "app-server-01.corp"}},
    "dmz_host":   {"summary": "DMZ host",           "value": {"query": "10.0.5.12"}},
})]):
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
                {"name": "ALLOW-APP-TO-DB",   "action": "allow"},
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
async def group_lookup(req: Annotated[GroupLookupRequest, Body(openapi_examples={
    "app_servers": {"summary": "Application server group", "value": {"group_name": "GRP-APP-SERVERS"}},
    "dmz_hosts":   {"summary": "All DMZ hosts",            "value": {"group_name": "GRP-DMZ-HOSTS"}},
    "not_found":   {"summary": "Unknown group",            "value": {"group_name": "GRP-UNKNOWN"}},
})]):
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
                {"name": "HOST-10-0-5-10", "type": "host",    "value": "10.0.5.10"},
                {"name": "HOST-10-0-5-11", "type": "host",    "value": "10.0.5.11"},
                {"name": "HOST-10-0-5-12", "type": "host",    "value": "10.0.5.12"},
                {"name": "NET-APP-RANGE",  "type": "range",   "value": "10.0.5.20-10.0.5.30"},
            ],
            "rules_referencing": [
                {"name": "ALLOW-LB-TO-APP",  "action": "allow"},
                {"name": "ALLOW-APP-TO-DB",  "action": "allow"},
                {"name": "BLOCK-INTERNET-IN","action": "deny"},
            ],
        },
        "GRP-DMZ-HOSTS": {
            "type": "address-group",
            "description": "All hosts in the DMZ segment",
            "tags": ["dmz"],
            "members": [
                {"name": "GRP-APP-SERVERS",  "type": "group",   "value": "(nested group)"},
                {"name": "HOST-10-0-5-50",   "type": "host",    "value": "10.0.5.50"},
                {"name": "NET-DMZ",          "type": "network", "value": "10.0.5.0/24"},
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
        g_name for g_name, g_data in known_groups.items()
        if any(m["name"] == req.group_name.upper() and m["type"] == "group" for m in g_data["members"])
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
async def query_logs(req: Annotated[LogRequest, Body(openapi_examples={
    "vpn": {
        "summary": "VPN logins – last 7 days",
        "value": {"type": "vpn", "target": "max.muster", "days": 7},
    },
    "auth": {
        "summary": "AD auth failures – last day",
        "value": {"type": "auth", "target": "jane.doe", "days": 1},
    },
    "dns": {
        "summary": "DNS queries – last 30 days",
        "value": {"type": "dns", "target": "host-db-01", "days": 30},
    },
})]):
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


# ─── Certificate Lookup ─────────────────────────────────────────────────────────


@app.post("/api/cert/lookup", response_model=CertLookupResponse)
async def cert_lookup(req: Annotated[CertLookupRequest, Body(openapi_examples={
    "valid":    {"summary": "Valid cert",    "value": {"hostname": "api.internal.corp"}},
    "expiring": {"summary": "Expiring soon", "value": {"hostname": "intranet.corp"}},
    "expired":  {"summary": "Expired cert",  "value": {"hostname": "oldportal.corp"}},
    "notfound": {"summary": "Unknown host",  "value": {"hostname": "unknown.corp"}},
})]):
    """
    TODO: Replace mock with real TLS certificate inspection.
    Option 1 – connect and inspect live cert:
        import ssl, socket
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=req.hostname) as s:
            s.connect((req.hostname, 443))
            cert = s.getpeercert()
    Option 2 – query internal PKI (e.g. HashiCorp Vault PKI secrets engine):
        import hvac
        client = hvac.Client(url=VAULT_ADDR, token=VAULT_TOKEN)
        certs = client.secrets.pki.list_certificates(mount_point='pki')
    """
    known_certs = {
        "api.internal.corp": {
            "common_name": "api.internal.corp",
            "sans": [
                {"type": "DNS", "value": "api.internal.corp"},
                {"type": "DNS", "value": "api-v2.internal.corp"},
                {"type": "IP",  "value": "10.0.5.22"},
            ],
            "issuer": "Internal-CA-G2",
            "valid_from": "2025-10-27",
            "valid_until": "2026-10-27",
            "days_remaining": 183,
            "serial": "4A:2B:7C:1D:9E:3F:88:00",
            "status": "valid",
        },
        "intranet.corp": {
            "common_name": "intranet.corp",
            "sans": [
                {"type": "DNS", "value": "intranet.corp"},
                {"type": "DNS", "value": "www.intranet.corp"},
            ],
            "issuer": "Internal-CA-G1",
            "valid_from": "2025-05-01",
            "valid_until": "2026-05-09",
            "days_remaining": 12,
            "serial": "1F:00:AA:BC:22:44:DE:01",
            "status": "expiring",
        },
        "oldportal.corp": {
            "common_name": "oldportal.corp",
            "sans": [
                {"type": "DNS", "value": "oldportal.corp"},
            ],
            "issuer": "Internal-CA-G1",
            "valid_from": "2024-09-01",
            "valid_until": "2025-09-01",
            "days_remaining": -238,
            "serial": "0E:11:99:DE:F0:02:11:AB",
            "status": "expired",
        },
    }
    cert = known_certs.get(req.hostname)
    if not cert:
        return {"hostname": req.hostname, "found": False}
    return {"hostname": req.hostname, "found": True, **cert}


# ─── Change Freeze Calendar ─────────────────────────────────────────────────────


@app.post("/api/changefreeze/list", response_model=ChangeFreezeResponse)
async def list_change_freezes(req: Annotated[ChangeFreezeRequest, Body(openapi_examples={
    "upcoming": {"summary": "Upcoming freezes only", "value": {"show_past": False}},
    "all":      {"summary": "Include past freezes",  "value": {"show_past": True}},
})]):
    """
    TODO: Replace mock with real change management data.
    Example for ServiceNow:
        import pysnow
        sn = pysnow.Client(instance=SN_INSTANCE, user=SN_USER, password=SN_PASS)
        table = sn.resource(api_path='/table/change_request')
        result = table.get(query={'type': 'freeze', 'active': True})
    Example for Jira Service Management:
        jira.search_issues('project=CHG AND issuetype="Change Freeze" AND status!=Done')
    """
    all_windows = [
        {
            "id": "CF-2026-003",
            "name": "Q2 Release Freeze",
            "start": "2026-04-28T18:00:00",
            "end": "2026-05-01T06:00:00",
            "reason": "Quarterly release deployment — all non-emergency changes suspended.",
            "affected_systems": ["ERP", "API Gateway", "Auth Service"],
            "type": "release",
        },
        {
            "id": "CF-2026-004",
            "name": "May Bank Holiday Freeze",
            "start": "2026-05-01T00:00:00",
            "end": "2026-05-04T08:00:00",
            "reason": "Reduced on-call staffing over public holiday weekend.",
            "affected_systems": ["All production systems"],
            "type": "holiday",
        },
        {
            "id": "CF-2026-005",
            "name": "Core Network Maintenance",
            "start": "2026-06-14T22:00:00",
            "end": "2026-06-15T04:00:00",
            "reason": "Scheduled core switch firmware upgrade — network impact expected.",
            "affected_systems": ["Network Core", "Datacenter Interconnect", "VPN"],
            "type": "maintenance",
        },
        {
            "id": "CF-2026-002",
            "name": "Q1 Release Freeze",
            "start": "2026-03-10T18:00:00",
            "end": "2026-03-14T06:00:00",
            "reason": "Quarterly release cycle — changes suspended.",
            "affected_systems": ["ERP", "API Gateway", "Auth Service"],
            "type": "release",
        },
        {
            "id": "CF-2026-001",
            "name": "Year-End Freeze",
            "start": "2025-12-20T00:00:00",
            "end": "2026-01-05T08:00:00",
            "reason": "Year-end trading period — zero-change window.",
            "affected_systems": ["All production systems"],
            "type": "holiday",
        },
    ]
    now = "2026-04-27T00:00:00"
    windows = all_windows if req.show_past else [w for w in all_windows if w["end"] >= now]
    active = [w for w in all_windows if w["start"] <= now and w["end"] >= now]
    return {
        "windows": windows,
        "count": len(windows),
        "active_now": len(active) > 0,
        "active_window": active[0]["name"] if active else None,
    }


# ─── DNS Resolver ───────────────────────────────────────────────────────────────


@app.post("/api/dns/resolve", response_model=DNSResolveResponse)
async def dns_resolve(req: Annotated[DNSResolveRequest, Body(openapi_examples={
    "a_record":   {"summary": "A record",        "value": {"query": "api.internal.corp", "record_type": "A"}},
    "mx_record":  {"summary": "MX record",       "value": {"query": "corp",              "record_type": "MX"}},
    "ptr_record": {"summary": "Reverse PTR",     "value": {"query": "10.0.5.22",         "record_type": "PTR"}},
    "cname":      {"summary": "CNAME resolution","value": {"query": "www.internal.corp", "record_type": "CNAME"}},
    "nxdomain":   {"summary": "NXDOMAIN",        "value": {"query": "ghost.corp",        "record_type": "A"}},
})]):
    """
    TODO: Replace mock with real DNS resolution.
    Option 1 – system resolver via dnspython:
        import dns.resolver
        answers = dns.resolver.resolve(req.query, req.record_type)
        records = [{"name": str(rr), "type": req.record_type, "value": str(rr), "ttl": answers.ttl}
                   for rr in answers]
    Option 2 – query internal DNS server directly:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = [INTERNAL_DNS_SERVER]
        answers = resolver.resolve(req.query, req.record_type)
    """
    mock_records = {
        ("api.internal.corp", "A"): [
            {"name": "api.internal.corp", "type": "A", "value": "10.0.5.22", "ttl": 300},
        ],
        ("www.internal.corp", "CNAME"): [
            {"name": "www.internal.corp", "type": "CNAME", "value": "api.internal.corp", "ttl": 3600},
            {"name": "api.internal.corp", "type": "A",     "value": "10.0.5.22",         "ttl": 300},
        ],
        ("corp", "MX"): [
            {"name": "corp", "type": "MX", "value": "10 mail1.corp", "ttl": 3600},
            {"name": "corp", "type": "MX", "value": "20 mail2.corp", "ttl": 3600},
        ],
        ("10.0.5.22", "PTR"): [
            {"name": "22.5.0.10.in-addr.arpa", "type": "PTR", "value": "api.internal.corp", "ttl": 600},
        ],
        ("db.internal.corp", "A"): [
            {"name": "db.internal.corp", "type": "A", "value": "10.0.6.10", "ttl": 300},
        ],
    }
    records = mock_records.get((req.query, req.record_type), [])
    return {
        "query": req.query,
        "record_type": req.record_type,
        "resolved": len(records) > 0,
        "records": records,
        "resolver": "10.0.0.53",
        "query_time_ms": 4 if records else 2,
    }
