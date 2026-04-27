from datetime import date, datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Body

from .models import (
    ConnectivityRequest,
    ConnectivityResponse,
    ObjectLookupRequest,
    ObjectLookupResponse,
    GroupLookupRequest,
    GroupLookupResponse,
)

router = APIRouter(prefix="/api/firewall", tags=["firewall"])


@router.post("/check", response_model=ConnectivityResponse)
async def check_connectivity(
    req: Annotated[
        ConnectivityRequest,
        Body(
            openapi_examples={
                "https":   {"summary": "HTTPS – LAN to DMZ", "value": {"src": "10.0.1.5",  "dst": "10.0.2.10", "port": 443, "protocol": "tcp"}},
                "ssh":     {"summary": "SSH – admin jump",   "value": {"src": "10.0.0.10", "dst": "10.0.5.20", "port": 22,  "protocol": "tcp"}},
                "dns_udp": {"summary": "DNS – UDP",          "value": {"src": "10.0.1.5",  "dst": "8.8.8.8",   "port": 53,  "protocol": "udp"}},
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
        {"name": "ALLOW-WEB-OUT",      "action": "allow", "zone_src": "LAN", "zone_dst": "DMZ"},
        {"name": "BLOCK-ALL-DEFAULT",  "action": "deny",  "zone_src": "*",   "zone_dst": "*"},
    ]
    matched = mock_rules[0] if req.port in [80, 443, 8080] else mock_rules[1]
    return {
        "src": req.src, "dst": req.dst, "port": req.port, "protocol": req.protocol,
        "action": matched["action"], "rule_name": matched["name"],
        "zone_src": matched["zone_src"], "zone_dst": matched["zone_dst"],
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/object", response_model=ObjectLookupResponse)
async def object_lookup(
    req: Annotated[
        ObjectLookupRequest,
        Body(
            openapi_examples={
                "by_ip":       {"summary": "Lookup by IP",       "value": {"query": "10.0.2.10"}},
                "by_hostname": {"summary": "Lookup by hostname", "value": {"query": "app-server-01.corp"}},
                "dmz_host":    {"summary": "DMZ host",           "value": {"query": "10.0.5.12"}},
            }
        ),
    ],
):
    """
    TODO: Replace mock with real IPAM/Firewall API.
    Example for NetBox:
        nb = pynetbox.api(NETBOX_URL, token=NETBOX_TOKEN)
        ip = nb.ipam.ip_addresses.get(address=req.query)
    """
    # --- MOCK ---
    known_objects = {
        "10.0.2.10": {
            "object_name": "HOST-10-0-2-10", "address": "10.0.2.10",
            "groups": ["GRP-APP-SERVERS", "GRP-DMZ-HOSTS"],
            "rules_referencing": [{"name": "ALLOW-APP-TO-DB", "action": "allow"}, {"name": "ALLOW-LB-TO-APP", "action": "allow"}],
            "owner": "Team Infrastruktur", "last_seen": (date.today() - timedelta(days=17)).isoformat(),
        },
        "app-server-01.corp": {
            "object_name": "HOST-APP-SERVER-01", "address": "10.0.5.10",
            "groups": ["GRP-APP-SERVERS"],
            "rules_referencing": [{"name": "ALLOW-LB-TO-APP", "action": "allow"}],
            "owner": "Team Backend", "last_seen": (date.today() - timedelta(days=13)).isoformat(),
        },
        "10.0.5.12": {
            "object_name": "HOST-10-0-5-12", "address": "10.0.5.12",
            "groups": ["GRP-APP-SERVERS", "GRP-DMZ-HOSTS"],
            "rules_referencing": [{"name": "ALLOW-APP-TO-DB", "action": "allow"}, {"name": "BLOCK-INTERNET-IN", "action": "deny"}],
            "owner": "Team Infrastruktur", "last_seen": (date.today() - timedelta(days=15)).isoformat(),
        },
    }
    obj = known_objects.get(req.query)
    if not obj:
        return {"query": req.query, "found": False}
    return {"query": req.query, "found": True, **obj}


@router.post("/group", response_model=GroupLookupResponse)
async def group_lookup(
    req: Annotated[
        GroupLookupRequest,
        Body(
            openapi_examples={
                "app_servers": {"summary": "Application server group", "value": {"group_name": "GRP-APP-SERVERS"}},
                "dmz_hosts":   {"summary": "All DMZ hosts",            "value": {"group_name": "GRP-DMZ-HOSTS"}},
                "not_found":   {"summary": "Unknown group",            "value": {"group_name": "GRP-UNKNOWN"}},
            }
        ),
    ],
):
    """
    TODO: Replace mock with real firewall API call.
    Example for Palo Alto Panorama:
        client = PanoramaClient(host=PANORAMA_HOST, api_key=API_KEY)
        group = client.get_address_group(name=req.group_name)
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
                {"name": "ALLOW-LB-TO-APP",   "action": "allow"},
                {"name": "ALLOW-APP-TO-DB",   "action": "allow"},
                {"name": "BLOCK-INTERNET-IN", "action": "deny"},
            ],
        },
        "GRP-DMZ-HOSTS": {
            "type": "address-group",
            "description": "All hosts in the DMZ segment",
            "tags": ["dmz"],
            "members": [
                {"name": "GRP-APP-SERVERS", "type": "group",   "value": "(nested group)"},
                {"name": "HOST-10-0-5-50",  "type": "host",    "value": "10.0.5.50"},
                {"name": "NET-DMZ",         "type": "network", "value": "10.0.5.0/24"},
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
        name for name, data in known_groups.items()
        if any(m["name"] == req.group_name.upper() and m["type"] == "group" for m in data["members"])
    ]
    return {
        "group_name": req.group_name.upper(), "found": True,
        **grp,
        "member_count": len(grp["members"]),
        "parent_groups": parent_groups,
    }
