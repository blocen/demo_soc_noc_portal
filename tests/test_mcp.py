"""MCP (Model Context Protocol) server at /mcp: auth, tool list, and every Swagger example via its tool."""

import json

import pytest
from fastapi.testclient import TestClient

import main
from test_smoke import AUTH, _examples, _post_endpoints

# REST endpoint -> MCP tool. Tool arguments have the same names as the request model fields,
# so each Swagger example is also a valid tool call.
TOOL_FOR_PATH = {
    "/api/firewall/check": "firewall_check",
    "/api/firewall/object": "firewall_object",
    "/api/firewall/group": "firewall_group",
    "/api/logs/query": "logs_query",
    "/api/cert/lookup": "cert_lookup",
    "/api/changefreeze/list": "changefreeze_list",
    "/api/dns/resolve": "dns_resolve",
}
HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18"}


@pytest.fixture(scope="module")
def client():
    # Context manager runs the lifespan, which starts an MCP session manager.
    with TestClient(main.app) as c:
        yield c


def _rpc(client, method, params=None, auth=AUTH):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return client.post("/mcp", json=body, headers=HEADERS, auth=auth)


def test_mcp_requires_auth(client):
    r = _rpc(client, "tools/list", auth=None)
    assert r.status_code == 401
    assert _rpc(client, "tools/list", auth=(main.PORTAL_USER, "wrong")).status_code == 401


def test_every_endpoint_has_a_tool():
    assert set(_post_endpoints()) == set(TOOL_FOR_PATH)


def test_tools_are_listed_and_read_only(client):
    r = _rpc(client, "tools/list")
    assert r.status_code == 200
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    assert set(tools) == set(TOOL_FOR_PATH.values())
    for name, tool in tools.items():
        assert tool["annotations"]["readOnlyHint"] is True, name
        assert tool["description"], name


@pytest.mark.parametrize("path,body", list(_examples()))
def test_swagger_example_via_tool(client, path, body):
    r = _rpc(client, "tools/call", {"name": TOOL_FOR_PATH[path], "arguments": body})
    assert r.status_code == 200
    result = r.json()["result"]
    assert result.get("isError") is not True, result
    assert result["structuredContent"]


def test_invalid_arguments_return_tool_error(client):
    args = {"src": "10.0.0.1", "dst": "10.0.0.2", "port": 99999}
    result = _rpc(client, "tools/call", {"name": "firewall_check", "arguments": args}).json()["result"]
    assert result["isError"] is True


# --- Per-tool behaviour -------------------------------------------------------------------------

# Fields that differ between two calls made a moment apart.
VOLATILE_FIELDS = {"checked_at"}

# Required arguments per tool, and the enum values the input schema must advertise.
REQUIRED_ARGS = {
    "firewall_check": {"src", "dst", "port"},
    "firewall_object": {"query"},
    "firewall_group": {"group_name"},
    "logs_query": {"type", "target"},
    "cert_lookup": {"hostname"},
    "changefreeze_list": set(),
    "dns_resolve": {"query"},
}
ENUMS = {
    ("firewall_check", "protocol"): {"tcp", "udp"},
    ("logs_query", "type"): {"vpn", "dns", "auth"},
    ("dns_resolve", "record_type"): {"A", "AAAA", "CNAME", "MX", "PTR", "TXT"},
}


def _call(client, name, arguments):
    r = _rpc(client, "tools/call", {"name": name, "arguments": arguments})
    assert r.status_code == 200
    return r.json()["result"]


def _ok(client, name, arguments):
    result = _call(client, name, arguments)
    assert result.get("isError") is not True, result
    return result["structuredContent"]


def _strip(d):
    return {k: v for k, v in d.items() if k not in VOLATILE_FIELDS}


@pytest.fixture(scope="module")
def tools(client):
    return {t["name"]: t for t in _rpc(client, "tools/list").json()["result"]["tools"]}


@pytest.mark.parametrize("name", REQUIRED_ARGS)
def test_input_schema_required_args(tools, name):
    schema = tools[name]["inputSchema"]
    assert set(schema.get("required", [])) == REQUIRED_ARGS[name]
    assert set(REQUIRED_ARGS[name]) <= set(schema["properties"])


@pytest.mark.parametrize("name,arg", ENUMS)
def test_input_schema_enums(tools, name, arg):
    assert set(tools[name]["inputSchema"]["properties"][arg]["enum"]) == ENUMS[(name, arg)]


@pytest.mark.parametrize("name", REQUIRED_ARGS)
def test_output_schema_present(tools, name):
    assert tools[name]["outputSchema"]["properties"]


@pytest.mark.parametrize("path,body", list(_examples()))
def test_tool_result_matches_rest(client, path, body):
    """Each tool calls the same route function as the REST API, so results must be identical."""
    rest = client.post(path, json=body, auth=AUTH)
    assert rest.status_code == 200
    assert _strip(_ok(client, TOOL_FOR_PATH[path], body)) == _strip(rest.json())


@pytest.mark.parametrize("path,body", list(_examples()))
def test_text_content_mirrors_structured_content(client, path, body):
    result = _call(client, TOOL_FOR_PATH[path], body)
    assert result["content"][0]["type"] == "text"
    assert _strip(json.loads(result["content"][0]["text"])) == _strip(result["structuredContent"])


def test_firewall_check_defaults_to_tcp(client):
    out = _ok(client, "firewall_check", {"src": "10.0.1.50", "dst": "10.0.5.22", "port": 443})
    assert out["protocol"] == "tcp"
    assert {"action", "rule_name", "zone_src", "zone_dst", "checked_at"} <= set(out)


def test_firewall_check_udp(client):
    out = _ok(client, "firewall_check", {"src": "10.0.1.50", "dst": "10.0.0.53", "port": 53, "protocol": "udp"})
    assert out["protocol"] == "udp"
    assert out["port"] == 53


def test_firewall_object_unknown(client):
    out = _ok(client, "firewall_object", {"query": "203.0.113.99"})
    assert out == {**out, "query": "203.0.113.99", "found": False}
    assert out["groups"] == [] and out["rules_referencing"] == []


def test_firewall_group_nested_drilldown(client):
    """Members of type 'group' can be looked up with the same tool, as its description says."""
    parent = _ok(client, "firewall_group", {"group_name": "GRP-DMZ-HOSTS"})
    assert parent["found"] is True
    assert parent["member_count"] == len(parent["members"])
    nested = [m["name"] for m in parent["members"] if m["type"] == "group"]
    assert nested
    for name in nested:
        child = _ok(client, "firewall_group", {"group_name": name})
        assert child["found"] is True
        assert "GRP-DMZ-HOSTS" in child["parent_groups"]


def test_firewall_group_is_case_insensitive(client):
    out = _ok(client, "firewall_group", {"group_name": "grp-app-servers"})
    assert out["found"] is True
    assert out["group_name"] == "GRP-APP-SERVERS"


def test_firewall_group_unknown(client):
    out = _ok(client, "firewall_group", {"group_name": "GRP-UNKNOWN"})
    assert out["found"] is False
    assert out["members"] == [] and out["member_count"] == 0


def test_logs_query_defaults_to_7_days(client):
    out = _ok(client, "logs_query", {"type": "vpn", "target": "jdoe"})
    assert out["days"] == 7
    assert out["count"] == len(out["entries"])


@pytest.mark.parametrize("log_type", ["vpn", "dns", "auth"])
def test_logs_query_each_type(client, log_type):
    out = _ok(client, "logs_query", {"type": log_type, "target": "jdoe", "days": 30})
    assert out["type"] == log_type
    assert out["days"] == 30
    assert out["count"] == len(out["entries"])


def test_cert_lookup_unknown(client):
    out = _ok(client, "cert_lookup", {"hostname": "unknown.corp"})
    assert out["found"] is False
    assert out["sans"] == []


def test_changefreeze_list_defaults_to_upcoming(client):
    default = _ok(client, "changefreeze_list", {})
    upcoming = _ok(client, "changefreeze_list", {"show_past": False})
    everything = _ok(client, "changefreeze_list", {"show_past": True})
    assert default == upcoming
    assert default["count"] == len(default["windows"])
    assert everything["count"] >= default["count"]


def test_dns_resolve_defaults_to_a_record(client):
    out = _ok(client, "dns_resolve", {"query": "db.internal.corp"})
    assert out["record_type"] == "A"
    assert out["resolved"] is True
    assert [r["value"] for r in out["records"]] == ["10.0.6.10"]


def test_dns_resolve_unknown_name(client):
    out = _ok(client, "dns_resolve", {"query": "nope.internal.corp"})
    assert out["resolved"] is False
    assert out["records"] == []


@pytest.mark.parametrize(
    "name,arguments",
    [
        ("firewall_check", {"src": "10.0.0.1", "dst": "10.0.0.2", "port": 0}),
        ("firewall_check", {"src": "10.0.0.1", "dst": "10.0.0.2", "port": 443, "protocol": "icmp"}),
        ("firewall_check", {"src": "10.0.0.1", "port": 443}),
        ("firewall_object", {}),
        ("firewall_group", {}),
        ("logs_query", {"type": "smtp", "target": "jdoe"}),
        ("logs_query", {"type": "vpn", "target": "jdoe", "days": 0}),
        ("logs_query", {"type": "vpn", "target": "jdoe", "days": 366}),
        ("logs_query", {"type": "vpn"}),
        ("cert_lookup", {}),
        ("changefreeze_list", {"show_past": [1, 2]}),
        ("dns_resolve", {"query": "api.internal.corp", "record_type": "SRV"}),
        ("dns_resolve", {}),
    ],
    ids=lambda v: v if isinstance(v, str) else ",".join(f"{k}={v[k]}" for k in v) or "no-args",
)
def test_invalid_arguments_per_tool(client, name, arguments):
    assert _call(client, name, arguments)["isError"] is True


def test_unknown_tool_is_rejected(client):
    r = _rpc(client, "tools/call", {"name": "firewall_rule_add", "arguments": {}})
    assert r.status_code == 200
    body = r.json()
    assert "error" in body or body["result"]["isError"] is True


def test_get_returns_405_instead_of_an_idle_stream(client):
    # Stateless mode never sends on the GET SSE stream, so it must not be held open.
    r = client.get("/mcp", headers={"Accept": "text/event-stream"}, auth=AUTH)
    assert r.status_code == 405
    assert r.headers["allow"] == "POST"


def test_app_can_start_twice():
    # A session manager can run only once; each lifespan must get a new one.
    for _ in range(2):
        with TestClient(main.app) as c:
            assert _rpc(c, "tools/list").status_code == 200


def _limits(schema):
    """An input schema without labels: types, constraints, enums (order-free), defaults, required."""
    props = {
        name: {k: sorted(v) if k == "enum" else v for k, v in prop.items() if k not in ("title", "description")}
        for name, prop in schema["properties"].items()
    }
    return props, set(schema.get("required", []))


@pytest.mark.parametrize("path,name", TOOL_FOR_PATH.items())
def test_tool_limits_match_request_model(client, tools, path, name):
    # The limits (port range, days, enum values, defaults) are written in both the tool
    # signature and the request model; this fails as soon as the two drift apart.
    spec = client.get("/openapi.json", auth=AUTH).json()
    ref = spec["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"]["$ref"]
    model_schema = spec["components"]["schemas"][ref.rsplit("/", 1)[-1]]
    assert _limits(tools[name]["inputSchema"]) == _limits(model_schema)
