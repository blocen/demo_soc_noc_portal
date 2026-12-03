"""MCP (Model Context Protocol) server at /mcp: auth, tool list, and every Swagger example via its tool."""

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
    # Context manager runs the lifespan, which starts the MCP session manager (once per process).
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
