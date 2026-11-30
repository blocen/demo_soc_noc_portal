"""Smoke tests: the app starts, auth covers every path, and every endpoint answers.

Status codes only; response content is not checked.
"""

import pytest
from fastapi.testclient import TestClient

import main

AUTH = (main.PORTAL_USER, main.PORTAL_PASSWORD)
PROTECTED_PATHS = ["/", "/docs", "/openapi.json", "/static/index.html", "/static/style.css"]

client = TestClient(main.app)


def _post_endpoints():
    spec = client.get("/openapi.json", auth=AUTH).json()
    return [path for path, ops in spec["paths"].items() if "post" in ops]


def _examples():
    spec = client.get("/openapi.json", auth=AUTH).json()
    for path, ops in spec["paths"].items():
        if "post" not in ops:
            continue
        content = ops["post"].get("requestBody", {}).get("content", {})
        for name, ex in content.get("application/json", {}).get("examples", {}).items():
            yield pytest.param(path, ex["value"], id=f"{path}:{name}")


@pytest.mark.parametrize("path", PROTECTED_PATHS)
def test_no_credentials_is_rejected(path):
    r = client.get(path)
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Basic")


@pytest.mark.parametrize("path", PROTECTED_PATHS)
def test_wrong_password_is_rejected(path):
    assert client.get(path, auth=(main.PORTAL_USER, "wrong")).status_code == 401


@pytest.mark.parametrize("header", ["Basic !!!notbase64", "Bearer abc", "Basic "])
def test_malformed_auth_header_is_rejected(header):
    assert client.get("/", headers={"Authorization": header}).status_code == 401


@pytest.mark.parametrize("path", PROTECTED_PATHS)
def test_valid_credentials_are_accepted(path):
    assert client.get(path, auth=AUTH).status_code == 200


def test_api_requires_auth():
    for path in _post_endpoints():
        assert client.post(path, json={}).status_code == 401, path


def test_every_post_endpoint_has_examples():
    paths = _post_endpoints()
    assert paths, "no POST endpoints found"
    with_examples = {p.values[0] for p in _examples()}
    assert set(paths) == with_examples


@pytest.mark.parametrize("path", _post_endpoints())
def test_empty_body_does_not_crash(path):
    # 422 = validation error (required fields missing); 200 = all fields optional.
    assert client.post(path, json={}, auth=AUTH).status_code in (200, 422)


@pytest.mark.parametrize("path,body", list(_examples()))
def test_swagger_example_succeeds(path, body):
    assert client.post(path, json=body, auth=AUTH).status_code == 200
