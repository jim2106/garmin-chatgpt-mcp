import base64
import hashlib
import json
import re
import sys
import sqlite3
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from starlette.testclient import TestClient

from garmin_health_mcp.client import GarminClient
from garmin_health_mcp.oauth import ISSUER, RESOURCE, SCOPE, password_hash
from garmin_health_mcp.remote import build_app

PASSWORD = "test-only-owner-password-very-long"
CALLBACK = "https://chatgpt.com/connector_platform/oauth/callback"
VERIFIER = "z" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


@pytest.fixture
def remote(tmp_path):
    salt = "aa" * 16
    (tmp_path / "owner.json").write_text(json.dumps({"salt": salt, "password_hash": password_hash(PASSWORD, salt)}))
    tmp_path.chmod(0o700)
    (tmp_path / "owner.json").chmod(0o400)
    def never(request):
        pytest.fail("OAuth and sync_status must not access Garmin")
    api = GarminClient(lambda: pytest.fail("No key access"), transport=httpx.MockTransport(never))
    with TestClient(build_app(tmp_path, api, connection_only=False), base_url="https://garmin.example.com", follow_redirects=False) as client:
        yield client, tmp_path


def register(client):
    response = client.post("/garmin/register", json={"redirect_uris": [CALLBACK],
        "client_name": "Test client", "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": SCOPE})
    assert response.status_code == 201, response.text
    return response.json()["client_id"]


def start(client, client_id, **overrides):
    params = {"client_id": client_id, "redirect_uri": CALLBACK, "response_type": "code", "scope": SCOPE,
              "state": "test-state", "code_challenge": CHALLENGE, "code_challenge_method": "S256", "resource": RESOURCE}
    params.update(overrides)
    response = client.get("/garmin/authorize", params=params)
    assert response.status_code == 302, response.text
    return response.headers["location"]


def consent(client, location, **overrides):
    page = client.get(location)
    assert page.status_code == 200
    assert page.headers.get_list("referrer-policy") == ["same-origin"]
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    request_id = parse_qs(urlparse(location).query)["request"][0]
    data = {"request": request_id, "csrf": csrf, "password": PASSWORD, "consent": "yes"}
    data.update(overrides)
    return client.post("/garmin/consent", data=data, headers={"Origin": "https://garmin.example.com"})


def token_form(client_id, code):
    return {"grant_type": "authorization_code", "client_id": client_id, "code": code,
            "redirect_uri": CALLBACK, "code_verifier": VERIFIER, "resource": RESOURCE}


def obtain(client):
    client_id = register(client)
    result = consent(client, start(client, client_id))
    assert result.status_code == 302
    query = parse_qs(urlparse(result.headers["location"]).query)
    assert query["state"] == ["test-state"]
    form = token_form(client_id, query["code"][0])
    response = client.post("/garmin/token", data=form)
    assert response.status_code == 200, response.text
    return client_id, response.json(), form


def test_metadata_and_unauthorized(remote):
    client, _ = remote
    metadata = client.get("/.well-known/oauth-authorization-server/garmin").json()
    assert metadata["issuer"] == ISSUER
    assert metadata["authorization_endpoint"] == ISSUER + "/authorize"
    assert metadata["scopes_supported"] == [SCOPE]
    protected = client.get("/.well-known/oauth-protected-resource/garmin/mcp").json()
    assert protected["resource"] == RESOURCE
    response = client.post("/garmin/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert response.status_code == 401
    assert "oauth-protected-resource/garmin/mcp" in response.headers["www-authenticate"]


def test_full_pkce_rotation_and_revoke(remote):
    client, private = remote
    client_id, tokens, code_form = obtain(client)
    headers = {"Authorization": "Bearer " + tokens["access_token"], "Accept": "application/json, text/event-stream"}
    response = client.post("/garmin/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1,
        "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
    assert response.status_code == 200, response.text
    assert "Garmin" in response.text
    assert client.post("/garmin/token", data=code_form).status_code == 400
    refresh_form = {"grant_type": "refresh_token", "client_id": client_id,
                    "refresh_token": tokens["refresh_token"], "resource": RESOURCE}
    rotated = client.post("/garmin/token", data=refresh_form)
    assert rotated.status_code == 200, rotated.text
    assert client.post("/garmin/token", data=refresh_form).status_code == 400
    assert client.post("/garmin/mcp", headers=headers, json={}).status_code == 401
    new_tokens = rotated.json()
    result = client.post("/garmin/revoke", data={"client_id": client_id, "token": new_tokens["refresh_token"]})
    assert result.status_code == 200, result.text
    headers["Authorization"] = "Bearer " + new_tokens["access_token"]
    assert client.post("/garmin/mcp", headers=headers, json={}).status_code == 401
    database_bytes = (private / "oauth.sqlite3").read_bytes()
    for secret in [PASSWORD, tokens["access_token"], tokens["refresh_token"], code_form["code"]]:
        assert secret.encode() not in database_bytes


@pytest.mark.parametrize("override", [{"password": "wrong-long-password"}, {"csrf": "wrong-csrf"}, {"consent": "no"}])
def test_login_denials(remote, override):
    client, _ = remote
    result = consent(client, start(client, register(client)), **override)
    assert result.status_code == 403


@pytest.mark.parametrize("origin", [None, "null", "https://attacker.invalid", "http://garmin.example.com"])
def test_invalid_origins_still_rejected(remote, origin):
    client, _ = remote
    page = client.get(start(client, register(client)))
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    request_id = re.search(r'name="request" value="([^"]+)"', page.text)[1]
    headers = {} if origin is None else {"Origin": origin}
    response = client.post("/garmin/consent", data={"csrf": csrf, "request": request_id,
        "password": PASSWORD, "consent": "yes"}, headers=headers)
    assert response.status_code == 403
    assert response.json()["error"] == "invalid_origin"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_wrong_pkce_redirect_resource_and_cross_client(remote):
    client, _ = remote
    first, second = register(client), register(client)
    result = consent(client, start(client, first))
    code = parse_qs(urlparse(result.headers["location"]).query)["code"][0]
    form = token_form(first, code)
    for changes in [{"code_verifier": "x"*64}, {"redirect_uri": "https://attacker.invalid/cb"},
                    {"resource": "https://attacker.invalid/mcp"}, {"client_id": second}]:
        assert client.post("/garmin/token", data={**form, **changes}).status_code == 400
    assert client.post("/garmin/token", data=form).status_code == 200


def test_reject_unsafe_registration_and_scope(remote):
    client, _ = remote
    response = client.post("/garmin/register", json={"redirect_uris": ["http://attacker.invalid/cb"],
        "grant_types": ["authorization_code", "refresh_token"], "scope": SCOPE})
    assert response.status_code == 400
    response = client.get("/garmin/authorize", params={"client_id": register(client),
        "redirect_uri": CALLBACK, "response_type": "code", "scope": "health:write",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256"})
    assert response.status_code in (302, 400)
    assert "invalid_scope" in response.text or "invalid_scope" in response.headers.get("location", "")


@pytest.mark.parametrize("callback", ["http://127.0.0.1:56321/callback/desktop", "http://[::1]:56322/callback"])
def test_native_loopback_full_flow_and_exact_callback(remote, monkeypatch, callback):
    monkeypatch.setattr(sys.modules[__name__], "CALLBACK", callback)
    client, _ = remote
    client_id = register(client)
    result = consent(client, start(client, client_id))
    code = parse_qs(urlparse(result.headers["location"]).query)["code"][0]
    form = token_form(client_id, code)
    assert client.post("/garmin/token", data={**form, "redirect_uri": callback + "/other"}).status_code == 400
    assert client.post("/garmin/token", data={**form, "redirect_uri": callback.replace("5632", "5732")}).status_code == 400
    assert client.post("/garmin/token", data=form).status_code == 200


@pytest.mark.parametrize("callback", ["http://localhost:56321/callback", "http://192.0.2.10:56321/callback",
    "http://127.0.0.1.attacker.invalid:56321/callback", "http://127.0.0.1/callback",
    "http://127.0.0.1:0/callback", "http://user@127.0.0.1:56321/callback", "http://127.0.0.1:56321/callback#fragment"])
def test_reject_non_literal_loopback_and_unsafe_callbacks(remote, callback):
    client, _ = remote
    response = client.post("/garmin/register", json={"redirect_uris": [callback],
        "grant_types": ["authorization_code", "refresh_token"], "scope": SCOPE})
    assert response.status_code == 400


def browser_form(client, location):
    page = client.get(location)
    assert page.status_code == 200
    return {"request": re.search(r'name="request" value="([^"]+)"', page.text)[1],
            "csrf": re.search(r'name="csrf" value="([^"]+)"', page.text)[1],
            "password": PASSWORD, "consent": "yes"}


def post_browser_form(client, form):
    return client.post("/garmin/consent", data=form, headers={"Origin": "https://garmin.example.com"})


def test_parallel_authorizations_and_same_browser_reload(remote):
    client, _ = remote
    first_location = start(client, register(client))
    first = browser_form(client, first_location)
    second = browser_form(client, start(client, register(client)))
    assert browser_form(client, first_location)["csrf"] == first["csrf"]
    assert post_browser_form(client, first).status_code == 302
    assert post_browser_form(client, second).status_code == 302
    assert post_browser_form(client, first).json()["error"] == "authorization_expired"


def test_expired_form_reports_expiry_before_cookie_failure(remote):
    client, private = remote
    form = browser_form(client, start(client, register(client)))
    with sqlite3.connect(private / "oauth.sqlite3") as c:
        c.execute("UPDATE pending SET expires=0 WHERE id=?", (form["request"],))
    client.cookies.clear()
    response = post_browser_form(client, form)
    assert response.status_code == 400
    assert response.json()["error"] == "authorization_expired"


def test_missing_cookie_or_consent_still_denied(remote):
    client, _ = remote
    form = browser_form(client, start(client, register(client)))
    assert post_browser_form(client, {**form, "consent": "no"}).json()["error"] == "consent_required"
    client.cookies.clear()
    response = post_browser_form(client, form)
    assert response.status_code == 403
    assert response.json()["error"] == "consent_session_invalid"


def test_owner_can_complete_binding_after_thirty_minutes(remote):
    client, private = remote
    location = start(client, register(client))
    form = browser_form(client, location)
    with sqlite3.connect(private / "oauth.sqlite3") as c:
        c.execute("UPDATE pending SET expires=expires-1800 WHERE id=?", (form["request"],))
    assert browser_form(client, location)["csrf"] == form["csrf"]
    assert post_browser_form(client, form).status_code == 302


def pin_cloud(private, metadata, **overrides):
    pin = {"client_sha256": hashlib.sha256(metadata["client_id"].encode()).hexdigest(), "redirect_uri": CALLBACK}
    pin.update(overrides)
    path = private / "trusted-cloud.json"
    path.write_text(json.dumps(pin))
    path.chmod(0o400)


def confidential_client(client):
    result = client.post("/garmin/register", json={"redirect_uris": [CALLBACK],
        "client_name": "ChatGPT", "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": SCOPE})
    assert result.status_code == 201
    assert result.json()["client_secret"]
    return result.json()


def test_pinned_cloud_skips_password_but_requires_secret_and_pkce(remote):
    client, private = remote
    metadata = confidential_client(client)
    pin_cloud(private, metadata)
    redirect = start(client, metadata["client_id"])
    assert redirect.startswith(CALLBACK + "?")
    code = parse_qs(urlparse(redirect).query)["code"][0]
    form = token_form(metadata["client_id"], code)
    for credentials in ({}, {"client_secret": "wrong-secret"}):
        assert client.post("/garmin/token", data={**form, **credentials}).status_code in (400, 401)
    form["client_secret"] = metadata["client_secret"]
    assert client.post("/garmin/token", data={**form, "code_verifier": "x"*64}).status_code == 400
    tokens = client.post("/garmin/token", data=form)
    assert tokens.status_code == 200
    assert tokens.json()["refresh_token"]
    assert client.post("/garmin/token", data=form).status_code == 400
    # Same display name does not inherit trust.
    other = confidential_client(client)
    assert "/consent?request=" in start(client, other["client_id"])


@pytest.mark.parametrize("pin_override", [{"client_sha256": "wrong"}, {"redirect_uri": "https://chatgpt.com/another-callback"}])
def test_mismatched_cloud_pin_keeps_owner_login(remote, pin_override):
    client, private = remote
    metadata = confidential_client(client)
    pin_cloud(private, metadata, **pin_override)
    assert "/consent?request=" in start(client, metadata["client_id"])


def test_public_client_cannot_use_cloud_pin(remote):
    client, private = remote
    client_id = register(client)
    pin_cloud(private, {"client_id": client_id})
    assert "/consent?request=" in start(client, client_id)


def test_existing_connection_lock_rejects_every_new_connection_and_preserves_refresh(remote):
    bootstrap, private = remote
    metadata = confidential_client(bootstrap)
    def issue():
        result = consent(bootstrap, start(bootstrap, metadata["client_id"]))
        code = parse_qs(urlparse(result.headers["location"]).query)["code"][0]
        result = bootstrap.post("/garmin/token", data={**token_form(metadata["client_id"], code),
            "client_secret": metadata["client_secret"]})
        assert result.status_code == 200
        return result.json()
    kept, another_account = issue(), issue()
    outsider, outside_tokens, _ = obtain(bootstrap)
    with sqlite3.connect(private / "oauth.sqlite3") as c:
        family = c.execute("SELECT family FROM grants WHERE hash=?", (
            hashlib.sha256(kept["refresh_token"].encode()).hexdigest(),)).fetchone()[0]
    pin_cloud(private, metadata, mode="existing_connection_only", grant_family=family)
    api = GarminClient(lambda: pytest.fail("No health key needed"))
    with TestClient(build_app(private, api), base_url="https://garmin.example.com", follow_redirects=False) as locked:
        assert "registration_endpoint" not in locked.get("/.well-known/oauth-authorization-server/garmin").json()
        assert locked.post("/garmin/register", json={"redirect_uris": [CALLBACK]}).status_code == 404
        assert locked.get("/garmin/consent").status_code == 403
        assert locked.post("/garmin/consent", data={"password": PASSWORD, "consent": "yes"}).status_code == 403
        # Even the same client with its correct credentials cannot open a new account grant.
        redirect = start(locked, metadata["client_id"])
        assert parse_qs(urlparse(redirect).query)["error"] == ["unauthorized_client"]
        request = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}
        def access(token):
            return locked.post("/garmin/mcp", json=request, headers={"Authorization": "Bearer " + token,
                "Accept": "application/json, text/event-stream"})
        assert access(kept["access_token"]).status_code == 200
        for tokens in [another_account, outside_tokens]:
            assert access(tokens["access_token"]).status_code == 401
        def refresh(token):
            return locked.post("/garmin/token", data={"grant_type": "refresh_token", "client_id": metadata["client_id"],
                "client_secret": metadata["client_secret"], "refresh_token": token, "resource": RESOURCE})
        assert refresh(another_account["refresh_token"]).status_code == 400
        rotated = refresh(kept["refresh_token"])
        assert rotated.status_code == 200
        assert access(rotated.json()["access_token"]).status_code == 200
        assert access(kept["access_token"]).status_code == 401
        # Missing policy fails closed instead of restoring password/DCR access.
        (private / "trusted-cloud.json").chmod(0o600)
        (private / "trusted-cloud.json").write_text('{}')
        assert access(rotated.json()["access_token"]).status_code == 401
        assert refresh(rotated.json()["refresh_token"]).status_code in (400, 401)
