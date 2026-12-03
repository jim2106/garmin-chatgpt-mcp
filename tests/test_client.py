import base64
from concurrent.futures import ThreadPoolExecutor
import json

import httpx
import pytest

from garmin_health_mcp.client import BASE_URL, TOKEN_PATH, GarminClient, GarminError
from garmin_health_mcp.secrets import SecretError

NOW = 1800000000.0
SECRET = "test-only-private-key-do-not-leak"


def token(exp=NOW + 86400):
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return "header." + payload + ".signature"


def client_with(handler, clock=lambda: NOW, key_loader=lambda: SECRET):
    return GarminClient(key_loader, transport=httpx.MockTransport(handler), clock=clock)


def test_exchange_accept_and_reuse():
    calls = []
    def handle(request):
        calls.append(request)
        assert str(request.url).startswith(BASE_URL)
        if request.method == "POST":
            assert request.url.path == TOKEN_PATH
            assert request.headers["Authorization"] == "ApiKey " + SECRET
            assert request.headers["Accept"] == "*/*"  # Garmin returns a plain token, not JSON.
            return httpx.Response(200, text=token())
        assert request.headers["Authorization"] == "Bearer " + token()
        return httpx.Response(200, json={"readings": [None, 0, 42]})
    api = client_with(handle)
    assert api.read("hrv", day="2026-12-02")["data"] == {"readings": [None, 0, 42]}
    api.read("sleep", day="2026-12-02")
    assert [r.method for r in calls] == ["POST", "GET", "GET"]
    assert SECRET not in json.dumps(api.status())
    assert token() not in json.dumps(api.status())


def test_renew_before_expiry():
    now, tokens = [NOW], []
    def handle(request):
        if request.method == "POST":
            tokens.append(token(now[0] + 86400))
            return httpx.Response(200, text=tokens[-1])
        return httpx.Response(200, json={})
    api = client_with(handle, clock=lambda: now[0])
    api.read("hrv", day="2026-12-02")
    now[0] += 86400 - 59
    api.read("hrv", day="2026-12-02")
    assert len(tokens) == 2


@pytest.mark.parametrize("final_status", [200, 401])
def test_401_reissues_once(final_status):
    calls, gets = [], []
    def handle(request):
        calls.append(request.method)
        if request.method == "POST":
            return httpx.Response(200, text=token())
        gets.append(request)
        return httpx.Response(401 if len(gets) == 1 else final_status, json={"private": SECRET})
    api = client_with(handle)
    if final_status == 200:
        api.read("hrv", day="2026-12-02")
    else:
        with pytest.raises(GarminError) as exc:
            api.read("hrv", day="2026-12-02")
        assert SECRET not in str(exc.value)
    assert calls == ["POST", "GET", "POST", "GET"]


@pytest.mark.parametrize("status", [403, 404, 429, 500, 302])
def test_safe_failure_no_redirect_or_retry(status):
    calls = []
    def handle(request):
        calls.append(request)
        if request.method == "POST":
            return httpx.Response(200, text=token())
        return httpx.Response(status, text=SECRET, headers={"Location": "https://untrusted.invalid", "Retry-After": "120"})
    api = client_with(handle)
    with pytest.raises(GarminError) as exc:
        api.read("hrv", day="2026-12-02")
    assert len(calls) == 2
    assert SECRET not in str(exc.value)
    assert api.status()["last_error"]["http_status"] == status
    if status == 429:
        with pytest.raises(GarminError):
            api.read("hrv", day="2026-12-02")
        assert len(calls) == 2


@pytest.mark.parametrize("metric,args,path,params", [
    ("daily_summary", {"start": "2026-12-01", "end": "2026-12-02"}, "/usersummary-service/v2/dailysummaries", {"startDate": "2026-12-01", "endDate": "2026-12-02"}),
    ("sleep", {"day": "2026-12-02"}, "/sleep-service/sleep/dailySleep", {"date": "2026-12-02"}),
    ("heart_rate", {"day": "2026-12-02"}, "/wellness-service/wellness/dailyHeartRate", {"date": "2026-12-02"}),
    ("hrv", {"day": "2026-12-02"}, "/hrv-service/hrv/2026-12-02", {}),
    ("stress", {"start": "2026-12-01", "end": "2026-12-02"}, "/usersummary-service/stats/stress/daily/2026-12-01/2026-12-02", {}),
    ("body_battery", {"start": "2026-12-01", "end": "2026-12-02"}, "/wellness-service/wellness/bodyBattery/reports/daily", {"startDate": "2026-12-01", "endDate": "2026-12-02"}),
    ("activities", {"offset": 2, "limit": 5, "start": "2026-12-01", "end": "2026-12-02"}, "/activitylist-service/activities/search/activities", {"start": "2", "limit": "5", "startDate": "2026-12-01", "endDate": "2026-12-02"}),
])
def test_official_endpoint_contract(metric, args, path, params):
    def handle(request):
        if request.method == "POST":
            return httpx.Response(200, text=token())
        assert request.url.path == path
        assert dict(request.url.params) == params
        return httpx.Response(200, json=[])
    api = client_with(handle)
    assert api.read(metric, **args)["data"] == []


@pytest.mark.parametrize("metric,args", [
    ("recovery", {}), ("https://attacker.invalid", {}),
    ("hrv", {"day": "2026-02-30"}), ("hrv", {"day": "../settings"}),
    ("hrv", {"day": "20261202"}), ("hrv", {}),
    ("stress", {"start": "2026-12-02", "end": "2026-12-01"}),
    ("stress", {"start": "2026-10-01", "end": "2026-12-01"}),
    ("activities", {"offset": -1}), ("activities", {"limit": 101}),
    ("activities", {"start": "2026-12-01"}),
])
def test_invalid_arguments_do_not_access_network_or_secrets(metric, args):
    def unexpected(*args):
        pytest.fail("No secret or network access expected")
    api = client_with(unexpected, key_loader=unexpected)
    with pytest.raises(GarminError):
        api.read(metric, **args)


@pytest.mark.parametrize("bad", ["secret upstream body", "x.e30.z", token(NOW - 1), token(float("nan"))])
def test_invalid_token_is_not_exposed(bad):
    api = client_with(lambda request: httpx.Response(200, text=bad))
    with pytest.raises(GarminError) as exc:
        api.read("hrv", day="2026-12-02")
    assert exc.value.code == "invalid_token_response"
    assert bad not in str(exc.value)


def test_network_error_sanitized():
    def handle(request):
        raise httpx.ConnectError("Sensitive: " + SECRET, request=request)
    api = client_with(handle)
    with pytest.raises(GarminError) as exc:
        api.read("hrv", day="2026-12-02")
    assert exc.value.code == "network_error"
    assert SECRET not in str(exc.value)


def test_missing_key_sanitized():
    def loader():
        raise SecretError(SECRET)
    api = client_with(lambda request: pytest.fail("No network"), key_loader=loader)
    with pytest.raises(GarminError) as exc:
        api.read("hrv", day="2026-12-02")
    assert exc.value.code == "missing_secret"
    assert SECRET not in str(exc.value)


def test_concurrent_requests_share_token():
    calls = []
    def handle(request):
        calls.append(request.method)
        return httpx.Response(200, text=token()) if request.method == "POST" else httpx.Response(200, json={})
    api = client_with(handle)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: api.read("hrv", day="2026-12-02"), range(4)))
    assert len(results) == 4
    assert calls.count("POST") == 1


def test_empty_and_invalid_json():
    def handle(request):
        return httpx.Response(200, text=token()) if request.method == "POST" else httpx.Response(204)
    assert client_with(handle).read("hrv", day="2026-12-02")["data"] is None
    def invalid(request):
        return httpx.Response(200, text=token()) if request.method == "POST" else httpx.Response(200, text=SECRET)
    with pytest.raises(GarminError) as exc:
        client_with(invalid).read("hrv", day="2026-12-02")
    assert exc.value.code == "invalid_json"
    assert SECRET not in str(exc.value)
