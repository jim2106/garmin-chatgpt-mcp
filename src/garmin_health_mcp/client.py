"""Allowlisted official endpoints, ephemeral tokens, sanitized failures."""
from __future__ import annotations

import base64
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
import json
import math
import re
import threading
import time
from collections.abc import Callable

import httpx

from .secrets import SecretError, load_key, load_metadata

BASE_URL = "https://personal.connectapi.garmin.com"
TOKEN_PATH = "/personalapitoken-service/personal-api/personal-api-key/token"
ENDPOINTS = {
    "daily_summary": "/usersummary-service/v2/dailysummaries",
    "sleep": "/sleep-service/sleep/dailySleep",
    "heart_rate": "/wellness-service/wellness/dailyHeartRate",
    "hrv": "/hrv-service/hrv/{date}",
    "stress": "/usersummary-service/stats/stress/daily/{start}/{end}",
    "body_battery": "/wellness-service/wellness/bodyBattery/reports/daily",
    "activities": "/activitylist-service/activities/search/activities",
}


class GarminError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None):
        super().__init__(message)
        self.code, self.status = code, status


def validate_date(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise GarminError("invalid_date", "Use a calendar date in YYYY-MM-DD format.")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise GarminError("invalid_date", "Calendar date does not exist.") from None
    return value


def validate_range(start: str, end: str) -> tuple[str, str]:
    validate_date(start)
    validate_date(end)
    days = (date.fromisoformat(end) - date.fromisoformat(start)).days
    if not 0 <= days < 31:
        raise GarminError("invalid_range", "Use an ordered date range of at most 31 days inclusive.")
    return start, end


def timestamp(value: float) -> str | None:
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if value else None


class GarminClient:
    def __init__(self, key_loader: Callable[[], str] = load_key, *,
                 transport: httpx.BaseTransport | None = None, clock: Callable[[], float] = time.time):
        self._key_loader, self._clock = key_loader, clock
        self._http = httpx.Client(transport=transport, timeout=25, follow_redirects=False,
                                 trust_env=False, headers={"Accept": "application/json"})
        self._lock = threading.RLock()
        self._token, self._expires = None, 0.0
        self._retry_after = 0.0
        self._last_attempt, self._last_success = None, None
        self._last_error = None
        self._checks: dict[str, dict] = {}

    def close(self):
        self._http.close()
        self._token = None

    def _send(self, method: str, path: str, **kwargs) -> httpx.Response:
        if self._clock() < self._retry_after:
            raise GarminError("rate_limited", "Garmin requested a cooldown; check sync_status.", 429)
        try:
            response = self._http.request(method, BASE_URL + path, **kwargs)
        except httpx.HTTPError:
            raise GarminError("network_error", "Garmin request failed; check connectivity and retry later.") from None
        if response.status_code == 429:
            raw = response.headers.get("Retry-After", "60")
            try:
                delay = float(raw)
                if not math.isfinite(delay):
                    raise ValueError
            except ValueError:
                try:
                    delay = parsedate_to_datetime(raw).timestamp() - self._clock()
                except (ValueError, TypeError, OverflowError):
                    delay = 60
            self._retry_after = self._clock() + max(1, delay)
        return response

    @staticmethod
    def _check(response: httpx.Response):
        status = response.status_code
        if 200 <= status < 300:
            return
        code, message = {
            401: ("unauthorized", "Garmin rejected authorization; securely update the key if expired or revoked."),
            403: ("forbidden", "Garmin denied this data endpoint; access is not confirmed."),
            404: ("not_found", "Garmin did not return this resource; endpoint or data availability is not confirmed."),
            429: ("rate_limited", "Garmin rate limit reached; check sync_status before retrying."),
        }.get(status, ("upstream_error", "Garmin returned an unexpected HTTP status."))
        # Never include upstream bodies, headers, URLs with queries or exception strings.
        raise GarminError(code, message, status)

    def _authorize(self):
        if self._token and self._clock() < self._expires - 60:
            return
        try:
            key = self._key_loader()
        except SecretError:
            raise GarminError("missing_secret", "Protected Garmin key is unavailable; run local secure setup.") from None
        response = self._send("POST", TOKEN_PATH, headers={"Authorization": "ApiKey " + key, "Accept": "*/*"})
        del key
        self._check(response)
        token = response.text.strip().strip('"')
        try:
            parts = token.split(".")
            if len(parts) != 3 or not all(re.fullmatch(r"[A-Za-z0-9_-]+", x) for x in parts):
                raise ValueError
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
            expires = float(payload["exp"])
            if not math.isfinite(expires) or expires <= self._clock() + 60:
                raise ValueError
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise GarminError("invalid_token_response", "Garmin token response has no usable expiry.") from None
        # exp is only a refresh scheduling hint; TLS authenticates Garmin. Never use JWT claims for client authorization.
        self._token, self._expires = token, min(expires, self._clock() + 86400)

    def read(self, metric: str, *, day: str | None = None, start: str | None = None,
             end: str | None = None, offset: int = 0, limit: int = 20) -> dict:
        if metric not in ENDPOINTS:
            raise GarminError("unsupported", "This metric has no enabled official endpoint in this service.")
        path, params = ENDPOINTS[metric], {}
        if metric in ("sleep", "heart_rate", "hrv"):
            day = validate_date(day)
            path = path.format(date=day)
            if metric != "hrv":
                params = {"date": day}
        elif metric != "activities":
            start, end = validate_range(start, end)
            path = path.format(start=start, end=end)
            if metric != "stress":
                params = {"startDate": start, "endDate": end}
        else:
            if type(offset) is not int or type(limit) is not int or offset < 0 or not 1 <= limit <= 100:
                raise GarminError("invalid_pagination", "Use offset >= 0 and limit between 1 and 100.")
            params = {"start": offset, "limit": limit}
            if start is not None or end is not None:
                start, end = validate_range(start, end)
                params.update(startDate=start, endDate=end)
        with self._lock:
            self._last_attempt = timestamp(self._clock())
            try:
                self._authorize()
                response = self._send("GET", path, params=params,
                                      headers={"Authorization": "Bearer " + self._token})
                if response.status_code == 401:
                    self._token, self._expires = None, 0.0
                    self._authorize()
                    response = self._send("GET", path, params=params,
                                          headers={"Authorization": "Bearer " + self._token})
                self._check(response)
                try:
                    data = response.json() if response.content else None
                except ValueError:
                    raise GarminError("invalid_json", "Garmin returned invalid JSON.") from None
                self._last_success, self._last_error = timestamp(self._clock()), None
                self._checks[metric] = {"http_status": response.status_code, "checked_at": self._last_success,
                                        "outcome": "request_succeeded"}
                # Preserve upstream data. Nulls/empty containers are not synthesized as zero readings.
                return {"source": "Garmin Connect Personal API", "metric": metric,
                        "retrieved_at": self._last_success, "requested": {"date": day, "start": start, "end": end},
                        "data": data}
            except GarminError as exc:
                self._last_error = {"code": exc.code, "http_status": exc.status}
                self._checks[metric] = {**self._last_error, "checked_at": timestamp(self._clock()), "outcome": "failed"}
                raise

    def status(self) -> dict:
        with self._lock:
            return {"service_version": "0.3.0", "mode": "read_only_on_demand", "persistent_health_cache": False,
                    "token_in_memory": self._token is not None,
                    "token_expires_at": timestamp(self._expires), "refresh_token_supported": False,
                    "token_renewal": "exchange Personal API Key when needed; retry a data 401 once",
                    "last_attempt_at": self._last_attempt, "last_successful_fetch_at": self._last_success,
                    "watch_sync_time": None, "watch_sync_note": "Fetch time does not establish watch-to-cloud synchronization.",
                    "last_error": self._last_error,
                    "retry_after": timestamp(self._retry_after) if self._retry_after > self._clock() else None,
                    "endpoint_checks": {k: dict(v) for k, v in self._checks.items()},
                    "supported_metrics": list(ENDPOINTS),
                    "unsupported_metrics": {"recovery": "No independent recovery-time endpoint verified in official Personal API docs."},
                    "key_metadata_user_supplied": load_metadata()}
