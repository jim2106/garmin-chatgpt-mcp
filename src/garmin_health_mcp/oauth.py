"""Single-owner OAuth provider. Authorization credentials are separate from Garmin."""
from __future__ import annotations

import hashlib
import html
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from urllib.parse import urlparse

from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizationParams,
    AuthorizeError, RefreshToken, RegistrationError, TokenError, construct_redirect_uri)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

PUBLIC_ORIGIN = os.environ.get("GARMIN_PUBLIC_ORIGIN", "https://garmin.example.com").rstrip("/")
_origin = urlparse(PUBLIC_ORIGIN)
if (_origin.scheme != "https" or not _origin.hostname or _origin.username or _origin.password
        or _origin.path or _origin.query or _origin.fragment or _origin.port not in (None, 443)):
    raise ValueError("GARMIN_PUBLIC_ORIGIN must be an HTTPS origin without a path.")
ISSUER = PUBLIC_ORIGIN + "/garmin"
RESOURCE = ISSUER + "/mcp"
SCOPE = "health:read"
CONSENT_TTL_SECONDS = 3600
COOKIE = "__Secure-garmin-consent"
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
           "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(password: str, salt: str) -> str:
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()


class OwnerOAuth:
    def __init__(self, directory: Path, *, connection_only=False):
        self.directory = directory
        self.connection_only = connection_only
        self.database = directory / "oauth.sqlite3"
        if os.name != "nt":
            for path in (directory, directory / "owner.json"):
                info = path.stat()
                if path.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise RuntimeError("OAuth configuration requires an owner-only directory and files.")
        owner = json.loads((directory / "owner.json").read_text())
        self.salt, self.owner_hash = owner["salt"], owner["password_hash"]
        with self.db() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS grants (hash TEXT PRIMARY KEY, kind TEXT NOT NULL,
                    payload TEXT NOT NULL, expires REAL NOT NULL, family TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS pending (id TEXT PRIMARY KEY, client TEXT NOT NULL,
                    params TEXT NOT NULL, csrf TEXT, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts (bucket TEXT, at REAL);
            ''')

    @contextmanager
    def db(self):
        c = sqlite3.connect(self.database, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            with c:
                yield c
        finally:
            c.close()

    def throttle(self, bucket: str, limit: int, seconds: int):
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("DELETE FROM attempts WHERE at < ?", (time.time() - 3600,))
            count = c.execute("SELECT count(*) FROM attempts WHERE bucket=? AND at>?", (bucket, time.time()-seconds)).fetchone()[0]
            if count >= limit:
                return False
            c.execute("INSERT INTO attempts VALUES (?,?)", (bucket, time.time()))
            return True

    async def get_client(self, client_id):
        if not self.connection_allowed(client_id):
            return None
        with self.db() as c:
            row = c.execute("SELECT payload FROM clients WHERE id=?", (client_id,)).fetchone()
        return OAuthClientInformationFull.model_validate_json(row[0]) if row else None

    async def register_client(self, client_info):
        if self.connection_only:
            raise RegistrationError("invalid_client_metadata", "New connections are disabled.")
        if not self.throttle("register", 30, 3600):
            raise RegistrationError("invalid_client_metadata", "Registration rate limited.")
        redirects = client_info.redirect_uris or []
        if not 1 <= len(redirects) <= 5:
            raise RegistrationError("invalid_redirect_uri")
        for uri in redirects:
            p = urlparse(str(uri))
            # Native clients receive authorization codes on a temporary loopback
            # listener (RFC 8252). Never allow HTTP on a LAN/public host or DNS name.
            secure_web = p.scheme == "https" and p.port in (None, 443)
            native_loopback = (p.scheme == "http" and p.hostname in ("127.0.0.1", "::1")
                               and p.port is not None and 1 <= p.port <= 65535)
            if (not p.hostname or p.username or p.password or p.fragment
                    or not (secure_web or native_loopback)):
                raise RegistrationError("invalid_redirect_uri")
        with self.db() as c:
            if c.execute("SELECT count(*) FROM clients").fetchone()[0] >= 500:
                raise RegistrationError("invalid_client_metadata", "Registration capacity reached.")
            c.execute("INSERT INTO clients VALUES (?,?)", (client_info.client_id, client_info.model_dump_json()))

    async def authorize(self, client, params: AuthorizationParams):
        if self.connection_only:
            raise AuthorizeError("unauthorized_client", "Only the existing account connection may continue.")
        if params.resource not in (None, RESOURCE):
            raise AuthorizeError("invalid_request", "Incorrect resource.")
        if set(params.scopes or []) != {SCOPE}:
            raise AuthorizeError("invalid_scope")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge):
            raise AuthorizeError("invalid_request", "PKCE S256 required.")
        if str(params.redirect_uri) not in [str(x) for x in client.redirect_uris or []]:
            raise AuthorizeError("invalid_request", "Redirect not registered.")
        if not self.throttle("authorize", 100, 3600):
            raise AuthorizeError("temporarily_unavailable")
        pending = secrets.token_urlsafe(32)
        params = params.model_copy(update={"resource": RESOURCE})
        with self.db() as c:
            if self.trusted_cloud_client(client, params):
                code = self.issue_code(c, client.client_id, params)
                return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)
            c.execute("DELETE FROM pending WHERE expires < ?", (time.time(),))
            c.execute("INSERT INTO pending VALUES (?,?,?,?,?)", (pending, client.client_id, params.model_dump_json(), None, time.time()+CONSENT_TTL_SECONDS))
        return ISSUER + "/consent?request=" + pending

    def connection_pin(self):
        path = self.directory / "trusted-cloud.json"
        try:
            info = path.stat()
            if path.is_symlink() or (os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077)):
                return {}
            pin = json.loads(path.read_text())
        except (OSError, ValueError):
            return {}
        return pin if isinstance(pin, dict) else {}

    def connection_allowed(self, client_id, family=None):
        if not self.connection_only:
            return True
        pin = self.connection_pin()
        return bool(pin.get("mode") == "existing_connection_only"
            and isinstance(pin.get("grant_family"), str) and pin["grant_family"]
            and pin.get("client_sha256") == digest(client_id)
            and (family is None or secrets.compare_digest(pin["grant_family"], family)))

    def trusted_cloud_client(self, client, params):
        """Owner-managed pin, never client-supplied names or public client IDs alone."""
        pin = self.connection_pin()
        return bool(client.client_secret
            and client.token_endpoint_auth_method in ("client_secret_post", "client_secret_basic")
            and (not client.client_secret_expires_at or client.client_secret_expires_at > time.time())
            and pin.get("client_sha256") == digest(client.client_id)
            and pin.get("redirect_uri") == str(params.redirect_uri)
            and str(params.redirect_uri).startswith("https://chatgpt.com/")
            and params.scopes == [SCOPE] and params.resource == RESOURCE)

    def issue_code(self, c, client_id, params):
        code = secrets.token_urlsafe(32)
        value = AuthorizationCode(code="", client_id=client_id, scopes=[SCOPE],
            expires_at=time.time()+180, code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri, redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=RESOURCE, subject="owner")
        c.execute("INSERT INTO grants VALUES (?,?,?,?,?)", (digest(code), "code", value.model_dump_json(), value.expires_at, secrets.token_hex(16)))
        return code

    async def consent_get(self, request: Request):
        if self.connection_only:
            return JSONResponse({"error": "connection_locked"}, 403, headers=HEADERS)
        request_id = request.query_params.get("request", "")
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM pending WHERE id=? AND expires>?", (request_id, time.time())).fetchone()
            if not row:
                return JSONResponse({"error": "authorization_expired", "message": "授权页面已过期，请重新发起连接并使用新页面。"}, 400, headers=HEADERS)
            cookie_name = COOKIE + "-" + request_id
            csrf = request.cookies.get(cookie_name, "")
            # Isolate separate authorization requests; reloading a pending form in
            # the same browser must not invalidate the original tab's form.
            if not csrf or digest(csrf) != row["csrf"]:
                csrf = secrets.token_urlsafe(32)
                c.execute("UPDATE pending SET csrf=? WHERE id=?", (digest(csrf), request_id))
        client = await self.get_client(row["client"])
        redirect_host = urlparse(str(AuthorizationParams.model_validate_json(row["params"]).redirect_uri)).hostname
        name = html.escape(client.client_name or "MCP 客户端")
        body = f'''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>连接我的 Garmin 健康数据</title><style>body{{font:17px/1.8 system-ui;max-width:560px;margin:8vh auto;padding:24px;background:#f6f8fa;color:#162b3b}}input,button{{font:inherit;padding:12px;box-sizing:border-box}}input[type=password]{{display:block;width:100%;margin:12px 0}}button{{background:#164c72;color:white;border:0;border-radius:8px}}small{{color:#506372}}</style></head><body><h1>连接我的 Garmin 健康数据</h1><p>授权 <strong>{name}</strong> 读取你的睡眠、心率、HRV、压力、Body Battery 和运动记录。</p><p>仅可读取，不可修改或删除健康数据。</p><form method="post" action="/garmin/consent"><input type="hidden" name="request" value="{html.escape(request_id,quote=True)}"><input type="hidden" name="csrf" value="{csrf}"><label>私有连接密码<input type="password" name="password" autocomplete="current-password" maxlength="256" required></label><label><input type="checkbox" name="consent" value="yes" required>我同意把上述只读数据提供给此客户端。</label><p><button type="submit">授权连接</button></p></form><small>本次绑定页面有效期为 60 分钟；连接密码不会随页面过期。无需输入 Garmin 密码或 API Key。授权后返回 {html.escape(redirect_host or '')}。</small></body></html>'''
        # A native HTML POST under no-referrer sends Origin: null in browsers.
        # Keep the same-origin form's Origin; redirects/errors still hide referrers.
        response = HTMLResponse(body, headers={**HEADERS, "Referrer-Policy": "same-origin"})
        response.set_cookie(cookie_name, csrf, max_age=max(1, int(row["expires"]-time.time())), secure=True, httponly=True, samesite="lax", path="/garmin")
        return response

    async def consent_post(self, request: Request):
        if self.connection_only:
            return JSONResponse({"error": "connection_locked"}, 403, headers=HEADERS)
        if request.headers.get("origin") != PUBLIC_ORIGIN:
            return JSONResponse({"error": "invalid_origin"}, 403, headers=HEADERS)
        form = await request.form()
        request_id = str(form.get("request", ""))
        with self.db() as c:
            pending = c.execute("SELECT csrf FROM pending WHERE id=? AND expires>?", (request_id, time.time())).fetchone()
        if not pending:
            return JSONResponse({"error": "authorization_expired", "message": "授权页面已过期，请重新发起连接并使用新页面。"}, 400, headers=HEADERS)
        if form.get("consent") != "yes":
            return JSONResponse({"error": "consent_required", "message": "请勾选只读授权同意项后提交。"}, 403, headers=HEADERS)
        cookie_name = COOKIE + "-" + request_id
        csrf, cookie = str(form.get("csrf", "")), request.cookies.get(cookie_name, "")
        if not csrf or not cookie or not secrets.compare_digest(csrf, cookie) or digest(csrf) != pending["csrf"]:
            return JSONResponse({"error": "consent_session_invalid", "message": "此页面的授权会话已失效。请在同一浏览器重新打开新授权链接，并允许此站点保存会话 Cookie。"}, 403, headers=HEADERS)
        if not self.throttle("login", 10, 300):
            return JSONResponse({"error": "try_again_later"}, 429, headers=HEADERS)
        password = str(form.get("password", ""))
        if not 16 <= len(password) <= 256 or not secrets.compare_digest(password_hash(password, self.salt), self.owner_hash):
            return JSONResponse({"error": "invalid_credentials"}, 403, headers=HEADERS)
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM pending WHERE id=? AND expires>?", (str(form.get("request", "")), time.time())).fetchone()
            if not row or row["csrf"] != digest(csrf):
                return JSONResponse({"error": "authorization_expired"}, 400, headers=HEADERS)
            c.execute("DELETE FROM pending WHERE id=?", (row["id"],))
            params = AuthorizationParams.model_validate_json(row["params"])
            code = self.issue_code(c, row["client"], params)
        response = RedirectResponse(construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state), status_code=302, headers=HEADERS)
        response.delete_cookie(cookie_name, path="/garmin", secure=True, httponly=True, samesite="lax")
        return response

    def _load(self, value, kind, model):
        if not value or len(value) > 256:
            return None
        with self.db() as c:
            row = c.execute("SELECT * FROM grants WHERE hash=? AND kind=? AND expires>?", (digest(value), kind, time.time())).fetchone()
        if not row:
            return None
        obj = model.model_validate_json(row["payload"])
        if not self.connection_allowed(obj.client_id, row["family"]):
            return None
        return obj.model_copy(update={"code" if kind == "code" else "token": value})

    async def load_authorization_code(self, client, authorization_code):
        value = self._load(authorization_code, "code", AuthorizationCode)
        return value if value and value.client_id == client.client_id else None

    async def load_refresh_token(self, client, refresh_token):
        value = self._load(refresh_token, "refresh", RefreshToken)
        return value if value and value.client_id == client.client_id else None

    async def load_access_token(self, token):
        value = self._load(token, "access", AccessToken)
        if value and value.subject == "owner" and value.resource == RESOURCE and value.scopes == [SCOPE]:
            return value
        return None

    def _exchange(self, raw, kind, client):
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM grants WHERE hash=? AND kind=? AND expires>?", (digest(raw), kind, time.time())).fetchone()
            if not row or json.loads(row["payload"])["client_id"] != client.client_id:
                raise TokenError("invalid_grant")
            family = row["family"]
            if not self.connection_allowed(client.client_id, family):
                raise TokenError("invalid_grant")
            c.execute("DELETE FROM grants WHERE family=?", (family,))
            access, refresh = secrets.token_urlsafe(40), secrets.token_urlsafe(48)
            now = int(time.time())
            for secret, token_kind, expires, model in [(access, "access", now+3600, AccessToken), (refresh, "refresh", now+86400*90, RefreshToken)]:
                obj = model(token="", client_id=client.client_id, scopes=[SCOPE], expires_at=expires, resource=RESOURCE, subject="owner")
                c.execute("INSERT INTO grants VALUES (?,?,?,?,?)", (digest(secret), token_kind, obj.model_dump_json(), expires, family))
            c.execute("DELETE FROM grants WHERE expires < ?", (now,))
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=3600, refresh_token=refresh, scope=SCOPE)

    async def exchange_authorization_code(self, client, authorization_code):
        return self._exchange(authorization_code.code, "code", client)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        if set(scopes) != {SCOPE}:
            raise TokenError("invalid_scope")
        return self._exchange(refresh_token.token, "refresh", client)

    async def revoke_token(self, token):
        with self.db() as c:
            c.execute("DELETE FROM grants WHERE family IN (SELECT family FROM grants WHERE hash=?)", (digest(token.token),))
