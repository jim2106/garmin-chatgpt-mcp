"""Authenticated remote deployment; bind loopback and expose only through HTTPS proxy."""
import os
from pathlib import Path

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
from starlette.routing import Route
import uvicorn

from .oauth import ISSUER, RESOURCE, SCOPE, PUBLIC_ORIGIN, OwnerOAuth
from urllib.parse import urlparse
from .server import create_server


class TokenResourceGuard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] in ("/garmin/token", "/garmin/revoke") and scope["method"] == "POST":
            from urllib.parse import parse_qs, urlencode
            chunks = []
            size = 0
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunks.append(message)
                size += len(message.get("body", b""))
                if size > 16384:
                    await JSONResponse({"error": "invalid_request"}, 413)(scope, receive, send)
                    return
                if not message.get("more_body"):
                    break
            try:
                form = parse_qs(b"".join(x.get("body", b"") for x in chunks).decode(), keep_blank_values=True)
            except UnicodeError:
                form = {"resource": ["invalid"]}
            if "resource" in form and form["resource"] != [RESOURCE]:
                await JSONResponse({"error": "invalid_target"}, 400, headers={"Cache-Control": "no-store"})(scope, receive, send)
                return
            if scope["path"] == "/garmin/revoke" and "client_secret" not in form:
                # SDK 1.30's revocation model requires this nullable field even for public clients.
                # ClientAuthenticator still validates registered authentication before revoking.
                form["client_secret"] = [""]
                body = urlencode(form, doseq=True).encode()
                chunks = [{"type": "http.request", "body": body, "more_body": False}]
                scope = dict(scope, headers=[(k, v) for k, v in scope.get("headers", []) if k.lower() != b"content-length"] + [(b"content-length", str(len(body)).encode())])
            async def replay():
                return chunks.pop(0) if chunks else await receive()
            await self.app(scope, replay, send)
            return
        await self.app(scope, receive, send)


def build_app(private: Path, client=None, *, connection_only=True):
    provider = OwnerOAuth(private, connection_only=connection_only)
    mcp = create_server(client, port=18764, streamable_http_path="/garmin/mcp", stateless_http=True,
        auth_server_provider=provider,
        auth=AuthSettings(issuer_url=ISSUER, resource_server_url=RESOURCE, validate_token_resource=True,
            required_scopes=[SCOPE], client_registration_options=ClientRegistrationOptions(enabled=not connection_only,
                valid_scopes=[SCOPE], default_scopes=[SCOPE]), revocation_options=RevocationOptions(enabled=True)),
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
            allowed_hosts=[urlparse(PUBLIC_ORIGIN).netloc, "127.0.0.1:18764", "localhost:18764"],
            allowed_origins=[PUBLIC_ORIGIN]))
    app = mcp.streamable_http_app()
    for route in app.routes:
        if route.path in ("/authorize", "/token", "/register", "/revoke"):
            route.path = "/garmin" + route.path
            # Starlette route matching is compiled at construction time.
            from starlette.routing import compile_path
            route.path_regex, route.path_format, route.param_convertors = compile_path(route.path)
        elif route.path == "/.well-known/oauth-authorization-server":
            route.path = "/.well-known/oauth-authorization-server/garmin"
            from starlette.routing import compile_path
            route.path_regex, route.path_format, route.param_convertors = compile_path(route.path)
    app.routes.extend([
        Route("/garmin/consent", provider.consent_get, methods=["GET"]),
        Route("/garmin/consent", provider.consent_post, methods=["POST"]),
        Route("/garmin/healthz", lambda request: JSONResponse({"service": "garmin-health-mcp", "version": "0.3.0", "status": "ready"}), methods=["GET"]),
    ])
    return TokenResourceGuard(app)


def main():
    os.umask(0o077)
    app = build_app(Path(os.environ.get("GARMIN_PRIVATE_DIR", "/var/lib/garmin-health-mcp")),
                    connection_only=os.environ.get("GARMIN_BOOTSTRAP") != "1")
    uvicorn.run(app, host="127.0.0.1", port=18764, access_log=False, log_level="warning",
                proxy_headers=False, limit_concurrency=32, timeout_keep_alive=10)


if __name__ == "__main__":
    main()
