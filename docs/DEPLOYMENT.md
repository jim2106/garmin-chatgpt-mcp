# Self-hosted ChatGPT connection

This repository provides source, not a shared health endpoint. Use your own Linux host, domain, TLS certificate and Garmin Personal API key. Do not publish your private volume or a deployment archive containing it.

## Build and initialize

The example uses a dedicated service UID 10001 and a host directory outside the repository. Commands assume Docker on Linux and an existing HTTPS reverse proxy.

```sh
docker build -f deploy/Dockerfile.remote -t garmin-chatgpt-mcp:0.3.0 .
sudo install -d -m 700 -o 10001 -g 10001 /var/lib/garmin-health-mcp
docker run --rm -it --user 10001:10001 \
  --mount type=bind,src=/var/lib/garmin-health-mcp,dst=/private \
  --entrypoint python garmin-chatgpt-mcp:0.3.0 \
  -m garmin_health_mcp.admin init
```

The initializer uses hidden terminal prompts. Do not pass the key in a command, environment variable, issue or chat. It stores a 0400 Garmin key file and a salted hash of the initial owner password. It validates format only; verify your own API access separately after setup.

## First connection

Replace the example origin with your HTTPS origin (no path). On Linux, host networking is used only to reach the service's fixed **loopback** listener. A proxy on the same host exposes the HTTPS route. Do not expose an unauthenticated stdio/local-http service.

```sh
docker run -d --name garmin-mcp --restart unless-stopped \
  --user 10001:10001 --read-only --cap-drop ALL \
  --security-opt no-new-privileges --network host \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --mount type=bind,src=/var/lib/garmin-health-mcp,dst=/private \
  -e GARMIN_PUBLIC_ORIGIN=https://garmin.example.com \
  -e GARMIN_BOOTSTRAP=1 \
  garmin-chatgpt-mcp:0.3.0
```

Include `deploy/nginx-garmin.conf` inside your existing TLS server block. Check your proxy configuration before reload. The example does not create certificates, DNS, SSH tunnels or firewall rules. Both discovery paths must be reachable. Preserve the app's response-specific Referrer-Policy and disable access logging for these routes. `GARMIN_PUBLIC_ORIGIN` must exactly match the externally visible HTTPS origin.

In ChatGPT, add a custom MCP server using `https://YOUR-HOST/garmin/mcp`, select OAuth, and complete the initial owner-password binding. Use the [current official product instructions](https://developers.openai.com/plugins/quickstart). Account or workspace availability may differ. A desktop plugin ZIP alone does not create this cloud connection.

## Lock to that existing account connection

After ChatGPT confirms the connection, run:

```sh
docker exec -it garmin-mcp python -m garmin_health_mcp.admin lock
docker stop garmin-mcp
docker rm garmin-mcp
```

Restart using the same `docker run` command **without `-e GARMIN_BOOTSTRAP=1`**. The private volume is preserved. Do this immediately after locking. The lock command requires exactly one active connection and a confidential ChatGPT client; it refuses ambiguous cases and removes other registered clients/grants. Do not share the initial password or leave initialization enabled.

In normal mode the service rejects all new registrations, authorization requests and password forms. Only the pinned client and existing authorization family can use access/refresh tokens. Renewal does not require another password prompt. If you delete the ChatGPT connection or lose its refresh credential, deliberate local re-provisioning is necessary; automatically reopening registration would defeat the lock.

The server cannot directly inspect a ChatGPT account ID; it binds the credentials established by that account. See [SECURITY.md](../SECURITY.md) for bearer-token and host-admin boundaries.

## Operations

- `/garmin/healthz` reports process readiness/version, not Garmin access or watch sync.
- `sync_status` makes no Garmin request. Actual data calls require your own valid key and supported data.
- For Linux key rotation, replace only `personal-api.key` using a hidden-input/local secret manager workflow, retaining service ownership and 0400 permissions; restart and verify. Never use an inline shell argument for the key.
- Back up the private volume only into owner-only encrypted storage. It includes OAuth client secrets; it is not a shareable source archive.
- Access tokens last one hour; refresh tokens expire after 90 days of non-renewal and rotate on use. Garmin's separate access token remains memory-only.
- Do not log request headers, OAuth callback queries or health responses. The sample app disables Uvicorn access logging.

## Plugin source template

Copy `plugin/` and replace its `mcp.json` example URL with your own server before importing it where supported. Do not copy another deployment's app ID, client secret or pin file. Keep your cloud plugin private to your account; open source code does not imply a public health service.
