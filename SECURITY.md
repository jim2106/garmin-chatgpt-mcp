# Security

This is a single-owner deployment, not a multi-tenant identity service.

Never commit API keys, bearer tokens, OAuth client secrets, owner passwords, private deployment files, SQLite databases, health exports, or real request/response logs. `.gitignore` is only a convenience; review the actual staged files and Git history before publishing.

The Garmin outbound host is fixed to the official Personal API. Custom public origins configure the inbound MCP service only and never receive the Garmin key. TLS verification remains enabled; outbound redirects are not followed.

The default remote server fails closed until an existing connection is pinned. Initialization mode permits owner-password OAuth binding and must be explicitly enabled only for setup. After locking, client ID fingerprint and authorization family must both match; new registrations, new grants and the password form are disabled. Refresh rotation stays in the pinned family.

The server does not receive a verified ChatGPT account ID. It restricts the credentials established by that account, not an email string, client display name, IP address or User-Agent. Anyone who steals a valid bearer credential can act within its lifetime. Protect the ChatGPT account, TLS proxy, host and private volume accordingly. Deleting a connection requires deliberate local re-provisioning; do not automatically re-enable registration.

Run as a dedicated non-root service user. Private directories must be 0700; key/owner/pin files 0400 or 0600, owned by that user. Disable proxy access logs for OAuth routes, which can contain authorization parameters. No credentials belong in a URL, shell argument, plugin manifest or issue.

Report vulnerabilities using GitHub private vulnerability reporting if available. Otherwise request a private reporting channel without posting details, credentials or health data in a public issue.
