"""Local Linux administration. No secrets in arguments or output."""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlparse

from .oauth import OwnerOAuth, digest, password_hash


def initialize(directory: Path):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != os.getuid():
        raise ValueError("Private directory must be owned by the current service user.")
    directory.chmod(0o700)
    if (directory / "owner.json").exists() or (directory / "personal-api.key").exists():
        raise ValueError("Existing credentials will not be overwritten.")
    key = getpass.getpass("Your Garmin Personal API key (hidden): ").strip()
    password = getpass.getpass("Choose an initial connection password, at least 16 characters (hidden): ")
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,4096}", key) or not 16 <= len(password) <= 256:
        raise ValueError("Invalid key format or password length.")
    salt = secrets.token_hex(16)
    for name, content in [("personal-api.key", key), ("owner.json", json.dumps({
        "salt": salt, "password_hash": password_hash(password, salt)}))]:
        path = directory / name
        with path.open("x", encoding="utf-8") as stream:
            stream.write(content)
        path.chmod(0o400)
    print("Private configuration created. No credential values displayed.")


def lock_connection(directory: Path):
    provider = OwnerOAuth(directory)
    with provider.db() as c:
        c.execute("BEGIN IMMEDIATE")
        rows = list(c.execute("SELECT * FROM grants WHERE kind='refresh' AND expires>?", (time.time(),)))
        candidates = {(json.loads(r["payload"])["client_id"], r["family"]) for r in rows}
        if len(candidates) != 1:
            raise ValueError("Exactly one active account connection is required before locking.")
        client_id, family = next(iter(candidates))
        row = c.execute("SELECT payload FROM clients WHERE id=?", (client_id,)).fetchone()
        client = json.loads(row[0])
        redirects = client.get("redirect_uris", [])
        if (not client.get("client_secret") or client.get("token_endpoint_auth_method") not in
                ("client_secret_post", "client_secret_basic") or len(redirects) != 1
                or urlparse(redirects[0]).scheme != "https" or urlparse(redirects[0]).hostname != "chatgpt.com"):
            raise ValueError("Expected a confidential ChatGPT cloud client with one HTTPS callback.")
        pin = {"mode": "existing_connection_only", "client_sha256": digest(client_id),
               "grant_family": family, "redirect_uri": redirects[0]}
        temporary = directory / "trusted-cloud.new"
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(pin, stream)
        temporary.chmod(0o400)
        temporary.replace(directory / "trusted-cloud.json")
        c.execute("DELETE FROM grants WHERE family!=?", (family,))
        c.execute("DELETE FROM clients WHERE id!=?", (client_id,))
        c.execute("DELETE FROM pending")
    print("Locked to the existing account connection. Restart without GARMIN_BOOTSTRAP.")


def main():
    parser = argparse.ArgumentParser(description="Local Linux setup for a self-hosted Garmin MCP")
    parser.add_argument("action", choices=["init", "lock"])
    parser.add_argument("--private-dir", type=Path,
                        default=Path(os.environ.get("GARMIN_PRIVATE_DIR", "/var/lib/garmin-health-mcp")))
    args = parser.parse_args()
    if os.name == "nt":
        parser.error("Use setup-key.ps1 for Windows stdio; remote administration runs as the Linux service user.")
    os.umask(0o077)
    try:
        (initialize if args.action == "init" else lock_connection)(args.private_dir)
    except (ValueError, OSError):
        parser.exit(1, "Setup failed; existing configuration, permissions or connection count must be checked locally. No secrets displayed.\n")


if __name__ == "__main__":
    main()
