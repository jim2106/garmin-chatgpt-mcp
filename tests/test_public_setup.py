import json
import os
import subprocess
import sys
from urllib.parse import parse_qs, urlparse

import pytest

from garmin_health_mcp.admin import initialize, lock_connection
from test_oauth import remote, confidential_client, consent, start, token_form


def test_custom_public_origin_and_reject_invalid_origin():
    for origin, valid in [("https://health.example.org", True), ("http://health.example.org", False),
                          ("https://health.example.org/path", False), ("https://user@health.example.org", False)]:
        result = subprocess.run([sys.executable, "-c", "from garmin_health_mcp.oauth import ISSUER; print(ISSUER)"],
                                env={**os.environ, "GARMIN_PUBLIC_ORIGIN": origin}, capture_output=True, text=True)
        assert (result.returncode == 0) == valid
        if valid:
            assert result.stdout.strip() == origin + "/garmin"


def test_local_lock_preserves_only_one_connected_account(remote):
    client, private = remote
    metadata = confidential_client(client)
    result = consent(client, start(client, metadata["client_id"]))
    code = parse_qs(urlparse(result.headers["location"]).query)["code"][0]
    result = client.post("/garmin/token", data={**token_form(metadata["client_id"], code),
        "client_secret": metadata["client_secret"]})
    assert result.status_code == 200
    lock_connection(private)
    pin = json.loads((private / "trusted-cloud.json").read_text())
    assert pin["mode"] == "existing_connection_only"
    assert pin["grant_family"]
    assert metadata["client_secret"] not in json.dumps(pin)


def test_local_lock_rejects_missing_connection(remote):
    _, private = remote
    with pytest.raises(ValueError, match="Exactly one"):
        lock_connection(private)


@pytest.mark.skipif(os.name == "nt", reason="Remote initialization runs on Linux")
def test_private_init_permissions_and_no_overwrite(tmp_path, monkeypatch):
    replies = iter(["synthetic-garmin-key-for-tests-only", "synthetic-owner-password-for-tests-only"])
    monkeypatch.setattr("getpass.getpass", lambda _: next(replies))
    initialize(tmp_path)
    assert (tmp_path / "owner.json").stat().st_mode & 0o777 == 0o400
    assert (tmp_path / "personal-api.key").stat().st_mode & 0o777 == 0o400
    with pytest.raises(ValueError, match="overwritten"):
        initialize(tmp_path)
