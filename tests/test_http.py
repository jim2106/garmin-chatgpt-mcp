"""Exercise the optional loopback HTTP transport without loading credentials."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import time

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


def test_loopback_http_protocol_and_rebinding_protection():
    # Do not accidentally test or kill an unrelated process already using this port.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 18763))
    process = subprocess.Popen(
        [sys.executable, "-m", "garmin_health_mcp.server", "--transport", "local-http"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    try:
        with httpx.Client(trust_env=False, timeout=1) as client:
            for _ in range(60):
                assert process.poll() is None, "HTTP service exited before readiness"
                try:
                    client.get("http://127.0.0.1:18763/mcp")
                    break
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    time.sleep(0.1)
            else:
                raise AssertionError("HTTP service did not start")
            result = client.post("http://127.0.0.1:18763/mcp", headers={"Host": "untrusted.invalid"}, json={})
            assert result.status_code == 421
            result = client.post("http://127.0.0.1:18763/mcp", headers={"Origin": "https://untrusted.invalid"}, json={})
            assert result.status_code == 403

        async def protocol_check():
            async with streamable_http_client("http://127.0.0.1:18763/mcp") as (reader, writer, _):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    assert len((await session.list_tools()).tools) == 8
                    response = await session.call_tool("sync_status", {})
                    assert not response.isError
                    assert json.loads(response.content[0].text)["token_in_memory"] is False
        asyncio.run(protocol_check())
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
