import asyncio
import json
import sys

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from garmin_health_mcp.client import GarminClient
from garmin_health_mcp.server import create_server
from test_client import SECRET, token

EXPECTED = {"get_health_summary", "get_sleep", "get_heart_rate", "get_hrv", "get_stress",
            "get_body_battery", "get_activities", "sync_status"}


def test_stdio_protocol_and_status_without_credentials():
    async def run():
        params = StdioServerParameters(command=sys.executable, args=["-m", "garmin_health_mcp.server"])
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                listing = await session.list_tools()
                assert {t.name for t in listing.tools} == EXPECTED
                for tool in listing.tools:
                    assert tool.annotations.readOnlyHint
                    assert not tool.annotations.destructiveHint
                status = await session.call_tool("sync_status", {})
                assert not status.isError
                data = json.loads(status.content[0].text)
                assert data["token_in_memory"] is False
                assert data["watch_sync_time"] is None
                invalid = await session.call_tool("get_hrv", {"calendar_date": "not-a-date"})
                assert json.loads(invalid.content[0].text)["error"]["code"] == "invalid_date"
    asyncio.run(run())


def test_mcp_tools_call_only_get_data_and_preserve_empty():
    calls = []
    def handle(request):
        calls.append(request.method)
        return httpx.Response(200, text=token()) if request.method == "POST" else httpx.Response(200, json={"readings": []})
    api = GarminClient(lambda: SECRET, transport=httpx.MockTransport(handle), clock=lambda: 1800000000)
    server = create_server(api)
    async def run():
        result = await server.call_tool("get_hrv", {"calendar_date": "2026-12-02"})
        # FastMCP returns unstructured plus structured output for annotated dict results.
        blocks = result[0] if isinstance(result, tuple) else result
        value = json.loads(blocks[0].text)
        assert value["ok"] is True
        assert value["data"] == {"readings": []}
    asyncio.run(run())
    assert calls == ["POST", "GET"]
