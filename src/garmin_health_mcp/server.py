"""MCP transport. Default stdio requires no listening port or shared credential."""
from __future__ import annotations

import argparse
import atexit
import logging

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .client import GarminClient, GarminError


def create_server(client: GarminClient | None = None, **options) -> FastMCP:
    api = client if client is not None else GarminClient()
    atexit.register(api.close)
    settings = {"host": "127.0.0.1", "port": 18763}
    settings.update(options)
    mcp = FastMCP("Garmin Health (private read-only)", **settings,
                  instructions="Reads the owner's official Garmin Personal API. Preserve null and missing values. "
                  "Never infer recovery time or watch synchronization from a successful fetch.")
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)

    def fetch(metric: str, **kwargs) -> dict:
        try:
            return {"ok": True, **api.read(metric, **kwargs)}
        except GarminError as exc:
            return {"ok": False, "error": {"code": exc.code, "message": str(exc), "http_status": exc.status}}

    @mcp.tool(annotations=read_only)
    def get_health_summary(start_date: str, end_date: str) -> dict:
        """Daily health summaries. YYYY-MM-DD dates, inclusive, at most 31 days. Same dates for one day."""
        return fetch("daily_summary", start=start_date, end=end_date)

    @mcp.tool(annotations=read_only)
    def get_sleep(calendar_date: str) -> dict:
        """Sleep for a Garmin calendar date (YYYY-MM-DD); missing sleep remains missing."""
        return fetch("sleep", day=calendar_date)

    @mcp.tool(annotations=read_only)
    def get_heart_rate(calendar_date: str) -> dict:
        """Heart rate readings and summary for a Garmin date, as exposed by the device/API."""
        return fetch("heart_rate", day=calendar_date)

    @mcp.tool(annotations=read_only)
    def get_hrv(calendar_date: str) -> dict:
        """Official HRV summary and readings for YYYY-MM-DD. Does not estimate recovery time."""
        return fetch("hrv", day=calendar_date)

    @mcp.tool(annotations=read_only)
    def get_stress(start_date: str, end_date: str) -> dict:
        """Daily stress statistics, inclusive YYYY-MM-DD range of at most 31 days."""
        return fetch("stress", start=start_date, end=end_date)

    @mcp.tool(annotations=read_only)
    def get_body_battery(start_date: str, end_date: str) -> dict:
        """Official Body Battery data, inclusive YYYY-MM-DD range of at most 31 days."""
        return fetch("body_battery", start=start_date, end=end_date)

    @mcp.tool(annotations=read_only)
    def get_activities(offset: int = 0, limit: int = 20,
                       start_date: str | None = None, end_date: str | None = None) -> dict:
        """Activities including recorded swimming/cycling. Offset paging, 1-100 per call. Optional paired dates, <=31 days."""
        return fetch("activities", offset=offset, limit=limit, start=start_date, end=end_date)

    @mcp.tool(annotations=read_only)
    def sync_status() -> dict:
        """Local fetch/auth status and verified endpoint attempts; no network request. Not the watch's sync status."""
        return api.status()

    return mcp


def main():
    parser = argparse.ArgumentParser(description="Private Garmin read-only MCP")
    parser.add_argument("--transport", choices=("stdio", "local-http"), default="stdio")
    args = parser.parse_args()
    # HTTP mode is for loopback development/SSH tunnels only. There is deliberately no --host override.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    create_server().run(transport="streamable-http" if args.transport == "local-http" else "stdio")


if __name__ == "__main__":
    main()
