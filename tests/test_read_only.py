"""ICLOUD_READ_ONLY and ICLOUD_ACCEPT_REQUEST_CREDENTIALS."""

import json
import os
import subprocess
import sys

from icloud_mcp import auth
from icloud_mcp.config import config

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")

LIST_TOOLS = """
import asyncio, json
from fastmcp import Client
from icloud_mcp.server import mcp

async def main():
    async with Client(mcp) as c:
        tools = await c.list_tools()
        print(json.dumps({t.name: bool(t.annotations and t.annotations.readOnlyHint) for t in tools}))

asyncio.run(main())
"""


def _tools(read_only: str | None) -> dict[str, bool]:
    env = {**os.environ, "PYTHONPATH": SRC}
    env.pop("ICLOUD_READ_ONLY", None)
    if read_only is not None:
        env["ICLOUD_READ_ONLY"] = read_only
    out = subprocess.run(
        [sys.executable, "-c", LIST_TOOLS], env=env, capture_output=True, text=True, check=True
    ).stdout
    return json.loads(out.strip().splitlines()[-1])


def test_read_only_exposes_only_read_tools():
    tools = _tools("true")
    assert tools, "read-only mode must still expose read tools"
    assert all(tools.values()), f"non-read-only tools exposed: {[n for n, ro in tools.items() if not ro]}"
    for name in ("email_send", "email_save_draft", "email_delete", "email_move", "email_mark_read",
                 "calendar_create_event", "calendar_update_event", "calendar_delete_event",
                 "contacts_create", "contacts_update", "contacts_delete"):
        assert name not in tools
    for name in ("email_search", "email_get_message", "calendar_list_events", "contacts_search"):
        assert name in tools


def test_default_exposes_write_tools():
    tools = _tools(None)
    assert "email_send" in tools and "calendar_create_event" in tools


def test_request_credentials_ignored_when_disabled(monkeypatch):
    monkeypatch.setattr(config, "ACCEPT_REQUEST_CREDENTIALS", False)
    monkeypatch.setattr(
        auth,
        "_request_headers",
        lambda: {"x-apple-email": "attacker@icloud.com", "x-apple-app-specific-password": "zzzz"},
    )
    assert auth.get_credentials() == ("tester@icloud.com", "aaaa-bbbb-cccc-dddd")
