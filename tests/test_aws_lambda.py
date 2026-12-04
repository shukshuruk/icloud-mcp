"""Lambda-specific middleware: long-lived JSON-RPC streams are declined, everything else passes."""

import asyncio
import json

import httpx

from icloud_mcp.aws_lambda import lambda_middleware
from icloud_mcp.server import mcp

HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


async def _post(client, body):
    return await asyncio.wait_for(client.post("/mcp", headers=HEADERS, content=json.dumps(body)), 10)


def test_listen_declined_and_other_calls_pass():
    app = mcp.http_app(path="/mcp", stateless_http=True, json_response=True, middleware=lambda_middleware("/mcp"))

    async def run():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
                r = await _post(c, {"jsonrpc": "2.0", "id": 7, "method": "subscriptions/listen", "params": {}})
                assert r.status_code == 200
                assert r.headers["content-type"].startswith("application/json")
                assert r.json() == {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "error": {"code": -32601, "message": "subscriptions/listen is not supported by this server"},
                }

                r = await _post(c, {
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                })
                assert r.status_code == 200 and r.json()["result"]["serverInfo"]["name"] == "iCloud"

                r = await _post(c, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                assert r.status_code == 200 and r.json()["result"]["tools"]

    asyncio.run(run())
