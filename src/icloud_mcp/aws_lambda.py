"""AWS Lambda entrypoint: single-user iCloud MCP behind Cognito OAuth, on AWS always-free services.

Runs under the AWS Lambda Web Adapter, which forwards Lambda Function URL requests to the
uvicorn server started here. Everything is discovered at cold start, so the CDK stack in
``deploy/`` needs no circular references and no paid services:

    ICLOUD_PARAM_NAME   SSM SecureString (you create it) with JSON
                        {"email": ..., "app_specific_password": ...}
    CONFIG_PARAM_NAME   SSM String written by the stack: {"user_pool_id": ..., "client_id": ...}
    OAUTH_TABLE_NAME    DynamoDB table for OAuth client registrations and tokens
    MCP_ALLOWED_REDIRECT_URIS  comma-separated redirect URIs MCP clients may register
    The public base URL is read from this function's own Function URL.
    The Cognito app client secret is read from Cognito (DescribeUserPoolClient).

Security model:
- Every MCP request needs a token issued after a Cognito login (FastMCP OAuth proxy, which
  adds the Dynamic Client Registration that Cognito lacks).
- Only the iCloud account in ICLOUD_PARAM_NAME is ever used; client-supplied iCloud
  credentials are ignored. Local file access is off.
- OAuth state in DynamoDB (including upstream Cognito tokens) is Fernet-encrypted with a key
  derived from the Cognito client secret, which never leaves AWS.
"""

import json
import logging
import os
from urllib.parse import urlparse

from .config import config, configure_logging

logger = logging.getLogger(__name__)

DEFAULT_REDIRECT_URIS = "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback"
CLIENT_REGISTRATION_TTL_SECONDS = 30 * 24 * 3600


def _require(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable {name}")
    return value


def _param_json(ssm, name: str, required: tuple[str, ...], decrypt: bool) -> dict:
    raw = ssm.get_parameter(Name=name, WithDecryption=decrypt)["Parameter"]["Value"]
    data = json.loads(raw)
    missing = [k for k in required if not data.get(k)]
    if missing:
        # Never include values in the message, only the key names.
        raise RuntimeError(f"Parameter {name} is missing keys: {', '.join(missing)}")
    return data


def load_runtime_config(session) -> dict:
    """Collect everything the server needs from SSM, Cognito and Lambda."""
    ssm = session.client("ssm")
    icloud = _param_json(ssm, _require("ICLOUD_PARAM_NAME"), ("email", "app_specific_password"), decrypt=True)
    cfg = _param_json(ssm, _require("CONFIG_PARAM_NAME"), ("user_pool_id", "client_id"), decrypt=False)

    client = session.client("cognito-idp").describe_user_pool_client(
        UserPoolId=cfg["user_pool_id"], ClientId=cfg["client_id"]
    )["UserPoolClient"]
    if not client.get("ClientSecret"):
        raise RuntimeError("Cognito app client has no secret; it must be a confidential client")

    url = session.client("lambda").get_function_url_config(
        FunctionName=_require("AWS_LAMBDA_FUNCTION_NAME")
    )["FunctionUrl"]

    return {
        "email": icloud["email"],
        "password": icloud["app_specific_password"],
        "user_pool_id": cfg["user_pool_id"],
        "client_id": cfg["client_id"],
        "client_secret": client["ClientSecret"],
        "base_url": url.rstrip("/"),
    }


def build_auth(region: str, rc: dict):
    """Cognito-backed OAuth for the MCP endpoint, with encrypted DynamoDB state."""
    from fastmcp.server.auth.providers.aws import AWSCognitoProvider
    from key_value.aio.stores.dynamodb import DynamoDBStore
    from key_value.aio.wrappers.encryption import FernetEncryptionWrapper

    storage = FernetEncryptionWrapper(
        DynamoDBStore(table_name=_require("OAUTH_TABLE_NAME"), region_name=region, auto_create=False),
        source_material=rc["client_secret"],
        salt="icloud-mcp-oauth-state",
    )
    redirect_uris = [
        u.strip() for u in os.getenv("MCP_ALLOWED_REDIRECT_URIS", DEFAULT_REDIRECT_URIS).split(",") if u.strip()
    ]
    # jwt_signing_key is left unset: FastMCP derives it from the client secret (HKDF).
    provider = AWSCognitoProvider(
        user_pool_id=rc["user_pool_id"],
        aws_region=region,
        client_id=rc["client_id"],
        client_secret=rc["client_secret"],
        base_url=rc["base_url"],
        allowed_client_redirect_uris=redirect_uris,
        client_storage=storage,
    )
    # Registration is unauthenticated, so let unused registrations expire instead of piling
    # up in DynamoDB. AWSCognitoProvider (FastMCP 4.2) doesn't expose this OAuthProxy option.
    if not hasattr(provider, "_client_registration_ttl_seconds"):
        raise RuntimeError("FastMCP changed: cannot set client registration TTL; review build_auth()")
    provider._client_registration_ttl_seconds = CLIENT_REGISTRATION_TTL_SECONDS
    return provider


UNSUPPORTED_ON_LAMBDA = {"subscriptions/listen"}


class DeclineLongLivedRequestsMiddleware:
    """Answer JSON-RPC methods that open never-ending streams with "method not found".

    ``subscriptions/listen`` asks the server to keep a text/event-stream open for push
    notifications. Behind the Lambda Web Adapter that stream holds the invocation until the
    function timeout, using up concurrency (requests then fail with 429 Too Many Requests).
    This stateless server never pushes anything (its tool list is fixed), so it declines.
    """

    def __init__(self, app, path: str):
        self.app = app
        self.path = path.rstrip("/") or "/"

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"].rstrip("/") != self.path:
            return await self.app(scope, receive, send)

        # Buffer the (small) JSON-RPC body, then replay it to the app unchanged.
        messages, body = [], bytearray()
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            body.extend(message.get("body", b""))
            if not message.get("more_body"):
                break

        try:
            payload = json.loads(bytes(body))
        except Exception:
            payload = None
        if isinstance(payload, dict) and payload.get("method") in UNSUPPORTED_ON_LAMBDA:
            from starlette.responses import JSONResponse

            response = JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "error": {"code": -32601, "message": f"{payload['method']} is not supported by this server"},
                }
            )
            return await response(scope, receive, send)

        pending = list(messages)

        async def replay():
            if pending:
                return pending.pop(0)
            return await receive()

        await self.app(scope, replay, send)


class RequestTraceMiddleware:
    """Log request framing and the JSON-RPC method (never tokens or content) when ICLOUD_MCP_TRACE is set."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        import time

        h = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        rid = h.get("x-amzn-trace-id", "")[-12:]
        start = time.monotonic()
        body = bytearray()
        logger.info(
            "TRACE %s req %s %s cl=%s te=%s ce=%s expect=%s accept=%s",
            rid, scope["method"], scope["path"], h.get("content-length"), h.get("transfer-encoding"),
            h.get("content-encoding"), h.get("expect"), h.get("accept"),
        )

        async def traced_receive():
            message = await receive()
            if message["type"] == "http.request":
                body.extend(message.get("body", b"")[:4096] if len(body) < 4096 else b"")
                if not message.get("more_body"):
                    method = ""
                    try:
                        method = json.loads(bytes(body)).get("method", "")
                    except Exception:
                        pass
                    logger.info("TRACE %s body complete after %.2fs jsonrpc=%s", rid, time.monotonic() - start, method)
            else:
                logger.info("TRACE %s receive %s after %.2fs", rid, message["type"], time.monotonic() - start)
            return message

        async def traced_send(message):
            if message["type"] == "http.response.start":
                hs = {k.decode().lower(): v.decode() for k, v in message.get("headers", [])}
                logger.info(
                    "TRACE %s resp %s after %.2fs ct=%s cl=%s",
                    rid, message["status"], time.monotonic() - start, hs.get("content-type"), hs.get("content-length"),
                )
            elif message["type"] == "http.response.body" and not message.get("more_body"):
                logger.info("TRACE %s resp done after %.2fs", rid, time.monotonic() - start)
            await send(message)

        await self.app(scope, traced_receive, traced_send)


def main() -> None:
    configure_logging()

    # Troubleshooting: ICLOUD_MCP_DEBUG_STACKS=<seconds> dumps every thread's stack to the
    # logs at that interval while the process runs (Lambda pauses the timer between requests).
    debug_stacks = os.getenv("ICLOUD_MCP_DEBUG_STACKS")
    if debug_stacks:
        import faulthandler

        faulthandler.dump_traceback_later(int(debug_stacks), repeat=True)

    import boto3

    region = os.getenv("AWS_REGION") or _require("AWS_DEFAULT_REGION")
    rc = load_runtime_config(boto3.Session(region_name=region))

    # Single-user, OAuth-protected deployment.
    config.FALLBACK_EMAIL = rc["email"]
    config.FALLBACK_PASSWORD = rc["password"]
    config.ENV_CREDENTIALS_ACTIVE = True
    config.ACCEPT_REQUEST_CREDENTIALS = False
    config.LOCAL_FILES = False

    # Imported after config is final: tool registration reads ICLOUD_READ_ONLY /
    # ICLOUD_ENABLED_CATEGORIES (set as Lambda environment variables).
    from .server import mcp

    mcp.auth = build_auth(region, rc)

    # The keep-warm schedule invokes the function directly; the Web Adapter forwards such
    # non-HTTP events as POST /events. Answer them without touching iCloud/Ultrahuman.
    @mcp.custom_route("/events", methods=["POST"])
    async def keep_warm(request):
        from starlette.responses import JSONResponse

        return JSONResponse({"status": "warm"})

    public_host = urlparse(rc["base_url"]).hostname
    port = int(os.getenv("AWS_LWA_PORT") or os.getenv("PORT") or "8080")
    logger.info("Starting iCloud MCP for Lambda at %s (read_only=%s)", rc["base_url"], config.READ_ONLY)
    mcp.run(
        transport="http",
        host="127.0.0.1",
        port=port,
        path=config.MCP_SERVER_PATH,
        stateless_http=True,
        json_response=True,
        # Bound to loopback behind the Web Adapter; requests carry the Function URL's Host header.
        allowed_hosts=[public_host, "127.0.0.1", "localhost"],
        show_banner=False,
        log_level=config.LOG_LEVEL.lower(),
        middleware=lambda_middleware(config.MCP_SERVER_PATH),
    )


def lambda_middleware(path: str) -> list:
    from starlette.middleware import Middleware

    middleware = [Middleware(DeclineLongLivedRequestsMiddleware, path=path)]
    if os.getenv("ICLOUD_MCP_TRACE"):
        middleware.insert(0, Middleware(RequestTraceMiddleware))
    return middleware


if __name__ == "__main__":
    main()
