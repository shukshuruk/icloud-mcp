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


def main() -> None:
    configure_logging()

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
    )


if __name__ == "__main__":
    main()
