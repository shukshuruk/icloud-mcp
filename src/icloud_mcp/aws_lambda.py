"""AWS Lambda entrypoint: single-user iCloud MCP behind Cognito OAuth.

Runs under the AWS Lambda Web Adapter, which forwards API Gateway requests to the
uvicorn server started here. Configuration (all set by the CDK stack in ``deploy/``):

    PUBLIC_BASE_URL          https://<api-id>.execute-api.<region>.amazonaws.com
    ICLOUD_SECRET_ARN        Secrets Manager JSON {"email": ..., "app_specific_password": ...}
    OAUTH_SECRET_ARN         Secrets Manager JSON {"client_secret": ..., "storage_key": ...}
    COGNITO_USER_POOL_ID     e.g. eu-central-1_AbCdEf
    COGNITO_CLIENT_ID        Cognito app client (confidential, authorization-code grant)
    OAUTH_TABLE_NAME         DynamoDB table holding OAuth client registrations and tokens
    MCP_ALLOWED_REDIRECT_URIS  comma-separated redirect URIs MCP clients may register

Security model:
- Every MCP request must carry a token issued after a Cognito login (FastMCP OAuth proxy;
  it implements Dynamic Client Registration on top of Cognito, which has none).
- Only the iCloud account from ICLOUD_SECRET_ARN is ever used; client-supplied iCloud
  credentials are ignored. Local file access is off.
- OAuth state in DynamoDB (including upstream Cognito tokens) is Fernet-encrypted with
  storage_key, which lives only in Secrets Manager.
"""

import json
import logging
import os

from .config import config, configure_logging

logger = logging.getLogger(__name__)

DEFAULT_REDIRECT_URIS = "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback"
CLIENT_REGISTRATION_TTL_SECONDS = 30 * 24 * 3600


def _require(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable {name}")
    return value


def _secret_json(client, arn: str, required: tuple[str, ...]) -> dict:
    raw = client.get_secret_value(SecretId=arn)["SecretString"]
    data = json.loads(raw)
    missing = [k for k in required if not data.get(k)]
    if missing:
        # Never include secret values in the message, only the key names.
        raise RuntimeError(f"Secret {arn} is missing keys: {', '.join(missing)}")
    return data


def build_auth(region: str, oauth_secret: dict):
    """Cognito-backed OAuth for the MCP endpoint, with encrypted DynamoDB state."""
    from fastmcp.server.auth.providers.aws import AWSCognitoProvider
    from key_value.aio.stores.dynamodb import DynamoDBStore
    from key_value.aio.wrappers.encryption import FernetEncryptionWrapper

    storage = FernetEncryptionWrapper(
        DynamoDBStore(table_name=_require("OAUTH_TABLE_NAME"), region_name=region, auto_create=False),
        source_material=oauth_secret["storage_key"],
        salt="icloud-mcp-oauth-state",
    )
    redirect_uris = [
        u.strip() for u in os.getenv("MCP_ALLOWED_REDIRECT_URIS", DEFAULT_REDIRECT_URIS).split(",") if u.strip()
    ]
    return AWSCognitoProvider(
        user_pool_id=_require("COGNITO_USER_POOL_ID"),
        aws_region=region,
        client_id=_require("COGNITO_CLIENT_ID"),
        client_secret=oauth_secret["client_secret"],
        base_url=_require("PUBLIC_BASE_URL"),
        allowed_client_redirect_uris=redirect_uris,
        client_storage=storage,
        jwt_signing_key=oauth_secret["storage_key"],
        client_registration_ttl_seconds=CLIENT_REGISTRATION_TTL_SECONDS,
    )


def main() -> None:
    configure_logging()

    import boto3

    region = os.getenv("AWS_REGION") or _require("AWS_DEFAULT_REGION")
    secrets = boto3.client("secretsmanager", region_name=region)

    icloud = _secret_json(secrets, _require("ICLOUD_SECRET_ARN"), ("email", "app_specific_password"))
    oauth = _secret_json(secrets, _require("OAUTH_SECRET_ARN"), ("client_secret", "storage_key"))

    # Single-user, OAuth-protected deployment.
    config.FALLBACK_EMAIL = icloud["email"]
    config.FALLBACK_PASSWORD = icloud["app_specific_password"]
    config.ENV_CREDENTIALS_ACTIVE = True
    config.ACCEPT_REQUEST_CREDENTIALS = False
    config.LOCAL_FILES = False

    # Imported after config is final: tool registration reads ICLOUD_READ_ONLY /
    # ICLOUD_ENABLED_CATEGORIES (set as Lambda environment variables).
    from .server import mcp

    mcp.auth = build_auth(region, oauth)

    from urllib.parse import urlparse

    public_host = urlparse(_require("PUBLIC_BASE_URL")).hostname
    port = int(os.getenv("AWS_LWA_PORT") or os.getenv("PORT") or "8080")
    logger.info("Starting iCloud MCP for Lambda on :%s (read_only=%s)", port, config.READ_ONLY)
    mcp.run(
        transport="http",
        host="127.0.0.1",
        port=port,
        path=config.MCP_SERVER_PATH,
        stateless_http=True,
        json_response=True,
        # Bound to loopback behind the Web Adapter; requests carry the API's Host header.
        allowed_hosts=[public_host, "127.0.0.1", "localhost"],
        show_banner=False,
        log_level=config.LOG_LEVEL.lower(),
    )


if __name__ == "__main__":
    main()
