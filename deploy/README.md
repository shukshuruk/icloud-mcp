# Deploy to AWS Lambda (single user, read-only, OAuth)

```
Claude ──HTTPS──▶ API Gateway (HTTP API, 5 req/s) ──▶ Lambda (arm64, Web Adapter + FastMCP)
                                                        ├─ Cognito user pool (login + TOTP MFA)
                                                        ├─ Secrets Manager (iCloud app-specific password)
                                                        └─ DynamoDB (OAuth state, Fernet-encrypted)
```

- **Read-only by default** (`ICLOUD_READ_ONLY=true`): only list/search/get tools exist. Mail is
  opened read-only and fetched with `BODY.PEEK`, so reading doesn't mark messages as read.
- Only the iCloud account in Secrets Manager is used. Client-supplied iCloud credentials are ignored.
- Only Cognito users you create can sign in. Self sign-up is off and MFA is required.
- Approximate cost: under $1/month (two secrets at $0.40 each; Lambda, API Gateway and DynamoDB
  usually stay in the free tier for one person).

## Prerequisites

- An AWS account and the AWS CLI v2, signed in (`aws login` or `aws configure sso`)
- Node.js 22+ and [uv](https://docs.astral.sh/uv/). Docker is not needed.
- An Apple app-specific password: account.apple.com → Sign-In and Security → App-Specific Passwords

## 1. Deploy

```bash
cd deploy
npm ci
npx cdk bootstrap                      # once per account/region
npm run deploy -- -c timezone=Europe/Berlin
```

Optional context flags:
- `-c cognitoDomainPrefix=<unique-name>` (default: `icloud-mcp-<account-id>`)
- `-c webAdapterLayerVersion=<n>`: check the latest version in the
  [Lambda Web Adapter docs](https://awslabs.github.io/aws-lambda-web-adapter/getting-started/zip-packages.html)

Note the outputs: `McpServerUrl`, `IcloudSecretName` and `UserPoolId`.

## 2. Store your iCloud credentials

Use the **Secrets Manager console**, so the password doesn't end up in your shell history. Open the
`IcloudSecretName` secret → Retrieve secret value → Edit, and set:

```json
{"email": "you@icloud.com", "app_specific_password": "xxxx-xxxx-xxxx-xxxx"}
```

The server reads the secret at cold start. After changing it, force a restart:
`aws lambda update-function-configuration --function-name <ServerFunction> --description "rotated $(date +%s)"`.

## 3. Create your login

```bash
aws cognito-idp admin-create-user --user-pool-id <UserPoolId> \
  --username you@example.com \
  --user-attributes Name=email,Value=you@example.com Name=email_verified,Value=true
```

Cognito emails you a temporary password. On first sign-in you set a new password and enroll an
authenticator app (TOTP).

## 4. Connect Claude

In Claude, go to **Settings → Connectors → Add custom connector** and paste `McpServerUrl`
(it ends in `/mcp`). Leave the OAuth client fields empty: the server supports dynamic client
registration. Click Connect, approve the consent page, then sign in with Cognito.

## Turning on write tools later

```bash
npm run deploy -- -c readOnly=false
```

Before you do, consider setting `EMAIL_SEND_ALLOWLIST` in the stack. A malicious email can try to
instruct Claude to send mail.

## Remove everything

```bash
npx cdk destroy
```

Then delete the app-specific password at account.apple.com.
