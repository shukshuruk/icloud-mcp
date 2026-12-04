# Deploy to AWS Lambda (single user, read-only, OAuth)

```
Claude ──HTTPS──▶ Lambda Function URL ──▶ Lambda (arm64, Web Adapter + FastMCP)
                                           ├─ Cognito user pool, Lite tier (login + TOTP MFA)
                                           ├─ SSM Parameter Store SecureString (iCloud app-specific password)
                                           └─ DynamoDB, provisioned 1/1 (OAuth state, Fernet-encrypted)
```

- **Read-only by default** (`ICLOUD_READ_ONLY=true`): only list/search/get tools exist. Mail is
  opened read-only and fetched with `BODY.PEEK`, so reading doesn't mark messages as read.
- Only the iCloud account stored in Parameter Store is used. Client-supplied iCloud credentials are ignored.
- Only Cognito users you create can sign in. Self sign-up is off and MFA is required.
- **Always-free services only**: Lambda (1M requests/month), a Function URL, DynamoDB provisioned
  1 RCU / 1 WCU (the free allowance is 25/25), Cognito Lite (10,000 users/month), SSM standard
  parameters, CloudWatch Logs (7-day retention) and an AWS Budget alert. The only non-free item is
  the CDK bootstrap S3 bucket holding the ~45 MB code zip, which costs a fraction of a cent per month.
  API Gateway, Secrets Manager, SMS MFA and custom KMS keys are deliberately not used.

## Prerequisites

- An AWS account and the AWS CLI v2, signed in (`aws login` or `aws configure sso`)
- Node.js 22+ and [uv](https://docs.astral.sh/uv/). Docker is not needed.
- An Apple app-specific password: account.apple.com → Sign-In and Security → App-Specific Passwords

## 1. Deploy

```bash
cd deploy
npm ci
npx cdk bootstrap                      # once per account/region
npm run deploy -- -c timezone=Europe/Berlin -c alertEmail=you@example.com
```

Optional context flags:
- `-c cognitoDomainPrefix=<unique-name>` (default: `icloud-mcp-<account-id>`)
- `-c webAdapterLayerVersion=<n>`: check the latest version in the
  [Lambda Web Adapter docs](https://awslabs.github.io/aws-lambda-web-adapter/getting-started/zip-packages.html)

Note the outputs: `McpServerUrl`, `IcloudParameterName` and `UserPoolId`.

`alertEmail` creates a budget that e-mails you as soon as actual spend exceeds $0.01 (no
confirmation needed). Pass it on every deploy, or the budget is removed. Don't put it in `cdk.json`:
this repository is public.

## 2. Store your iCloud credentials

Use the **Systems Manager → Parameter Store console**, so the password doesn't end up in your shell
history. Create a parameter named `/icloud-mcp/icloud-credentials` with Tier **Standard**, Type
**SecureString** and KMS key **alias/aws/ssm** (the default, which is free), and this value:

```json
{"email": "you@icloud.com", "app_specific_password": "xxxx-xxxx-xxxx-xxxx"}
```

The server reads it at cold start. After changing it, force a restart:
`aws lambda update-function-configuration --function-name icloud-mcp-server --description "rotated $(date +%s)"`.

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
