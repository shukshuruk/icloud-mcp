import * as path from "path";
import { CfnOutput, Duration, RemovalPolicy, SecretValue, Stack, StackProps } from "aws-cdk-lib";
import { CfnStage, HttpApi, HttpMethod } from "aws-cdk-lib/aws-apigatewayv2";
import { HttpLambdaIntegration } from "aws-cdk-lib/aws-apigatewayv2-integrations";
import * as cognito from "aws-cdk-lib/aws-cognito";
import * as dynamodb from "aws-cdk-lib/aws-dynamodb";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as logs from "aws-cdk-lib/aws-logs";
import * as secretsmanager from "aws-cdk-lib/aws-secretsmanager";
import { Construct } from "constructs";

/**
 * Single-user iCloud MCP server for Claude custom connectors.
 *
 * Claude --HTTPS--> API Gateway (HTTP API, throttled) --> Lambda (Web Adapter + FastMCP)
 *   - OAuth: FastMCP OAuth proxy in front of a Cognito user pool (no self sign-up, TOTP MFA)
 *   - iCloud app-specific password: Secrets Manager (filled in by you after deploy)
 *   - OAuth state: DynamoDB, Fernet-encrypted with a key that lives in Secrets Manager
 */
export class IcloudMcpStack extends Stack {
  constructor(scope: Construct, id: string, props?: StackProps) {
    super(scope, id, props);

    const ctx = (key: string, fallback: string) => String(this.node.tryGetContext(key) ?? fallback);
    const readOnly = ctx("readOnly", "true");
    const timezone = ctx("timezone", "UTC");
    const layerVersion = ctx("webAdapterLayerVersion", "27");
    const domainPrefix = ctx("cognitoDomainPrefix", `icloud-mcp-${this.account}`);

    // --- Public endpoint (created first: its URL feeds the OAuth callback and the server) ---
    const api = new HttpApi(this, "Api", {
      description: "iCloud MCP server (Claude custom connector)",
    });
    const stage = api.defaultStage!.node.defaultChild as CfnStage;
    stage.defaultRouteSettings = { throttlingRateLimit: 5, throttlingBurstLimit: 20 };
    const baseUrl = api.apiEndpoint;

    // --- Cognito: who may use the connector (only users you create) ---
    const userPool = new cognito.UserPool(this, "Users", {
      selfSignUpEnabled: false,
      signInAliases: { email: true },
      mfa: cognito.Mfa.REQUIRED,
      mfaSecondFactor: { otp: true, sms: false },
      passwordPolicy: { minLength: 14, requireSymbols: false },
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      removalPolicy: RemovalPolicy.DESTROY,
    });
    const domain = userPool.addDomain("Domain", { cognitoDomain: { domainPrefix } });

    const appClient = userPool.addClient("McpOAuthClient", {
      generateSecret: true,
      preventUserExistenceErrors: true,
      authFlows: {},
      oAuth: {
        flows: { authorizationCodeGrant: true },
        scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL, cognito.OAuthScope.PROFILE],
        callbackUrls: [`${baseUrl}/auth/callback`],
      },
      supportedIdentityProviders: [cognito.UserPoolClientIdentityProvider.COGNITO],
      accessTokenValidity: Duration.hours(1),
      idTokenValidity: Duration.hours(1),
      refreshTokenValidity: Duration.days(30),
    });

    // --- Secrets ---
    const icloudSecret = new secretsmanager.Secret(this, "IcloudCredentials", {
      description: "iCloud Apple ID email + app-specific password for the MCP server. Fill in after deploy.",
      secretStringValue: SecretValue.unsafePlainText(JSON.stringify({ email: "", app_specific_password: "" })),
      removalPolicy: RemovalPolicy.DESTROY,
    });

    const oauthSecret = new secretsmanager.Secret(this, "OAuthSecret", {
      description: "Cognito app client secret + key encrypting OAuth state (generated).",
      generateSecretString: {
        secretStringTemplate: Stack.of(this).toJsonString({
          client_secret: appClient.userPoolClientSecret.unsafeUnwrap(),
        }),
        generateStringKey: "storage_key",
        passwordLength: 64,
        excludePunctuation: true,
      },
      removalPolicy: RemovalPolicy.DESTROY,
    });

    // --- OAuth state (client registrations, encrypted tokens) ---
    const table = new dynamodb.TableV2(this, "OAuthState", {
      partitionKey: { name: "collection", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "key", type: dynamodb.AttributeType.STRING },
      timeToLiveAttribute: "ttl",
      billing: dynamodb.Billing.onDemand(),
      removalPolicy: RemovalPolicy.DESTROY,
    });

    // --- The MCP server ---
    const logGroup = new logs.LogGroup(this, "ServerLogs", {
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: RemovalPolicy.DESTROY,
    });

    const fn = new lambda.Function(this, "Server", {
      runtime: lambda.Runtime.PYTHON_3_12,
      architecture: lambda.Architecture.ARM_64,
      handler: "run.sh",
      code: lambda.Code.fromAsset(path.join(__dirname, "..", "..", "build", "lambda")),
      layers: [
        lambda.LayerVersion.fromLayerVersionArn(
          this,
          "WebAdapter",
          `arn:aws:lambda:${this.region}:753240598075:layer:LambdaAdapterLayerArm64:${layerVersion}`,
        ),
      ],
      memorySize: 1024,
      timeout: Duration.seconds(29), // API Gateway HTTP API limit is 30s
      logGroup,
      environment: {
        AWS_LAMBDA_EXEC_WRAPPER: "/opt/bootstrap",
        AWS_LWA_PORT: "8080",
        AWS_LWA_READINESS_CHECK_PATH: "/health",
        PUBLIC_BASE_URL: baseUrl,
        ICLOUD_SECRET_ARN: icloudSecret.secretArn,
        OAUTH_SECRET_ARN: oauthSecret.secretArn,
        COGNITO_USER_POOL_ID: userPool.userPoolId,
        COGNITO_CLIENT_ID: appClient.userPoolClientId,
        OAUTH_TABLE_NAME: table.tableName,
        ICLOUD_READ_ONLY: readOnly,
        ICLOUD_ENABLED_CATEGORIES: "calendar,contacts,email",
        DEFAULT_TIMEZONE: timezone,
        LOG_LEVEL: "INFO",
      },
    });
    icloudSecret.grantRead(fn);
    oauthSecret.grantRead(fn);
    table.grantReadWriteData(fn);
    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["dynamodb:DescribeTable", "dynamodb:DescribeTimeToLive"],
        resources: [table.tableArn],
      }),
    );

    api.addRoutes({
      path: "/{proxy+}",
      methods: [HttpMethod.ANY],
      integration: new HttpLambdaIntegration("ServerIntegration", fn),
    });

    // --- What you need next ---
    new CfnOutput(this, "McpServerUrl", {
      value: `${baseUrl}/mcp`,
      description: "Paste into Claude: Settings > Connectors > Add custom connector",
    });
    new CfnOutput(this, "IcloudSecretName", {
      value: icloudSecret.secretName,
      description: "Set {email, app_specific_password} here (console or CLI)",
    });
    new CfnOutput(this, "UserPoolId", {
      value: userPool.userPoolId,
      description: "Create your login user here (admin-create-user)",
    });
    new CfnOutput(this, "LoginDomain", { value: domain.baseUrl() });
  }
}
