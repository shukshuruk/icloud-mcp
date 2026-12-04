import * as path from "path";
import { Annotations, CfnOutput, Duration, RemovalPolicy, Stack, StackProps } from "aws-cdk-lib";
import * as budgets from "aws-cdk-lib/aws-budgets";
import * as cognito from "aws-cdk-lib/aws-cognito";
import * as dynamodb from "aws-cdk-lib/aws-dynamodb";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as logs from "aws-cdk-lib/aws-logs";
import * as scheduler from "aws-cdk-lib/aws-scheduler";
import * as schedulerTargets from "aws-cdk-lib/aws-scheduler-targets";
import * as ssm from "aws-cdk-lib/aws-ssm";
import { Construct } from "constructs";

/**
 * Single-user iCloud MCP server for Claude custom connectors, on AWS always-free services only.
 *
 * Claude --HTTPS--> Lambda Function URL --> Lambda (arm64, Web Adapter + FastMCP)
 *   - OAuth: FastMCP OAuth proxy in front of a Cognito user pool (Lite tier, no self sign-up, TOTP MFA)
 *   - iCloud app-specific password: SSM Parameter Store SecureString (you create it; free tier)
 *   - OAuth state: DynamoDB, provisioned 1 RCU / 1 WCU (always free), Fernet-encrypted
 *   - Budget alert e-mail on any actual spend
 *
 * No API Gateway, Secrets Manager, NAT, VPC or KMS customer keys: those are not always-free.
 */
export class IcloudMcpStack extends Stack {
  constructor(scope: Construct, id: string, props?: StackProps) {
    super(scope, id, props);

    const ctx = (key: string, fallback?: string) => {
      const v = this.node.tryGetContext(key);
      return v === undefined || v === null || v === "" ? fallback : String(v);
    };
    const readOnly = ctx("readOnly", "true")!;
    const timezone = ctx("timezone", "UTC")!;
    const layerVersion = ctx("webAdapterLayerVersion", "30")!;
    const domainPrefix = ctx("cognitoDomainPrefix", `icloud-mcp-${this.account}`)!;
    const alertEmail = ctx("alertEmail");
    const reservedConcurrency = ctx("reservedConcurrency");

    const functionName = "icloud-mcp-server";
    const icloudParamName = "/icloud-mcp/icloud-credentials"; // SecureString, created by you
    const configParamName = "/icloud-mcp/config"; // String, created by this stack

    // --- OAuth state (client registrations, encrypted tokens) ---
    const table = new dynamodb.Table(this, "OAuthState", {
      partitionKey: { name: "collection", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "key", type: dynamodb.AttributeType.STRING },
      timeToLiveAttribute: "ttl",
      billingMode: dynamodb.BillingMode.PROVISIONED,
      readCapacity: 1,
      writeCapacity: 1,
      removalPolicy: RemovalPolicy.DESTROY,
    });

    // --- The MCP server ---
    const logGroup = new logs.LogGroup(this, "ServerLogs", {
      logGroupName: `/aws/lambda/${functionName}`,
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: RemovalPolicy.DESTROY,
    });

    const fn = new lambda.Function(this, "Server", {
      functionName,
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
      memorySize: 512, // new-account (Free plan) maximum
      timeout: Duration.seconds(60),
      logGroup,
      reservedConcurrentExecutions: reservedConcurrency ? Number(reservedConcurrency) : undefined,
      environment: {
        AWS_LAMBDA_EXEC_WRAPPER: "/opt/bootstrap",
        AWS_LWA_PORT: "8080",
        AWS_LWA_READINESS_CHECK_PATH: "/health",
        ICLOUD_PARAM_NAME: icloudParamName,
        CONFIG_PARAM_NAME: configParamName,
        OAUTH_TABLE_NAME: table.tableName,
        ICLOUD_READ_ONLY: readOnly,
        ICLOUD_ENABLED_CATEGORIES: "calendar,contacts,email",
        DEFAULT_TIMEZONE: timezone,
        LOG_LEVEL: "INFO",
      },
    });

    // OAuth is enforced by the app itself (every /mcp request needs a Cognito-backed token).
    // Keep one instance warm: a cold start takes ~6 s, longer than Claude waits when it lists a
    // connector's tools at the start of a chat or scheduled task (the connector is then missing).
    // ~10,800 invocations/month each, within the EventBridge Scheduler (14M) and Lambda (1M) free tiers.
    new scheduler.Schedule(this, "KeepWarm", {
      description: `Keeps ${functionName} warm so Claude doesn't time out on a cold start`,
      schedule: scheduler.ScheduleExpression.rate(Duration.minutes(4)),
      target: new schedulerTargets.LambdaInvoke(fn, {
        input: scheduler.ScheduleTargetInput.fromObject({ source: "keep-warm" }),
        retryAttempts: 0,
        maxEventAge: Duration.minutes(1),
      }),
    });

    const fnUrl = fn.addFunctionUrl({ authType: lambda.FunctionUrlAuthType.NONE });

    // --- Cognito: who may use the connector (only users you create) ---
    const userPool = new cognito.UserPool(this, "Users", {
      featurePlan: cognito.FeaturePlan.LITE,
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
        callbackUrls: [`${fnUrl.url}auth/callback`], // fnUrl.url ends with "/"
      },
      supportedIdentityProviders: [cognito.UserPoolClientIdentityProvider.COGNITO],
      accessTokenValidity: Duration.hours(1),
      idTokenValidity: Duration.hours(1),
      refreshTokenValidity: Duration.days(30),
    });

    // Non-secret IDs for the server (read at cold start, which avoids a dependency cycle).
    new ssm.StringParameter(this, "ServerConfig", {
      parameterName: configParamName,
      stringValue: Stack.of(this).toJsonString({
        user_pool_id: userPool.userPoolId,
        client_id: appClient.userPoolClientId,
      }),
    });

    // --- Permissions (ARNs built from names so nothing depends on the function itself) ---
    table.grantReadWriteData(fn);
    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["dynamodb:DescribeTable", "dynamodb:DescribeTimeToLive"],
        resources: [table.tableArn],
      }),
    );
    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["ssm:GetParameter"],
        resources: [
          `arn:aws:ssm:${this.region}:${this.account}:parameter${icloudParamName}`,
          `arn:aws:ssm:${this.region}:${this.account}:parameter${configParamName}`,
        ],
      }),
    );
    // SecureString uses the AWS managed key aws/ssm (free); decrypt only via SSM.
    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Decrypt"],
        resources: [`arn:aws:kms:${this.region}:${this.account}:alias/aws/ssm`, `arn:aws:kms:${this.region}:${this.account}:key/*`],
        conditions: { StringEquals: { "kms:ViaService": `ssm.${this.region}.amazonaws.com` } },
      }),
    );
    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["cognito-idp:DescribeUserPoolClient"],
        resources: [userPool.userPoolArn],
      }),
    );
    fn.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["lambda:GetFunctionUrlConfig"],
        resources: [`arn:aws:lambda:${this.region}:${this.account}:function:${functionName}`],
      }),
    );

    // --- Cost guard: e-mail on any actual spend (2 budgets per account are free) ---
    if (alertEmail) {
      new budgets.CfnBudget(this, "ZeroSpendBudget", {
        budget: {
          budgetName: "icloud-mcp-zero-spend",
          budgetType: "COST",
          timeUnit: "MONTHLY",
          budgetLimit: { amount: 1, unit: "USD" },
        },
        notificationsWithSubscribers: [
          {
            notification: {
              notificationType: "ACTUAL",
              comparisonOperator: "GREATER_THAN",
              threshold: 1, // percent of $1 = $0.01
              thresholdType: "PERCENTAGE",
            },
            subscribers: [{ subscriptionType: "EMAIL", address: alertEmail }],
          },
        ],
      });
    } else {
      Annotations.of(this).addWarning("No -c alertEmail=... given: no budget alert on spend will be created.");
    }

    // --- What you need next ---
    new CfnOutput(this, "McpServerUrl", {
      value: `${fnUrl.url}mcp`,
      description: "Paste into Claude: Settings > Connectors > Add custom connector",
    });
    new CfnOutput(this, "IcloudParameterName", {
      value: icloudParamName,
      description: "Create this SecureString with {email, app_specific_password}",
    });
    new CfnOutput(this, "UserPoolId", {
      value: userPool.userPoolId,
      description: "Create your login user here (admin-create-user)",
    });
    new CfnOutput(this, "LoginDomain", { value: domain.baseUrl() });
  }
}
