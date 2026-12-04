#!/usr/bin/env node
import { App } from "aws-cdk-lib";
import { IcloudMcpStack } from "../lib/icloud-mcp-stack";

const app = new App();
new IcloudMcpStack(app, "IcloudMcp", {
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: process.env.CDK_DEFAULT_REGION },
});
