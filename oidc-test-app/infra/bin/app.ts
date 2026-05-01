#!/usr/bin/env node
import 'source-map-support/register';
import * as cdk from 'aws-cdk-lib';
import { OidcTestStack } from '../lib/auth-test-stack';

const app = new cdk.App();

new OidcTestStack(app, 'OidcTestStack', {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: process.env.CDK_DEFAULT_REGION ?? 'ap-northeast-1',
  },
  description: 'OIDC SSO/SLO Test Application - Okta verification',
  stackName: 'oidc-test-stack',
});
