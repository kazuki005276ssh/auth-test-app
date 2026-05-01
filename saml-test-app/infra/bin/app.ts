#!/usr/bin/env node
import 'source-map-support/register';
import * as cdk from 'aws-cdk-lib';
import { SamlTestStack } from '../lib/saml-test-stack';

const app = new cdk.App();

new SamlTestStack(app, 'SamlTestStack', {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: process.env.CDK_DEFAULT_REGION ?? 'ap-northeast-1',
  },
  description: 'SAML SSO/SLO Test Application - Okta SP verification',
  stackName: 'saml-test-stack',
});
