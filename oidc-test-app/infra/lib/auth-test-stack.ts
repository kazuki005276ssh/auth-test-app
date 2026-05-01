import * as cdk from 'aws-cdk-lib';
import { Construct } from 'constructs';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as secretsmanager from 'aws-cdk-lib/aws-secretsmanager';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as apigwv2 from 'aws-cdk-lib/aws-apigatewayv2';
import * as apigwv2integrations from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as apigwv2authorizers from 'aws-cdk-lib/aws-apigatewayv2-authorizers';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as s3deploy from 'aws-cdk-lib/aws-s3-deployment';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Config } from './config';

export class OidcTestStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // =========================================================
    // 1. DynamoDB: Session Store
    //    - PK: sessionId (UUID) for user sessions
    //    - PK: "pkce_<state>" for PKCE state storage (5-min TTL)
    //    - GSI: sid-index for Front-Channel Logout (sid → sessionId lookup)
    // =========================================================
    const sessionsTable = new dynamodb.Table(this, 'SessionsTable', {
      tableName: Config.sessionTableName,
      partitionKey: { name: 'sessionId', type: dynamodb.AttributeType.STRING },
      timeToLiveAttribute: 'ttl',
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      pointInTimeRecovery: false,
    });

    // GSI for Front-Channel Logout: lookup sessions by Okta session ID (sid)
    sessionsTable.addGlobalSecondaryIndex({
      indexName: 'sid-index',
      partitionKey: { name: 'sid', type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.KEYS_ONLY,
    });

    // =========================================================
    // 2. Secrets Manager: Okta OIDC Configuration
    //    Update the values BEFORE running cdk deploy.
    //    Required fields:
    //      clientId, clientSecret, issuerUrl,
    //      redirectUri, frontChannelLogoutUri, postLogoutRedirectUri
    // =========================================================
    const oktaSecret = new secretsmanager.Secret(this, 'OktaConfig', {
      secretName: Config.secretName,
      description: 'Okta OIDC configuration for OIDC test app',
      secretObjectValue: {
        clientId: cdk.SecretValue.unsafePlainText('REPLACE_WITH_OKTA_CLIENT_ID'),
        clientSecret: cdk.SecretValue.unsafePlainText('REPLACE_WITH_OKTA_CLIENT_SECRET'),
        // Okta org authorization server (or custom AS)
        issuerUrl: cdk.SecretValue.unsafePlainText('https://REPLACE.okta.com/oauth2/default'),
        // Must match Okta app's redirect URI setting
        redirectUri: cdk.SecretValue.unsafePlainText('https://REPLACE_CLOUDFRONT_DOMAIN/auth/callback'),
        // Must match Okta app's front-channel logout URI setting
        frontChannelLogoutUri: cdk.SecretValue.unsafePlainText('https://REPLACE_CLOUDFRONT_DOMAIN/auth/frontchannel-logout'),
        // Where to redirect after Okta logout
        postLogoutRedirectUri: cdk.SecretValue.unsafePlainText('https://REPLACE_CLOUDFRONT_DOMAIN'),
      },
    });

    // =========================================================
    // 3. Lambda BFF (Java 21 + Spring Boot)
    //    Handles OIDC flow: login, callback, logout, frontchannel-logout, /api/me
    // =========================================================
    const bffLambda = new lambda.Function(this, 'BffLambda', {
      functionName: `${Config.appName}-bff`,
      runtime: lambda.Runtime.JAVA_21,
      // StreamLambdaHandler is the entry point (aws-serverless-java-container)
      handler: 'com.example.authbff.StreamLambdaHandler',
      code: lambda.Code.fromAsset(Config.bffJarPath),
      memorySize: 512,
      timeout: cdk.Duration.seconds(30),
      environment: {
        SESSION_TABLE_NAME: sessionsTable.tableName,
        SECRET_ARN: oktaSecret.secretArn,
        SPRING_PROFILES_ACTIVE: 'lambda',
      },
      description: 'OIDC BFF: handles OIDC authentication flow and session management',
    });

    sessionsTable.grantReadWriteData(bffLambda);
    oktaSecret.grantRead(bffLambda);

    // =========================================================
    // 4. Lambda Authorizer (Java 21, lightweight)
    //    Validates session cookie against DynamoDB.
    //    Used for protected /api/* routes.
    // =========================================================
    const authorizerLambda = new lambda.Function(this, 'AuthorizerLambda', {
      functionName: `${Config.appName}-authorizer`,
      runtime: lambda.Runtime.JAVA_21,
      handler: 'com.example.authorizer.SessionAuthorizer::handleRequest',
      code: lambda.Code.fromAsset(Config.authorizerJarPath),
      memorySize: 256,
      timeout: cdk.Duration.seconds(10),
      environment: {
        SESSION_TABLE_NAME: sessionsTable.tableName,
      },
      description: 'Session authorizer: validates sessionId cookie against DynamoDB',
    });

    sessionsTable.grantReadData(authorizerLambda);

    // =========================================================
    // 5. API Gateway HTTP API
    //    All routes are proxied to the BFF Lambda.
    //    /api/* routes require the Lambda Authorizer.
    //    Note: CORS is not configured here because all browser requests
    //    go through CloudFront (same-origin from browser perspective).
    // =========================================================
    const httpApi = new apigwv2.HttpApi(this, 'HttpApi', {
      apiName: `${Config.appName}-api`,
      description: 'OIDC Test App - BFF API',
    });

    const bffIntegration = new apigwv2integrations.HttpLambdaIntegration(
      'BffIntegration',
      bffLambda,
      { payloadFormatVersion: apigwv2.PayloadFormatVersion.VERSION_1_0 },
    );

    // Lambda Authorizer using HTTP API v2 simple response format
    // Identity source: Cookie header (sessionId cookie)
    const sessionAuthorizer = new apigwv2authorizers.HttpLambdaAuthorizer(
      'SessionAuthorizer',
      authorizerLambda,
      {
        responseTypes: [apigwv2authorizers.HttpLambdaResponseType.SIMPLE],
        identitySource: ['$request.header.Cookie'],
        // No caching: session could be invalidated by Front-Channel Logout at any time
        resultsCacheTtl: cdk.Duration.seconds(0),
        authorizerName: 'SessionAuthorizer',
      },
    );

    // Auth routes (public - no authorizer)
    httpApi.addRoutes({ path: '/auth/login',              methods: [apigwv2.HttpMethod.GET],  integration: bffIntegration });
    httpApi.addRoutes({ path: '/auth/callback',           methods: [apigwv2.HttpMethod.GET],  integration: bffIntegration });
    httpApi.addRoutes({ path: '/auth/logout',             methods: [apigwv2.HttpMethod.POST], integration: bffIntegration });
    // Front-Channel Logout endpoint: Okta calls this via iframe when SLO is triggered
    httpApi.addRoutes({ path: '/auth/frontchannel-logout', methods: [apigwv2.HttpMethod.GET], integration: bffIntegration });

    // Protected API routes (require valid session cookie)
    httpApi.addRoutes({
      path: '/api/{proxy+}',
      methods: [apigwv2.HttpMethod.GET, apigwv2.HttpMethod.POST],
      integration: bffIntegration,
      authorizer: sessionAuthorizer,
    });

    // =========================================================
    // 6. S3 Bucket: Frontend (Next.js static export)
    //    Private bucket, accessible only via CloudFront OAC.
    // =========================================================
    const frontendBucket = new s3.Bucket(this, 'FrontendBucket', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });

    // =========================================================
    // 7. CloudFront: CDN + Routing
    //    Behaviors:
    //      /auth/* → API Gateway (BFF)
    //      /api/*  → API Gateway (BFF)
    //      /*      → S3 (Next.js SPA)
    // =========================================================
    const oac = new cloudfront.S3OriginAccessControl(this, 'FrontendOAC', {
      description: `OAC for ${Config.appName} frontend`,
      signing: cloudfront.Signing.SIGV4_NO_OVERRIDE,
    });

    const apiOrigin = new origins.HttpOrigin(
      `${httpApi.apiId}.execute-api.${this.region}.amazonaws.com`,
      { protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY },
    );

    // Cache policy for API routes: no caching (auth state changes frequently)
    const noCachePolicy = cloudfront.CachePolicy.CACHING_DISABLED;

    // Origin request policy: forward all headers/cookies to API Gateway
    const apiOriginRequestPolicy = cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER;

    const distribution = new cloudfront.Distribution(this, 'Distribution', {
      comment: `${Config.appName} - OIDC SSO/SLO test app`,
      defaultBehavior: {
        // Default: serve from S3 (Next.js SPA)
        origin: origins.S3BucketOrigin.withOriginAccessControl(frontendBucket, {
          originAccessControl: oac,
        }),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED,
        allowedMethods: cloudfront.AllowedMethods.ALLOW_GET_HEAD,
        compress: true,
      },
      additionalBehaviors: {
        // /auth/* → API Gateway BFF (login, callback, logout, frontchannel-logout)
        '/auth/*': {
          origin: apiOrigin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          cachePolicy: noCachePolicy,
          allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
          originRequestPolicy: apiOriginRequestPolicy,
        },
        // /api/* → API Gateway BFF (protected API endpoints)
        '/api/*': {
          origin: apiOrigin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          cachePolicy: noCachePolicy,
          allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
          originRequestPolicy: apiOriginRequestPolicy,
        },
      },
      // SPA routing: serve index.html for 403/404 (client-side routing)
      errorResponses: [
        { httpStatus: 403, responseHttpStatus: 200, responsePagePath: '/index.html', ttl: cdk.Duration.seconds(0) },
        { httpStatus: 404, responseHttpStatus: 200, responsePagePath: '/index.html', ttl: cdk.Duration.seconds(0) },
      ],
      defaultRootObject: 'index.html',
      minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
    });

    // Grant CloudFront OAC access to S3
    frontendBucket.addToResourcePolicy(new iam.PolicyStatement({
      effect: iam.Effect.ALLOW,
      actions: ['s3:GetObject'],
      resources: [frontendBucket.arnForObjects('*')],
      principals: [new iam.ServicePrincipal('cloudfront.amazonaws.com')],
      conditions: {
        StringEquals: {
          'AWS:SourceArn': `arn:aws:cloudfront::${this.account}:distribution/${distribution.distributionId}`,
        },
      },
    }));

    // Deploy Next.js static build to S3 and invalidate CloudFront cache
    new s3deploy.BucketDeployment(this, 'FrontendDeployment', {
      sources: [s3deploy.Source.asset(Config.frontendBuildPath)],
      destinationBucket: frontendBucket,
      distribution,
      distributionPaths: ['/*'],
      memoryLimit: 256,
    });

    // =========================================================
    // Outputs
    // =========================================================
    new cdk.CfnOutput(this, 'CloudFrontDomain', {
      value: `https://${distribution.distributionDomainName}`,
      description: 'CloudFront URL - use this as the app base URL',
      exportName: `${Config.appName}-cloudfront-url`,
    });

    new cdk.CfnOutput(this, 'OktaSecretArn', {
      value: oktaSecret.secretArn,
      description: 'Secrets Manager ARN - update Okta values here before deploying',
      exportName: `${Config.appName}-okta-secret-arn`,
    });

    new cdk.CfnOutput(this, 'SessionsTableName', {
      value: sessionsTable.tableName,
      description: 'DynamoDB sessions table name',
    });

    new cdk.CfnOutput(this, 'SetupInstructions', {
      value: [
        '1. Update Okta secret values: aws secretsmanager update-secret --secret-id ' + Config.secretName,
        '2. Register redirect URIs in Okta app: https://<CloudFrontDomain>/auth/callback',
        '3. Register front-channel logout URI: https://<CloudFrontDomain>/auth/frontchannel-logout',
        '4. Register post-logout redirect URI: https://<CloudFrontDomain>',
      ].join(' | '),
      description: 'Setup steps after deployment',
    });
  }
}
