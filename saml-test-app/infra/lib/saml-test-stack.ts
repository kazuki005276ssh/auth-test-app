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

export class SamlTestStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // =========================================================
    // 1. DynamoDB: Session Store
    //    - PK: sessionId (UUID) for user sessions
    //    - PK: "samlReq_<requestId>" for SAML request state (5-min TTL)
    //    - GSI: sessionIndex-index for SLO (NameID/SessionIndex → sessionId)
    // =========================================================
    const sessionsTable = new dynamodb.Table(this, 'SessionsTable', {
      tableName: Config.sessionTableName,
      partitionKey: { name: 'sessionId', type: dynamodb.AttributeType.STRING },
      timeToLiveAttribute: 'ttl',
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      pointInTimeRecovery: false,
    });

    // GSI for SLO: lookup sessions by SAML SessionIndex
    // Okta sends NameID + SessionIndex in LogoutRequest to identify the session
    sessionsTable.addGlobalSecondaryIndex({
      indexName: 'sessionIndex-index',
      partitionKey: { name: 'sessionIndex', type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.KEYS_ONLY,
    });

    // =========================================================
    // 2. Secrets Manager: SAML SP + Okta IdP Configuration
    //
    //    Required fields (update BEFORE deploying):
    //      spEntityId          - SP entity ID (= app base URL e.g. https://<cloudfront>)
    //      spAcsUrl            - AssertionConsumerService URL
    //      spSloUrl            - Single Logout Service URL
    //      idpEntityId         - Okta entity ID (from Okta SAML metadata)
    //      idpSsoUrl           - Okta SSO URL (from Okta SAML metadata)
    //      idpSloUrl           - Okta SLO URL (from Okta SAML metadata)
    //      idpCertificate      - Okta signing certificate (PEM, without headers)
    //      spPrivateKeyPem     - SP private key (PKCS#8 PEM)
    //      spCertificatePem    - SP self-signed certificate (PEM)
    //      postLogoutRedirectUri - Where to redirect after SLO completes
    // =========================================================
    const samlSecret = new secretsmanager.Secret(this, 'SamlConfig', {
      secretName: Config.secretName,
      description: 'SAML SP and Okta IdP configuration for SAML test app',
      secretObjectValue: {
        spEntityId: cdk.SecretValue.unsafePlainText('https://REPLACE_CLOUDFRONT_DOMAIN'),
        spAcsUrl: cdk.SecretValue.unsafePlainText('https://REPLACE_CLOUDFRONT_DOMAIN/saml/acs'),
        spSloUrl: cdk.SecretValue.unsafePlainText('https://REPLACE_CLOUDFRONT_DOMAIN/saml/slo'),
        idpEntityId: cdk.SecretValue.unsafePlainText('http://www.okta.com/REPLACE_APP_ID'),
        idpSsoUrl: cdk.SecretValue.unsafePlainText('https://REPLACE.okta.com/app/REPLACE_APP_ID/sso/saml'),
        idpSloUrl: cdk.SecretValue.unsafePlainText('https://REPLACE.okta.com/app/REPLACE_APP_ID/slo/saml'),
        idpCertificate: cdk.SecretValue.unsafePlainText('REPLACE_OKTA_SIGNING_CERT_BASE64_NO_HEADERS'),
        spPrivateKeyPem: cdk.SecretValue.unsafePlainText('REPLACE_SP_PRIVATE_KEY_PKCS8_PEM'),
        spCertificatePem: cdk.SecretValue.unsafePlainText('REPLACE_SP_CERTIFICATE_PEM'),
        postLogoutRedirectUri: cdk.SecretValue.unsafePlainText('https://REPLACE_CLOUDFRONT_DOMAIN'),
      },
    });

    // =========================================================
    // 3. Lambda BFF (Java 21 + Spring Boot + OpenSAML 4.x)
    //    Memory: 512MB (Spring Boot + OpenSAML initialization overhead)
    // =========================================================
    const bffLambda = new lambda.Function(this, 'BffLambda', {
      functionName: `${Config.appName}-bff`,
      runtime: lambda.Runtime.JAVA_21,
      handler: 'com.example.samlbff.StreamLambdaHandler',
      code: lambda.Code.fromAsset(Config.bffJarPath),
      memorySize: 512,
      timeout: cdk.Duration.seconds(30),
      environment: {
        SESSION_TABLE_NAME: sessionsTable.tableName,
        SECRET_ARN: samlSecret.secretArn,
        SPRING_PROFILES_ACTIVE: 'lambda',
      },
      description: 'SAML SP BFF: handles SAML SSO/SLO flow with OpenSAML',
    });

    sessionsTable.grantReadWriteData(bffLambda);
    samlSecret.grantRead(bffLambda);

    // =========================================================
    // 4. Lambda Authorizer (same cookie-based pattern as OIDC app)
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
    //    Routes: /auth/* (SSO/SLO initiation), /saml/* (Okta callbacks), /api/*
    // =========================================================
    const httpApi = new apigwv2.HttpApi(this, 'HttpApi', {
      apiName: `${Config.appName}-api`,
      description: 'SAML Test App - BFF API',
    });

    const bffIntegration = new apigwv2integrations.HttpLambdaIntegration(
      'BffIntegration',
      bffLambda,
      { payloadFormatVersion: apigwv2.PayloadFormatVersion.VERSION_1_0 },
    );

    const sessionAuthorizer = new apigwv2authorizers.HttpLambdaAuthorizer(
      'SessionAuthorizer',
      authorizerLambda,
      {
        responseTypes: [apigwv2authorizers.HttpLambdaResponseType.SIMPLE],
        identitySource: ['$request.header.Cookie'],
        resultsCacheTtl: cdk.Duration.seconds(0),
        authorizerName: 'SessionAuthorizer',
      },
    );

    // SP-initiated SSO: redirect to Okta with SAMLAuthnRequest
    httpApi.addRoutes({ path: '/auth/login',     methods: [apigwv2.HttpMethod.GET],  integration: bffIntegration });
    // SP-initiated SLO: build LogoutRequest and redirect to Okta
    httpApi.addRoutes({ path: '/auth/logout',    methods: [apigwv2.HttpMethod.POST], integration: bffIntegration });

    // SAML ACS: receives SAMLResponse from Okta (HTTP POST binding)
    httpApi.addRoutes({ path: '/saml/acs',       methods: [apigwv2.HttpMethod.POST], integration: bffIntegration });

    // SAML SLO: receives LogoutRequest or LogoutResponse from Okta
    //   GET: HTTP Redirect binding (typical for SLO)
    //   POST: HTTP POST binding (alternate)
    httpApi.addRoutes({ path: '/saml/slo',       methods: [apigwv2.HttpMethod.GET, apigwv2.HttpMethod.POST], integration: bffIntegration });

    // SP Metadata: used for Okta SAML app setup
    httpApi.addRoutes({ path: '/saml/metadata',  methods: [apigwv2.HttpMethod.GET],  integration: bffIntegration });

    // Protected API routes
    httpApi.addRoutes({
      path: '/api/{proxy+}',
      methods: [apigwv2.HttpMethod.GET, apigwv2.HttpMethod.POST],
      integration: bffIntegration,
      authorizer: sessionAuthorizer,
    });

    // =========================================================
    // 6. S3 + 7. CloudFront
    // =========================================================
    const frontendBucket = new s3.Bucket(this, 'FrontendBucket', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });

    const oac = new cloudfront.S3OriginAccessControl(this, 'FrontendOAC', {
      description: `OAC for ${Config.appName} frontend`,
      signing: cloudfront.Signing.SIGV4_NO_OVERRIDE,
    });

    const apiOrigin = new origins.HttpOrigin(
      `${httpApi.apiId}.execute-api.${this.region}.amazonaws.com`,
      { protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY },
    );

    const noCachePolicy = cloudfront.CachePolicy.CACHING_DISABLED;

    const distribution = new cloudfront.Distribution(this, 'Distribution', {
      comment: `${Config.appName} - SAML SSO/SLO test app`,
      defaultBehavior: {
        origin: origins.S3BucketOrigin.withOriginAccessControl(frontendBucket, {
          originAccessControl: oac,
        }),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED,
        allowedMethods: cloudfront.AllowedMethods.ALLOW_GET_HEAD,
        compress: true,
      },
      additionalBehaviors: {
        // /auth/* → SP-initiated SSO/SLO
        '/auth/*': {
          origin: apiOrigin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          cachePolicy: noCachePolicy,
          allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
          originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
        },
        // /saml/* → SAML callbacks (ACS, SLO, Metadata)
        '/saml/*': {
          origin: apiOrigin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          cachePolicy: noCachePolicy,
          allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
          originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
        },
        // /api/* → Protected API
        '/api/*': {
          origin: apiOrigin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          cachePolicy: noCachePolicy,
          allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
          originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
        },
      },
      errorResponses: [
        { httpStatus: 403, responseHttpStatus: 200, responsePagePath: '/index.html', ttl: cdk.Duration.seconds(0) },
        { httpStatus: 404, responseHttpStatus: 200, responsePagePath: '/index.html', ttl: cdk.Duration.seconds(0) },
      ],
      defaultRootObject: 'index.html',
      minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
    });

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
      description: 'CloudFront URL - use as SP EntityID and base URL',
      exportName: `${Config.appName}-cloudfront-url`,
    });

    new cdk.CfnOutput(this, 'SamlSecretArn', {
      value: samlSecret.secretArn,
      description: 'Secrets Manager ARN - update SAML values before deploying',
      exportName: `${Config.appName}-saml-secret-arn`,
    });

    new cdk.CfnOutput(this, 'SpMetadataUrl', {
      value: `https://${distribution.distributionDomainName}/saml/metadata`,
      description: 'SP Metadata URL - import into Okta for app setup',
    });

    new cdk.CfnOutput(this, 'SetupInstructions', {
      value: [
        '1. Generate SP key pair: openssl req -x509 -newkey rsa:2048 -keyout sp.key -out sp.crt -days 3650 -nodes',
        '2. Update secret: aws secretsmanager update-secret --secret-id ' + Config.secretName,
        '3. Create Okta SAML App, import SP Metadata from /saml/metadata',
        '4. Copy IdP metadata from Okta into the secret (idpEntityId, idpSsoUrl, idpSloUrl, idpCertificate)',
        '5. Enable SLO in Okta app settings',
      ].join(' | '),
      description: 'Setup steps after deployment',
    });
  }
}
