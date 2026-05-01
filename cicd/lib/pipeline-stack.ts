import * as cdk from 'aws-cdk-lib';
import { Construct } from 'constructs';
import * as codepipeline from 'aws-cdk-lib/aws-codepipeline';
import * as codepipeline_actions from 'aws-cdk-lib/aws-codepipeline-actions';
import * as codebuild from 'aws-cdk-lib/aws-codebuild';
import * as codecommit from 'aws-cdk-lib/aws-codecommit';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as s3 from 'aws-cdk-lib/aws-s3';

/**
 * CI/CD Pipeline for sandbox-auth-test-app.
 *
 * Pipeline stages (mirrors the existing vkk-cdk-ci pattern):
 *
 *  Source → Build (parallel) → Deploy
 *
 *  Build:
 *    - BuildOidcBackend : Maven build + test OIDC BFF + Authorizer JAR
 *    - BuildSamlBackend : Maven build + test SAML BFF + Authorizer JAR
 *    - BuildFrontends   : npm build OIDC + SAML Next.js frontends
 *
 *  Deploy:
 *    - CdkDeploy : restore artifacts to expected paths → cdk deploy (OIDC + SAML stacks)
 *
 * CodeBuild images:
 *   - Backend builds : STANDARD_7_0 (Corretto 21 available)
 *   - CDK deploy     : STANDARD_7_0 (Node.js 20 + Java 21)
 *
 * IAM: CodeBuild role has AdministratorAccess (sandbox environment).
 * CDK bootstrap must have been run before first deploy.
 */
export class PipelineStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // ── Artifact bucket ──────────────────────────────────────────────────────
    const artifactBucket = new s3.Bucket(this, 'ArtifactBucket', {
      bucketName: `sandbox-auth-test-artifacts-${this.account}`,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
      lifecycleRules: [{ expiration: cdk.Duration.days(30) }],
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
    });

    // ── CodeBuild IAM role ────────────────────────────────────────────────────
    // AdministratorAccess is appropriate for a sandbox environment where CDK
    // needs to create IAM roles, Lambda, API GW, CloudFront, DynamoDB, S3, etc.
    const buildRole = new iam.Role(this, 'BuildRole', {
      roleName: 'sandbox-auth-test-codebuild-role',
      assumedBy: new iam.ServicePrincipal('codebuild.amazonaws.com'),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('AdministratorAccess'),
      ],
    });

    // ── CodeBuild projects ────────────────────────────────────────────────────

    const commonEnv: codebuild.BuildEnvironment = {
      buildImage: codebuild.LinuxBuildImage.STANDARD_7_0,
      computeType: codebuild.ComputeType.SMALL,
    };

    // OIDC backend: Maven build + unit tests
    const oidcBuildProject = new codebuild.PipelineProject(this, 'OidcBuildProject', {
      projectName: 'sandbox-auth-test-oidc-build',
      role: buildRole,
      environment: commonEnv,
      buildSpec: codebuild.BuildSpec.fromSourceFilename('buildspec/oidc-backend.yml'),
      description: 'Build OIDC BFF JAR and Authorizer JAR (Maven + JUnit)',
      timeout: cdk.Duration.minutes(15),
    });

    // SAML backend: Maven build + unit tests
    const samlBuildProject = new codebuild.PipelineProject(this, 'SamlBuildProject', {
      projectName: 'sandbox-auth-test-saml-build',
      role: buildRole,
      environment: commonEnv,
      buildSpec: codebuild.BuildSpec.fromSourceFilename('buildspec/saml-backend.yml'),
      description: 'Build SAML BFF JAR and Authorizer JAR (Maven + JUnit)',
      timeout: cdk.Duration.minutes(20), // OpenSAML download from Shibboleth Nexus
    });

    // Frontends: npm build both Next.js apps
    const frontendBuildProject = new codebuild.PipelineProject(this, 'FrontendBuildProject', {
      projectName: 'sandbox-auth-test-frontend-build',
      role: buildRole,
      environment: {
        ...commonEnv,
        computeType: codebuild.ComputeType.SMALL,
      },
      buildSpec: codebuild.BuildSpec.fromSourceFilename('buildspec/frontends.yml'),
      description: 'Build OIDC and SAML Next.js frontends (npm run build)',
      timeout: cdk.Duration.minutes(10),
    });

    // CDK deploy: restore artifacts + cdk deploy both stacks
    const cdkDeployProject = new codebuild.PipelineProject(this, 'CdkDeployProject', {
      projectName: 'sandbox-auth-test-cdk-deploy',
      role: buildRole,
      environment: {
        buildImage: codebuild.LinuxBuildImage.STANDARD_7_0,
        computeType: codebuild.ComputeType.MEDIUM,  // CDK synth can be memory-intensive
      },
      buildSpec: codebuild.BuildSpec.fromSourceFilename('buildspec/cdk-deploy.yml'),
      description: 'CDK deploy OIDC and SAML stacks (restores JARs + frontend artifacts)',
      timeout: cdk.Duration.minutes(30),
    });

    // ── Pipeline ──────────────────────────────────────────────────────────────
    const pipeline = new codepipeline.Pipeline(this, 'Pipeline', {
      pipelineName: 'sandbox-auth-test-ci',
      artifactBucket,
      pipelineType: codepipeline.PipelineType.V2,
      restartExecutionOnUpdate: false,
    });

    // ── Stage 1: Source ───────────────────────────────────────────────────────
    const sourceOutput = new codepipeline.Artifact('Source');

    const repo = codecommit.Repository.fromRepositoryName(
      this, 'AppRepo', 'sandbox-auth-test-app',
    );

    pipeline.addStage({
      stageName: 'Source',
      actions: [
        new codepipeline_actions.CodeCommitSourceAction({
          actionName: 'Source',
          repository: repo,
          output: sourceOutput,
          branch: 'main',
          trigger: codepipeline_actions.CodeCommitTrigger.EVENTS,
          codeBuildCloneOutput: false,
        }),
      ],
    });

    // ── Stage 2: Build (3 parallel actions) ──────────────────────────────────
    const oidcBuildOutput     = new codepipeline.Artifact('OidcBuild');
    const samlBuildOutput     = new codepipeline.Artifact('SamlBuild');
    const frontendBuildOutput = new codepipeline.Artifact('FrontendBuild');

    pipeline.addStage({
      stageName: 'Build',
      actions: [
        new codepipeline_actions.CodeBuildAction({
          actionName: 'BuildOidcBackend',
          project: oidcBuildProject,
          input: sourceOutput,
          outputs: [oidcBuildOutput],
          runOrder: 1,
        }),
        new codepipeline_actions.CodeBuildAction({
          actionName: 'BuildSamlBackend',
          project: samlBuildProject,
          input: sourceOutput,
          outputs: [samlBuildOutput],
          runOrder: 1,
        }),
        new codepipeline_actions.CodeBuildAction({
          actionName: 'BuildFrontends',
          project: frontendBuildProject,
          input: sourceOutput,
          outputs: [frontendBuildOutput],
          runOrder: 1,
        }),
      ],
    });

    // ── Stage 3: Deploy ───────────────────────────────────────────────────────
    // All build artifacts are passed as extra inputs to the CDK deploy project.
    // The buildspec restores them to the paths CDK expects before running cdk deploy.
    pipeline.addStage({
      stageName: 'Deploy',
      actions: [
        new codepipeline_actions.CodeBuildAction({
          actionName: 'CdkDeploy',
          project: cdkDeployProject,
          input: sourceOutput,
          extraInputs: [oidcBuildOutput, samlBuildOutput, frontendBuildOutput],
          runOrder: 1,
        }),
      ],
    });

    // ── Outputs ───────────────────────────────────────────────────────────────
    new cdk.CfnOutput(this, 'PipelineName', {
      value: pipeline.pipelineName,
      description: 'CodePipeline name',
    });
    new cdk.CfnOutput(this, 'PipelineArn', {
      value: pipeline.pipelineArn,
      description: 'CodePipeline ARN',
    });
    new cdk.CfnOutput(this, 'ArtifactBucketName', {
      value: artifactBucket.bucketName,
      description: 'S3 bucket for pipeline artifacts',
    });
  }
}
