export const Config = {
  appName: 'oidc-test',
  /** DynamoDB sessions table name */
  sessionTableName: 'oidc-test-sessions',
  /** Secrets Manager secret name for Okta configuration */
  secretName: 'oidc-test/okta-config',
  /** Path to compiled BFF JAR (relative to infra/) */
  bffJarPath: '../backend/target/auth-bff.jar',
  /** Path to compiled Authorizer JAR (relative to infra/) */
  authorizerJarPath: '../authorizer/target/session-authorizer.jar',
  /** Path to Next.js static export (relative to infra/) */
  frontendBuildPath: '../frontend/out',
  /** Session TTL in seconds */
  sessionTtlSeconds: 3600,
} as const;
