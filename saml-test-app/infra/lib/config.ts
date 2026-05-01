export const Config = {
  appName: 'saml-test',
  sessionTableName: 'saml-test-sessions',
  secretName: 'saml-test/okta-config',
  bffJarPath: '../backend/target/saml-bff.jar',
  authorizerJarPath: '../authorizer/target/session-authorizer.jar',
  frontendBuildPath: '../frontend/out',
} as const;
