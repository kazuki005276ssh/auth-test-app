# auth-test-app

A pair of test applications for cross-validating SSO and SLO (Single Logout) behavior with Okta as the IdP. The OIDC app and SAML app are deployed independently and federate through the same Okta tenant, allowing you to verify that logging out of one app propagates to the other via Okta's SLO mechanism.

## Repository layout

```
auth-test-app/
├── oidc-test-app/         OIDC RP (OpenID Connect Relying Party)
│   ├── infra/             CDK TypeScript (AWS resources)
│   ├── frontend/          Next.js 15 + React 19 (static export → S3)
│   ├── backend/           Java 21 + Spring Boot 3.4.x BFF Lambda
│   └── authorizer/        Java 21 Lambda Authorizer (cookie validation)
├── saml-test-app/         SAML SP (SAML 2.0 Service Provider)
│   ├── infra/             CDK TypeScript
│   ├── frontend/          Next.js 15 + React 19
│   ├── backend/           Java 21 + Spring Boot 3.4.x + OpenSAML 4.3.2
│   └── authorizer/        Java 21 Lambda Authorizer
├── cicd/                  Internal CodePipeline stack (CodeCommit-based; see "CI/CD pipeline" section)
└── buildspec/             buildspec YAML files used by the CodePipeline
```

## Verification scenarios

### SSO (Single Sign-On)

When a user authenticates with one app, the Okta session is reused so that logging into the other app does not require re-entering credentials.

| # | First login | Then access | Expected outcome |
|---|-------------|-------------|------------------|
| SSO-① | oidc-test-app (OIDC + PKCE) | saml-test-app | SAML SP-initiated SSO triggers an Okta SAML AuthnRequest; Okta detects the existing session and returns an Assertion without prompting. The SAML dashboard appears immediately. |
| SSO-② | saml-test-app (SAML 2.0) | oidc-test-app | OIDC `/auth/login` redirects to Okta `/authorize`; Okta detects the existing session and returns an authorization code without prompting. The OIDC dashboard appears immediately. |

### SLO (Single Logout)

Logging out from one app terminates the Okta session and propagates session termination to the other app.

| # | Logout origin | Propagation path | Expected outcome |
|---|---------------|------------------|------------------|
| SLO-① | oidc-test-app | OIDC RP-Initiated Logout → Okta SLO → SAML LogoutRequest (HTTP POST in iframe) → SAML SP | Both apps' DynamoDB sessions are deleted; both dashboards return to the login screen |
| SLO-② | saml-test-app | SAML LogoutRequest (HTTP Redirect) → Okta SLO → OIDC Front-Channel Logout (GET in iframe) → OIDC RP | Both apps' DynamoDB sessions are deleted; both dashboards return to the login screen |

## Architecture

```mermaid
graph TD
  Browser -->|OIDC App| CF_OIDC["CloudFront (OIDC)"]
  Browser -->|SAML App| CF_SAML["CloudFront (SAML)"]

  CF_OIDC -->|"/*"| S3_OIDC[S3 / Next.js static]
  CF_OIDC -->|"/auth/* /api/*"| APIGW_OIDC["API Gateway (OIDC)"]

  CF_SAML -->|"/*"| S3_SAML[S3 / Next.js static]
  CF_SAML -->|"/auth/* /api/* /saml/*"| APIGW_SAML["API Gateway (SAML)"]

  APIGW_OIDC -->|"/auth/*"| BFF_OIDC["BFF Lambda (OIDC)\nJava 21 / Spring Boot\nPKCE / ID token validation\nFront-Channel Logout"]
  APIGW_OIDC -->|"/api/*"| AZ_OIDC["Authorizer Lambda (OIDC)\nCookie → DynamoDB validation"]
  AZ_OIDC --> BFF_OIDC

  APIGW_SAML -->|"/auth/* /saml/*"| BFF_SAML["BFF Lambda (SAML)\nJava 21 / Spring Boot\nAuthnRequest generation\nAssertion validation / SLO signing"]
  APIGW_SAML -->|"/api/*"| AZ_SAML["Authorizer Lambda (SAML)\nCookie → DynamoDB validation"]
  AZ_SAML --> BFF_SAML

  BFF_OIDC --> DB[("DynamoDB\nPK: sessionId\nGSI: sid-index\nTTL enabled")]
  BFF_SAML --> DB
  AZ_OIDC --> DB
  AZ_SAML --> DB

  BFF_OIDC --> SM["Secrets Manager\noidc-test/okta-config"]
  BFF_SAML --> SM2["Secrets Manager\nsaml-test/okta-config"]

  BFF_OIDC <-->|"OIDC (PKCE/logout)"| Okta["Okta IdP"]
  BFF_SAML <-->|"SAML (AuthnRequest/SLO)"| Okta
```

### SSO authentication flow (OIDC: Authorization Code + PKCE)

```mermaid
sequenceDiagram
  participant U as Browser
  participant BFF as OIDC BFF
  participant Okta

    Note over U,Okta: Phase 1 — Authorization request
    U->>BFF: GET /auth/login
    BFF->>BFF: Generate state and PKCE verifier
    BFF->>BFF: Persist verifier in DynamoDB
    BFF-->>U: 302 to Okta /authorize (with state, code_challenge)

    Note over U,Okta: Phase 2 — User authenticates at Okta
    U->>Okta: GET /authorize
    Okta-->>U: Login form (skipped if Okta session exists)
    U->>Okta: Submit credentials (and MFA if required)
    Okta->>Okta: Create Okta session
    Okta-->>U: 302 back to /auth/callback with code

    Note over U,Okta: Phase 3 — Token exchange and session creation
    U->>BFF: GET /auth/callback (code, state)
    BFF->>BFF: Look up verifier by state
    BFF->>Okta: POST /token (code + verifier)
    Okta-->>BFF: ID token, access token, refresh token
    BFF->>BFF: Validate ID token signature, iss, aud, exp, nonce
    BFF->>BFF: Create DynamoDB session keyed by UUID
    BFF-->>U: 302 to /dashboard, Set-Cookie sessionId
```

**Step-by-step explanation**

1. **Phase 1 — Authorization request**. The user clicks Login. The OIDC BFF generates a random `state` (CSRF defense) and a PKCE `code_verifier`, stores the verifier in DynamoDB under `pkce_<state>` with a 5-minute TTL, and computes `code_challenge = SHA256(code_verifier)`. It then issues a 302 to Okta's `/authorize` endpoint passing `client_id`, `redirect_uri`, `response_type=code`, `scope=openid profile email`, `state`, `code_challenge`, and `code_challenge_method=S256`.
2. **Phase 2 — Okta authentication**. Okta serves the login form (or skips it if a valid Okta session already exists, which is what makes SSO-② work). After successful authentication and any MFA challenges, Okta creates an IdP session and redirects back to the BFF's `/auth/callback` with an authorization code.
3. **Phase 3 — Token exchange and session creation**. The BFF looks up the persisted `code_verifier` by `state`, exchanges the code at Okta's `/token` endpoint with the verifier, validates the returned ID token (signature against Okta's JWKS, plus `iss` / `aud` / `exp` / `nonce` checks), creates a DynamoDB session row keyed by a fresh UUID, and sets a `HttpOnly` `Secure` `SameSite=Lax` cookie containing only that UUID.

### SSO authentication flow (SAML 2.0)

```mermaid
sequenceDiagram
  participant U as Browser
  participant BFF as SAML BFF
  participant Okta

    Note over U,Okta: Phase 1 — AuthnRequest
    U->>BFF: GET /auth/login
    BFF->>BFF: Build SAML AuthnRequest XML
    BFF->>BFF: DEFLATE, Base64, URL-encode
    BFF-->>U: 302 to Okta SSO URL (HTTP Redirect Binding)

    Note over U,Okta: Phase 2 — User authenticates at Okta
    U->>Okta: GET Okta SSO endpoint
    Okta-->>U: Login form (skipped if Okta session exists)
    U->>Okta: Submit credentials (and MFA if required)
    Okta->>Okta: Create Okta session
    Okta-->>U: HTML auto-submit form with signed SAMLResponse

    Note over U,Okta: Phase 3 — Assertion Consumer and session creation
    U->>BFF: POST /saml/acs (SAMLResponse, HTTP POST Binding)
    BFF->>BFF: Verify XML signature against IdP certificate
    BFF->>BFF: Check Destination, NotOnOrAfter, Audience
    BFF->>BFF: Extract NameID, SessionIndex, email, name
    BFF->>BFF: Create DynamoDB session keyed by UUID
    BFF-->>U: 302 to /dashboard, Set-Cookie sessionId
```

**Step-by-step explanation**

1. **Phase 1 — AuthnRequest**. The user clicks Login. The SAML BFF constructs a SAML 2.0 `AuthnRequest` XML, DEFLATE-compresses, Base64-encodes, and URL-encodes it (HTTP Redirect Binding), and returns a 302 to Okta's SAML SSO endpoint with the request as a query parameter. A fresh request ID is persisted in DynamoDB so the eventual `InResponseTo` in the SAML response can be validated.
2. **Phase 2 — Okta authentication**. Okta serves the login form (or skips it if a valid Okta session already exists, which is what makes SSO-① work). After successful authentication and any MFA challenges, Okta creates an IdP session and renders an HTML page whose hidden form auto-submits a Base64-encoded, signed `SAMLResponse` to the SP's ACS URL via HTTP POST Binding.
3. **Phase 3 — ACS and session creation**. The browser POSTs the assertion to `/saml/acs`. The BFF verifies the XML Enveloped Signature using the IdP certificate from Secrets Manager, confirms `Destination`, `NotOnOrAfter`, and `Audience` match expectations, extracts `NameID`, `SessionIndex`, `email`, and `name` from the assertion, creates a DynamoDB session keyed by a fresh UUID, and sets the cookie. `SessionIndex` is stored because Okta needs it inside the SAML LogoutRequest during SLO-① to identify which session to terminate at this SP.

### SLO propagation flow

The Okta SLO Profile and OIDC Front-Channel Logout 1.0 are combined: the originating SP triggers Okta to terminate the user's IdP session, and Okta in turn calls each connected SP to terminate its local session. The two directions differ in **which protocol Okta uses to reach the other app**:

| Direction | Originating SP | Propagation transport | Receiving SP |
|-----------|----------------|-----------------------|--------------|
| SLO-① | OIDC | SAML LogoutRequest (HTTP POST in iframe) | SAML |
| SLO-② | SAML | OIDC Front-Channel Logout (GET in iframe) | OIDC |

#### Direction ①: SLO initiated from oidc-test-app

```mermaid
sequenceDiagram
  participant U as Browser
  participant OIDC as OIDC BFF
  participant Okta
  participant SAML as SAML BFF

    Note over U,SAML: Phase 1 — SP → IdP (initiate logout)
    U->>OIDC: POST /auth/logout
    OIDC->>OIDC: Delete OIDC session in DynamoDB
    OIDC-->>U: 200 with Okta logout URL
    U->>Okta: GET /oauth2/v1/logout (id_token_hint)
    Okta->>Okta: Terminate Okta session

    Note over U,SAML: Phase 2 — IdP propagates SLO (iframe)
    Okta-->>U: Interstitial page with hidden iframe
    U->>SAML: POST /saml/slo (signed LogoutRequest)
    SAML->>SAML: Validate signature
    SAML->>SAML: Delete SAML session via SessionIndex GSI
    SAML-->>Okta: LogoutResponse Success

    Note over U,SAML: Phase 3 — Return to origin SP
    Okta-->>U: Redirect to post_logout_redirect_uri
    Note over U: OIDC login screen — both sessions terminated
```

**Step-by-step explanation**

1. **Phase 1 — SP-Initiated logout (OIDC RP-Initiated Logout)**. The user clicks Logout. The OIDC BFF deletes its DynamoDB session and returns a JSON body containing Okta's `/oauth2/v1/logout` URL with `id_token_hint` (the saved ID token) and `post_logout_redirect_uri`. The frontend navigates the browser to that URL, where Okta identifies the user and terminates the IdP session.
2. **Phase 2 — IdP propagation via SAML LogoutRequest**. Okta serves an interstitial page whose hidden iframe auto-submits a signed SAML LogoutRequest (HTTP POST Binding) to the SAML SP's `/saml/slo` endpoint. The SAML BFF verifies the signature with Okta's IdP certificate, looks up the session via the `sessionIndex-index` GSI, deletes it, and returns a signed LogoutResponse to Okta.
3. **Phase 3 — Completion redirect**. Okta sends the browser to the `post_logout_redirect_uri` registered for the OIDC app. Both DynamoDB sessions are now gone.

#### Direction ②: SLO initiated from saml-test-app

```mermaid
sequenceDiagram
  participant U as Browser
  participant SAML as SAML BFF
  participant Okta
  participant OIDC as OIDC BFF

    Note over U,OIDC: Phase 1 — SP → IdP (initiate logout)
    U->>SAML: POST /auth/logout
    SAML->>SAML: Delete SAML session in DynamoDB
    SAML->>SAML: Build signed LogoutRequest URL
    SAML-->>U: 200 with Okta SLO URL
    U->>Okta: GET Okta SLO endpoint (signed SAMLRequest)
    Okta->>Okta: Verify signature, terminate Okta session

    Note over U,OIDC: Phase 2 — IdP propagates SLO (iframe)
    Okta-->>U: Interstitial page with hidden iframe
    U->>OIDC: GET /auth/frontchannel-logout (iss, sid)
    OIDC->>OIDC: Validate iss
    OIDC->>OIDC: Delete OIDC session via sid-index GSI
    OIDC-->>Okta: 200 OK

    Note over U,OIDC: Phase 3 — IdP returns LogoutResponse to origin SP
    Okta-->>U: Auto-submit form (main window)
    U->>SAML: POST /saml/slo (signed SAMLResponse)
    SAML->>SAML: Verify signature, match InResponseTo
    SAML-->>U: 302 to SAML app home
    Note over U: SAML login screen — both sessions terminated
```

**Step-by-step explanation**

1. **Phase 1 — SP-Initiated logout (SAML SLO)**. The user clicks Logout. The SAML BFF deletes its DynamoDB session, then builds a SAML LogoutRequest (DEFLATE → Base64 → URL-encode), signs the query string with the SP private key (RSA-SHA256), and returns the resulting Okta SLO URL. The frontend navigates the browser there. Okta verifies the signature with the SP certificate registered during app setup and terminates the IdP session.
2. **Phase 2 — IdP propagation via OIDC Front-Channel Logout**. Okta serves an interstitial page whose hidden iframe issues a GET request to the OIDC BFF's `/auth/frontchannel-logout` with `iss` and `sid` query parameters. The cookie is **not** sent (third-party iframe + `SameSite=Lax`), so the BFF cannot identify the session via the cookie. Instead it looks the session up by `sid` using the `sid-index` GSI, deletes it, and returns 200.
3. **Phase 3 — LogoutResponse back to origin SP**. After the iframe completes (or times out), Okta posts a signed SAMLResponse back to the SAML SP's `/saml/slo` (HTTP POST Binding, in the main window). The SAML BFF verifies the signature, matches `InResponseTo` with the original LogoutRequest ID it persisted, and redirects to the SAML app home. Both DynamoDB sessions are now gone.

---

## Prerequisites

Before starting, prepare the following:

### Tools

| Tool | Version | Purpose |
|------|---------|---------|
| AWS CLI | v2 | Deploy + manage Secrets Manager |
| Node.js | 20+ | CDK + Next.js builds |
| Java | 21 (Corretto recommended) | Maven builds (BFF + Authorizer) |
| Maven | 3.8+ | Backend builds |
| AWS CDK | v2 (`npm i -g aws-cdk`) | Infrastructure deploy |
| openssl | (any recent) | SAML SP key generation |

### AWS

- An AWS account with permission to create CloudFront, S3, API Gateway, Lambda, DynamoDB, Secrets Manager, IAM resources
- AWS CLI authenticated to that account (e.g., `aws configure sso` or static credentials, with a profile name you can pass via `AWS_PROFILE` or `--profile`)
- A region in mind (this repo defaults to `ap-northeast-1`; override via `CDK_DEFAULT_REGION`)
- CDK bootstrapped in the target region (run once per account+region):
  ```bash
  npx cdk bootstrap aws://<account-id>/<region>
  ```

### Okta

- An Okta tenant (the free Developer/Workforce Identity trial works fine)
- Admin access to create app integrations and manage authorization server claims
- One or more test users you can assign to the apps

---

## Quick Start (overview)

The deployment is a 3-phase loop because CloudFront domains and Okta application IDs are not known until after their respective creations:

```
Phase 1: First deploy (placeholder secrets)
  └─ Run cdk deploy → CloudFront domains emitted
        ↓
Phase 2: Configure Okta
  └─ Use the CloudFront domains to register OIDC + SAML apps in Okta
        ↓
Phase 3: Update Secrets Manager
  └─ Paste real Okta values into the two secrets
        ↓
Phase 4: Verify
  └─ Visit each CloudFront URL, log in, log out, confirm cross-app SLO
```

The Lambda BFFs read configuration from Secrets Manager on each cold start, so updating the secret is sufficient — **no redeploy is required after Phase 3**.

---

## Detailed setup

### Step 1. Build local artifacts

The CDK stacks expect prebuilt JARs and frontend bundles to exist on disk before `cdk deploy` packages them. Run all six builds first.

```bash
# OIDC backend (BFF + Authorizer)
(cd oidc-test-app/backend    && mvn -DskipTests package)
(cd oidc-test-app/authorizer && mvn -DskipTests package)

# OIDC frontend
(cd oidc-test-app/frontend && npm ci && npm run build)

# SAML backend (BFF + Authorizer)
(cd saml-test-app/backend    && mvn -DskipTests package)
(cd saml-test-app/authorizer && mvn -DskipTests package)

# SAML frontend
(cd saml-test-app/frontend && npm ci && npm run build)
```

> **Note**: The first `mvn package` for `saml-test-app/backend` is slow (several minutes) because OpenSAML 4.x is not on Maven Central. The `pom.xml` adds the Shibboleth Nexus repository (`https://build.shibboleth.net/nexus/content/repositories/releases/`) and downloads it on first build.

### Step 2. First CDK deploy (placeholder secrets)

The CDK stacks create the Secrets Manager secrets with `REPLACE_*` placeholder values, so the first deploy succeeds without any Okta configuration.

```bash
# Optional: override the default region (ap-northeast-1)
export CDK_DEFAULT_REGION=us-east-1

# Optional: select an AWS profile
export AWS_PROFILE=my-sandbox

# Deploy OIDC stack
(cd oidc-test-app/infra && npm ci && npx cdk deploy --require-approval never)

# Deploy SAML stack
(cd saml-test-app/infra && npm ci && npx cdk deploy --require-approval never)
```

Each stack outputs a CloudFront domain. Save these — they are needed for every subsequent step.

```
OidcTestStack.DistributionDomainName = d1xxxxxxxxxxxx.cloudfront.net
SamlTestStack.DistributionDomainName = d3xxxxxxxxxxxx.cloudfront.net
```

For the rest of this document, replace `<oidc-domain>` and `<saml-domain>` with these values.

### Step 3. Configure the Okta OIDC application

In the Okta admin console:

#### 3.1 Create the app integration

**Applications → Create App Integration → OIDC - OpenID Connect → Web Application**

| Setting | Value |
|---------|-------|
| App integration name | (any, e.g., `oidc-test-app`) |
| Grant type | Authorization Code |
| Sign-in redirect URI | `https://<oidc-domain>/auth/callback` |
| Sign-out redirect URI | `https://<oidc-domain>` |
| Trusted Origins | (none required — the browser does not call Okta APIs directly) |
| Assignments | Assign your test user(s) |

After saving, open the **General** tab and configure:

| Setting | Value |
|---------|-------|
| Front-channel logout URI | `https://<oidc-domain>/auth/frontchannel-logout` |
| Front-channel logout session required | ✅ ON |

Note the **Client ID** and **Client Secret** displayed at the top — these go into Secrets Manager in Step 6.

#### 3.2 Add the `sid` claim to the ID token (REQUIRED)

The OIDC Front-Channel Logout flow uses the `sid` claim to identify which session to terminate. You must add it manually to the authorization server.

**Security → API → Authorization Servers → `default` → Claims tab → Add Claim**

| Field | Value |
|-------|-------|
| Name | `sid` |
| Include in token type | `ID Token`, `Always` |
| Value type | Expression |
| Value | `session.id` |
| Include in | Any scope |

Without this claim, the Front-Channel Logout endpoint will not be able to look up sessions and SLO direction ② will silently fail.

### Step 4. Configure the Okta SAML application

#### 4.1 Generate the SP key pair

OpenSAML requires the private key in PKCS#8 PEM format.

```bash
# Generate RSA key + self-signed certificate (10 years)
openssl req -x509 -newkey rsa:2048 -keyout sp_raw.key -out sp.crt -days 3650 -nodes \
  -subj "/CN=saml-test-sp"

# Convert to PKCS#8 (required by OpenSAML)
openssl pkcs8 -topk8 -nocrypt -in sp_raw.key -out sp.key

# Optional cleanup
rm sp_raw.key
```

Keep `sp.key` (PKCS#8 PEM) and `sp.crt` (PEM) handy for Step 4.2 and Step 6.

> **Important**: `sp.key`, `sp.crt`, `sp_pkcs8.key`, and `saml-secret.json` are listed in `.gitignore` to prevent accidentally committing them. Treat the private key as sensitive.

#### 4.2 Create the SAML app integration

**Applications → Create App Integration → SAML 2.0**

**General Settings**: App name = `saml-test-app` (or any).

**Configure SAML**:

| Setting | Value |
|---------|-------|
| Single sign-on URL (ACS URL) | `https://<saml-domain>/saml/acs` |
| Audience URI (SP Entity ID) | `https://<saml-domain>` |
| Default RelayState | (leave blank) |
| Name ID format | `EmailAddress` |
| Application username | `Email` |

Expand **Show Advanced Settings** and configure:

| Setting | Value |
|---------|-------|
| Enable Single Logout | ✅ ON |
| Single Logout URL | `https://<saml-domain>/saml/slo` |
| SP Issuer | `https://<saml-domain>` |
| Single Logout Binding | HTTP POST |
| Signature Certificate | Upload `sp.crt` |

Save and assign your test user(s).

> **Tip**: Once the SAML stack is deployed, `https://<saml-domain>/saml/metadata` returns a valid SP metadata XML. You can also use Okta's "Import metadata" feature instead of typing the values manually.

#### 4.3 Capture the IdP metadata

On the new SAML app's **Sign On** tab, click **View SAML setup instructions** (or **Identity Provider metadata**). Note the following — they go into Secrets Manager in Step 6:

| Value | Where to find it |
|-------|------------------|
| `idpEntityId` | `EntityDescriptor/@entityID` (typically `http://www.okta.com/<appId>`) |
| `idpSsoUrl` | `IDPSSODescriptor/SingleSignOnService[@Binding=HTTP-POST]/@Location` |
| `idpSloUrl` | `IDPSSODescriptor/SingleLogoutService[@Binding=HTTP-POST]/@Location` |
| `idpCertificate` | The Base64-encoded `<X509Certificate>` body **without** the PEM `-----BEGIN/END-----` headers and without newlines |

### Step 5. Update the Secrets Manager secrets

Both BFF Lambdas read their entire Okta configuration from a single secret. Update them with the values from Step 3 and Step 4.

#### 5.1 OIDC secret

Secret ID: `oidc-test/okta-config`

```bash
aws secretsmanager update-secret \
  --secret-id oidc-test/okta-config \
  --region "${CDK_DEFAULT_REGION:-ap-northeast-1}" \
  --secret-string '{
    "clientId": "<Okta OIDC client ID>",
    "clientSecret": "<Okta OIDC client secret>",
    "issuerUrl": "https://<your-okta-domain>/oauth2/default",
    "redirectUri": "https://<oidc-domain>/auth/callback",
    "frontChannelLogoutUri": "https://<oidc-domain>/auth/frontchannel-logout",
    "postLogoutRedirectUri": "https://<oidc-domain>"
  }'
```

| Key | Value |
|-----|-------|
| `clientId` | Client ID from Step 3.1 |
| `clientSecret` | Client Secret from Step 3.1 |
| `issuerUrl` | The authorization server URL — for the default Org Authorization Server, this is `https://<your-okta-domain>/oauth2/default`. The `<your-okta-domain>` part is your Okta tenant (e.g., `dev-12345678.okta.com`). |
| `redirectUri` | Must exactly match the Sign-in redirect URI configured in Okta |
| `frontChannelLogoutUri` | Must exactly match the Front-channel logout URI in Okta |
| `postLogoutRedirectUri` | Where the user lands after Okta finishes the logout |

#### 5.2 SAML secret

Secret ID: `saml-test/okta-config`

```bash
aws secretsmanager update-secret \
  --secret-id saml-test/okta-config \
  --region "${CDK_DEFAULT_REGION:-ap-northeast-1}" \
  --secret-string "$(cat <<EOF
{
  "spEntityId": "https://<saml-domain>",
  "spAcsUrl": "https://<saml-domain>/saml/acs",
  "spSloUrl": "https://<saml-domain>/saml/slo",
  "idpEntityId": "<from Step 4.3>",
  "idpSsoUrl": "<from Step 4.3>",
  "idpSloUrl": "<from Step 4.3>",
  "idpCertificate": "<base64 cert body, no PEM headers, no newlines>",
  "spPrivateKeyPem": $(jq -Rs . < sp.key),
  "spCertificatePem": $(jq -Rs . < sp.crt),
  "postLogoutRedirectUri": "https://<saml-domain>"
}
EOF
)"
```

The `jq -Rs .` invocations escape the multi-line PEM contents into valid JSON strings. If you do not have `jq`, replace each `$(jq -Rs . < ...)` with the file contents wrapped in double quotes and with embedded newlines escaped as `\n`.

| Key | Value |
|-----|-------|
| `spEntityId` | SP Entity ID — must match the value registered in Okta |
| `spAcsUrl` | ACS URL on the SP side (this app's `/saml/acs`) |
| `spSloUrl` | SLO URL on the SP side (this app's `/saml/slo`) |
| `idpEntityId` / `idpSsoUrl` / `idpSloUrl` | Values from Step 4.3 |
| `idpCertificate` | IdP signing cert, Base64 body only (no `-----BEGIN/END-----`, no newlines) |
| `spPrivateKeyPem` | Contents of `sp.key` (PKCS#8 PEM, including headers) |
| `spCertificatePem` | Contents of `sp.crt` (PEM, including headers) |
| `postLogoutRedirectUri` | Where the user lands after SLO completes |

The SAML BFF reads this on cold start; subsequent invocations use the cached values until the Lambda is recycled. If you want to apply changes immediately, force a new deployment package or update the Lambda configuration to trigger a cold start.

### Step 6. Verify

1. Open `https://<oidc-domain>` in one browser tab → click Login → authenticate at Okta → confirm the OIDC dashboard renders with your user info.
2. Open `https://<saml-domain>` in a second tab → click Login → confirm the SAML dashboard renders. (You should not be prompted for Okta credentials again — this is SSO via the existing Okta session.)
3. **Test direction ①**: In the OIDC tab, click Logout. The OIDC tab should land on the login screen. Reload the SAML tab — within 30 seconds, it should also drop to the login screen (front-end polling on `/api/me` detects the deleted session).
4. **Test direction ②**: Log in to both apps again, then click Logout in the SAML tab. Both apps should end up logged out.

If a step fails, check CloudWatch Logs for the BFF Lambda; the most common causes are mismatched redirect URIs, a missing `sid` claim (Step 3.2), or wrong/escaped PEM strings in the SAML secret.

---

## Reference

### DynamoDB schema

#### `oidc-test-sessions`

| | |
|---|---|
| Partition key | `sessionId` (UUID) |
| GSI | `sid-index` on `sid` (KEYS_ONLY) — used by Front-Channel Logout |
| TTL attribute | `ttl` (Unix epoch) |
| Billing | PAY_PER_REQUEST |

Stored attributes: `userId`, `email`, `name`, `sid` (Okta session ID), `idToken` (used as `id_token_hint` at logout), `ttl`.

Special items: `sessionId = "pkce_<state>"` is used to persist the PKCE `code_verifier` between `/auth/login` and `/auth/callback` (5-minute TTL).

#### `saml-test-sessions`

| | |
|---|---|
| Partition key | `sessionId` (UUID) |
| GSI | `sessionIndex-index` on `sessionIndex` (KEYS_ONLY) — used by IdP-initiated SLO |
| TTL attribute | `ttl` |
| Billing | PAY_PER_REQUEST |

Stored attributes: `nameId`, `nameIdFormat`, `sessionIndex`, `email`, `name`, `ttl`.

Special items: `sessionId = "samlReq_<requestId>"` persists outgoing SAML request IDs for `InResponseTo` validation (5-minute TTL).

### API endpoints

#### OIDC app

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/auth/login` | none | Start PKCE; redirect to Okta `/authorize` |
| GET | `/auth/callback` | none | Exchange code for tokens; create session |
| POST | `/auth/logout` | none | Delete DynamoDB session; return Okta logout URL as JSON |
| GET | `/auth/frontchannel-logout` | none | OIDC Front-Channel Logout receiver (called by Okta in iframe) |
| GET | `/api/me` | Lambda authorizer | Return authenticated user info |

#### SAML app

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/auth/login` | none | Build AuthnRequest; redirect to Okta SSO |
| POST | `/auth/logout` | none | Delete DynamoDB session; return signed LogoutRequest URL |
| POST | `/saml/acs` | none | Assertion Consumer Service (HTTP POST Binding) |
| GET | `/saml/slo` | none | SLO via HTTP Redirect Binding (LogoutRequest or LogoutResponse) |
| POST | `/saml/slo` | none | SLO via HTTP POST Binding (LogoutRequest or LogoutResponse) |
| GET | `/saml/metadata` | none | SP metadata XML (importable into Okta) |
| GET | `/api/me` | Lambda authorizer | Return authenticated user info |

### SLO implementation requirements (5 items)

| # | Requirement | OIDC app | SAML app |
|---|-------------|----------|----------|
| 1 | Receive LogoutRequest from IdP | `GET /auth/frontchannel-logout` | `GET/POST /saml/slo` |
| 2 | Send LogoutRequest (SP → IdP) | `POST /auth/logout` → Okta `/oauth2/v1/logout` | `POST /auth/logout` → signed SAML LogoutRequest URL |
| 3 | Send LogoutResponse | N/A (Front-Channel returns 200 only) | Signed SAMLLogoutResponse → Okta |
| 4 | Session termination | Delete DynamoDB session via `sid-index` GSI | Delete DynamoDB session via `sessionIndex-index` GSI |
| 5 | Signature validation/signing | `id_token` RS256 validation (Nimbus JWT) | HTTP Redirect/POST Binding signature validation and signing (RSA-SHA256) |

### Tech stack

| Layer | Technology |
|-------|------------|
| Frontend | Next.js 15, React 19, TypeScript (`output: 'export'` static export) |
| BFF | Java 21, Spring Boot 3.4.x, aws-serverless-java-container-springboot3 |
| OIDC | `com.nimbusds:oauth2-oidc-sdk` (PKCE / ID token / logout_token validation) |
| SAML | OpenSAML 4.3.2 (AuthnRequest, Assertion validation, SLO signing) |
| IaC | AWS CDK v2 (TypeScript) |
| Session store | DynamoDB (PAY_PER_REQUEST) + HttpOnly Cookie (SameSite=Lax) |
| Secrets | AWS Secrets Manager |

### Build commands quick reference

```bash
# OIDC
(cd oidc-test-app/backend    && mvn -DskipTests package)   # → target/auth-bff.jar
(cd oidc-test-app/authorizer && mvn -DskipTests package)   # → target/session-authorizer.jar
(cd oidc-test-app/frontend   && npm ci && npm run build)   # → out/

# SAML
(cd saml-test-app/backend    && mvn -DskipTests package)   # → target/saml-bff.jar
(cd saml-test-app/authorizer && mvn -DskipTests package)   # → target/saml-session-authorizer.jar
(cd saml-test-app/frontend   && npm ci && npm run build)   # → out/

# CDK deploy (run after the above builds finish)
(cd oidc-test-app/infra && npm ci && npx cdk deploy --require-approval never)
(cd saml-test-app/infra && npm ci && npx cdk deploy --require-approval never)
```

### Stack outputs

Each stack exports a CloudFormation output named `DistributionDomainName` containing the CloudFront domain. To re-fetch them later:

```bash
aws cloudformation describe-stacks --stack-name OidcTestStack \
  --query "Stacks[0].Outputs[?OutputKey=='DistributionDomainName'].OutputValue" --output text

aws cloudformation describe-stacks --stack-name SamlTestStack \
  --query "Stacks[0].Outputs[?OutputKey=='DistributionDomainName'].OutputValue" --output text
```

---

## Implementation notes

### OpenSAML and Maven Central
OpenSAML 4.x is published only to the Shibboleth Nexus, not to Maven Central. The `saml-test-app/backend/pom.xml` declares the additional repository:

```xml
<repository>
  <id>shibboleth</id>
  <url>https://build.shibboleth.net/nexus/content/repositories/releases/</url>
</repository>
```

The first build downloads several megabytes of dependencies; subsequent builds use the local Maven cache.

### Lambda cold start mitigation
- JWKS responses are cached in a `static` field on the BFF so they are reused across warm invocations.
- `DynamoDbClient` and `SecretsManagerClient` are Spring beans (singletons) shared across requests.

### `SameSite=Lax` and Front-Channel Logout
Okta's Front-Channel Logout calls the SP via an iframe whose request is cross-site. The session cookie (`SameSite=Lax`) is intentionally not sent in that request, so the BFF cannot identify the session via the cookie.

The OIDC BFF instead looks up the session by the `sid` query parameter using the `sid-index` GSI, which does not require the cookie. The frontend separately polls `/api/me` every 30 seconds (with `Cache-Control: no-store`) so that an open dashboard tab transitions to the login screen once the server-side session is gone.

### Why `POST /auth/logout` returns JSON
A `fetch` cannot follow a 302 redirect to a cross-origin URL transparently. Instead, both BFFs return `200 { "logoutUrl": "..." }` and the frontend navigates with `window.location.href = logoutUrl`.

### PKCE state across Lambda instances
The PKCE `code_verifier` must survive between `/auth/login` and `/auth/callback`, which may hit different Lambda containers. It is stored in DynamoDB under `sessionId = "pkce_<state>"` with a 5-minute TTL.

### `InResponseTo` for SAML SLO
Outgoing SAML LogoutRequest IDs are persisted in DynamoDB under `sessionId = "samlReq_<requestId>"` (5-minute TTL). When the LogoutResponse arrives, its `InResponseTo` attribute is matched and the entry is consumed (single-use).

---

## CI/CD pipeline

The `cicd/` directory and `buildspec/*.yml` files contain a CodePipeline + CodeBuild stack that was the **original** continuous deployment mechanism when this project lived in AWS CodeCommit. It is included for reference only:

- `cicd/lib/pipeline-stack.ts` is hard-coded against a CodeCommit repository named `sandbox-auth-test-app` and triggers from CloudWatch Events on the CodeCommit `main` branch.
- It is **not configured for GitHub** and will not work as-is when this repo is hosted on GitHub.

If you want continuous deployment from GitHub, replace the source action with `CodeStarConnectionsSourceAction` (CodeStar Connections to GitHub) or a `GitHubSourceActionV2`, and update the IAM policies accordingly. Alternatively, use GitHub Actions with `aws-actions/configure-aws-credentials` and re-run the same `mvn package` + `cdk deploy` commands shown above.

For local development and one-off deploys, you do not need the pipeline at all — the Step 1 / Step 2 commands above are sufficient.
