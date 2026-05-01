package com.example.samlbff.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;

import java.util.Map;

/**
 * Loads SAML SP and Okta IdP configuration from AWS Secrets Manager.
 *
 * <p>Expected Secrets Manager JSON fields:
 * <ul>
 *   <li>{@code spEntityId}         - SP Entity ID (= app CloudFront URL)</li>
 *   <li>{@code spAcsUrl}           - AssertionConsumerService URL (/saml/acs)</li>
 *   <li>{@code spSloUrl}           - SP Single Logout URL (/saml/slo)</li>
 *   <li>{@code idpEntityId}        - Okta entity ID (from Okta SAML metadata)</li>
 *   <li>{@code idpSsoUrl}          - Okta SSO endpoint (from Okta SAML metadata)</li>
 *   <li>{@code idpSloUrl}          - Okta SLO endpoint (from Okta SAML metadata)</li>
 *   <li>{@code idpCertificate}     - Okta signing certificate base64 (no PEM headers)</li>
 *   <li>{@code spPrivateKeyPem}    - SP private key (PKCS#8 PEM format)</li>
 *   <li>{@code spCertificatePem}   - SP certificate (PEM format)</li>
 *   <li>{@code postLogoutRedirectUri} - Redirect target after SLO</li>
 * </ul>
 *
 * <p>Generate SP key pair:
 * <pre>
 * openssl req -x509 -newkey rsa:2048 -keyout sp.key -out sp.crt -days 3650 -nodes \
 *   -subj "/CN=saml-test-sp"
 * openssl pkcs8 -topk8 -nocrypt -in sp.key -out sp_pkcs8.key
 * </pre>
 */
@Component
public class SamlConfigProperties {

    private static final Logger log = LoggerFactory.getLogger(SamlConfigProperties.class);

    private final SecretsManagerClient secretsManagerClient;
    private final ObjectMapper objectMapper;
    private final String secretArn;

    private String spEntityId;
    private String spAcsUrl;
    private String spSloUrl;
    private String idpEntityId;
    private String idpSsoUrl;
    private String idpSloUrl;
    private String idpCertificate;
    private String spPrivateKeyPem;
    private String spCertificatePem;
    private String postLogoutRedirectUri;

    public SamlConfigProperties(SecretsManagerClient secretsManagerClient, ObjectMapper objectMapper) {
        this.secretsManagerClient = secretsManagerClient;
        this.objectMapper = objectMapper;
        this.secretArn = System.getenv("SECRET_ARN");
    }

    @PostConstruct
    @SuppressWarnings("unchecked")
    public void init() throws Exception {
        if (secretArn == null || secretArn.isBlank()) {
            log.warn("SECRET_ARN not set - using placeholder values for local dev");
            this.spEntityId = "http://localhost:8080";
            this.spAcsUrl = "http://localhost:8080/saml/acs";
            this.spSloUrl = "http://localhost:8080/saml/slo";
            this.idpEntityId = "http://localhost/idp";
            this.idpSsoUrl = "http://localhost/idp/sso";
            this.idpSloUrl = "http://localhost/idp/slo";
            this.idpCertificate = "";
            this.spPrivateKeyPem = "";
            this.spCertificatePem = "";
            this.postLogoutRedirectUri = "http://localhost:3000";
            return;
        }

        String secretValue = secretsManagerClient.getSecretValue(
                GetSecretValueRequest.builder().secretId(secretArn).build()
        ).secretString();

        Map<String, String> secret = objectMapper.readValue(secretValue, Map.class);

        this.spEntityId          = secret.get("spEntityId");
        this.spAcsUrl            = secret.get("spAcsUrl");
        this.spSloUrl            = secret.get("spSloUrl");
        this.idpEntityId         = secret.get("idpEntityId");
        this.idpSsoUrl           = secret.get("idpSsoUrl");
        this.idpSloUrl           = secret.get("idpSloUrl");
        this.idpCertificate      = secret.get("idpCertificate");
        this.spPrivateKeyPem     = secret.get("spPrivateKeyPem");
        this.spCertificatePem    = secret.get("spCertificatePem");
        this.postLogoutRedirectUri = secret.get("postLogoutRedirectUri");

        log.info("SAML config loaded: spEntityId={}, idpSsoUrl={}", spEntityId, idpSsoUrl);
    }

    public String getSpEntityId() { return spEntityId; }
    public String getSpAcsUrl() { return spAcsUrl; }
    public String getSpSloUrl() { return spSloUrl; }
    public String getIdpEntityId() { return idpEntityId; }
    public String getIdpSsoUrl() { return idpSsoUrl; }
    public String getIdpSloUrl() { return idpSloUrl; }
    public String getIdpCertificate() { return idpCertificate; }
    public String getSpPrivateKeyPem() { return spPrivateKeyPem; }
    public String getSpCertificatePem() { return spCertificatePem; }
    public String getPostLogoutRedirectUri() { return postLogoutRedirectUri; }
}
