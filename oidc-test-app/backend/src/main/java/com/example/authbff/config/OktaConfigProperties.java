package com.example.authbff.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;

import java.util.Map;

/**
 * Loads Okta OIDC configuration from AWS Secrets Manager at startup.
 *
 * <p>Expected secret fields:
 * <ul>
 *   <li>{@code clientId}              - Okta application client ID</li>
 *   <li>{@code clientSecret}          - Okta application client secret</li>
 *   <li>{@code issuerUrl}             - Okta authorization server URL
 *                                        (e.g. https://dev-xxx.okta.com/oauth2/default)</li>
 *   <li>{@code redirectUri}           - OAuth2 callback URI registered in Okta</li>
 *   <li>{@code frontChannelLogoutUri} - Front-Channel Logout URI registered in Okta</li>
 *   <li>{@code postLogoutRedirectUri} - Where to redirect after Okta logout</li>
 * </ul>
 *
 * <p>The secret ARN is read from the {@code SECRET_ARN} environment variable (set by CDK).
 */
@Component
public class OktaConfigProperties {

    private static final Logger log = LoggerFactory.getLogger(OktaConfigProperties.class);

    private final SecretsManagerClient secretsManagerClient;
    private final ObjectMapper objectMapper;
    private final String secretArn;

    private String clientId;
    private String clientSecret;
    private String issuerUrl;
    private String redirectUri;
    private String frontChannelLogoutUri;
    private String postLogoutRedirectUri;

    public OktaConfigProperties(SecretsManagerClient secretsManagerClient, ObjectMapper objectMapper) {
        this.secretsManagerClient = secretsManagerClient;
        this.objectMapper = objectMapper;
        this.secretArn = System.getenv("SECRET_ARN");
    }

    @PostConstruct
    @SuppressWarnings("unchecked")
    public void init() throws Exception {
        if (secretArn == null || secretArn.isBlank()) {
            log.warn("SECRET_ARN environment variable not set - using placeholder values for local dev");
            this.clientId = "local-client-id";
            this.clientSecret = "local-client-secret";
            this.issuerUrl = "https://localhost/oauth2/default";
            this.redirectUri = "http://localhost:3000/auth/callback";
            this.frontChannelLogoutUri = "http://localhost:8080/auth/frontchannel-logout";
            this.postLogoutRedirectUri = "http://localhost:3000";
            return;
        }

        String secretValue = secretsManagerClient.getSecretValue(
                GetSecretValueRequest.builder().secretId(secretArn).build()
        ).secretString();

        Map<String, String> secret = objectMapper.readValue(secretValue, Map.class);

        this.clientId = secret.get("clientId");
        this.clientSecret = secret.get("clientSecret");
        this.issuerUrl = secret.get("issuerUrl");
        this.redirectUri = secret.get("redirectUri");
        this.frontChannelLogoutUri = secret.get("frontChannelLogoutUri");
        this.postLogoutRedirectUri = secret.get("postLogoutRedirectUri");

        log.info("Okta config loaded: issuerUrl={}, clientId={}", issuerUrl, clientId);
    }

    public String getClientId() { return clientId; }
    public String getClientSecret() { return clientSecret; }
    public String getIssuerUrl() { return issuerUrl; }
    public String getRedirectUri() { return redirectUri; }
    public String getFrontChannelLogoutUri() { return frontChannelLogoutUri; }
    public String getPostLogoutRedirectUri() { return postLogoutRedirectUri; }
}
