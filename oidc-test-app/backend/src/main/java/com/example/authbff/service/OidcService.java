package com.example.authbff.service;

import com.example.authbff.config.OktaConfigProperties;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * OIDC protocol implementation for the BFF.
 *
 * <p>Responsibilities:
 * <ul>
 *   <li>PKCE: code_verifier generation (RFC 7636) and code_challenge (S256)</li>
 *   <li>Authorization URL: builds Okta authorization URL with PKCE params</li>
 *   <li>Token Exchange: exchanges authorization code for tokens</li>
 *   <li>ID Token Validation: verifies signature (RS256), issuer, audience</li>
 *   <li>Logout URL: builds Okta logout URL with id_token_hint</li>
 * </ul>
 */
@Service
public class OidcService {

    private static final Logger log = LoggerFactory.getLogger(OidcService.class);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final OktaConfigProperties oktaConfig;
    private final RestTemplate restTemplate;

    // Cache the JWK source to avoid fetching on every request (reused across warm invocations)
    private volatile JWKSource<SecurityContext> jwkSource;

    public OidcService(OktaConfigProperties oktaConfig, RestTemplate restTemplate) {
        this.oktaConfig = oktaConfig;
        this.restTemplate = restTemplate;
    }

    // -------------------------------------------------------------------------
    // PKCE (RFC 7636)
    // -------------------------------------------------------------------------

    /**
     * Generates a cryptographically random PKCE code_verifier (43-128 chars, URL-safe base64).
     */
    public String generateCodeVerifier() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Generates a PKCE code_challenge using S256 method: BASE64URL(SHA256(ASCII(code_verifier))).
     */
    public String generateCodeChallenge(String codeVerifier) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    /**
     * Generates a cryptographically random OAuth2 state parameter.
     */
    public String generateState() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    // -------------------------------------------------------------------------
    // Authorization URL
    // -------------------------------------------------------------------------

    /**
     * Builds the Okta authorization URL for the PKCE authorization code flow.
     *
     * <p>Scopes: openid profile email
     * <p>The {@code sid} claim will be included in the ID token by Okta (required for SLO).
     */
    public String buildAuthorizationUrl(String state, String codeChallenge) {
        return oktaConfig.getIssuerUrl() + "/oauth2/v1/authorize"
                + "?client_id=" + enc(oktaConfig.getClientId())
                + "&response_type=code"
                + "&scope=openid+profile+email"
                + "&redirect_uri=" + enc(oktaConfig.getRedirectUri())
                + "&state=" + enc(state)
                + "&code_challenge=" + enc(codeChallenge)
                + "&code_challenge_method=S256";
    }

    // -------------------------------------------------------------------------
    // Token Exchange
    // -------------------------------------------------------------------------

    /**
     * Exchanges the authorization code for tokens via Okta's token endpoint.
     *
     * @param code         authorization code from Okta callback
     * @param codeVerifier PKCE code verifier matching the earlier code_challenge
     * @return token response map containing {@code id_token}, {@code access_token}, etc.
     */
    @SuppressWarnings("unchecked")
    public Map<String, Object> exchangeCodeForTokens(String code, String codeVerifier) {
        String tokenUrl = oktaConfig.getIssuerUrl() + "/oauth2/v1/token";

        String body = "grant_type=authorization_code"
                + "&code=" + enc(code)
                + "&redirect_uri=" + enc(oktaConfig.getRedirectUri())
                + "&client_id=" + enc(oktaConfig.getClientId())
                + "&client_secret=" + enc(oktaConfig.getClientSecret())
                + "&code_verifier=" + enc(codeVerifier);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        Map<String, Object> response = restTemplate.postForObject(
                tokenUrl, new HttpEntity<>(body, headers), Map.class
        );

        if (response == null) {
            throw new RuntimeException("Empty token response from Okta");
        }
        if (response.containsKey("error")) {
            throw new RuntimeException("Token exchange failed: " + response.get("error")
                    + " - " + response.get("error_description"));
        }

        log.debug("Token exchange successful");
        return response;
    }

    // -------------------------------------------------------------------------
    // ID Token Validation
    // -------------------------------------------------------------------------

    /**
     * Validates the Okta ID token and returns its claims.
     *
     * <p>Validation steps:
     * <ol>
     *   <li>Signature verification using Okta's JWKS endpoint (RS256)</li>
     *   <li>Issuer claim ({@code iss}) must match configured issuer URL</li>
     *   <li>Audience claim ({@code aud}) must contain the client ID</li>
     * </ol>
     *
     * @param idToken JWT ID token string from Okta
     * @return validated JWT claims set
     */
    public JWTClaimsSet validateIdToken(String idToken) throws Exception {
        JWKSource<SecurityContext> source = getJwkSource();

        ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(
                new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, source)
        );

        // Validate required claims
        Set<String> requiredClaims = new HashSet<>();
        requiredClaims.add("sub");
        requiredClaims.add("iat");
        requiredClaims.add("exp");
        processor.setJWTClaimsSetVerifier(
                new DefaultJWTClaimsVerifier<>(
                        new JWTClaimsSet.Builder()
                                .issuer(oktaConfig.getIssuerUrl())
                                .audience(oktaConfig.getClientId())
                                .build(),
                        requiredClaims
                )
        );

        JWTClaimsSet claims = processor.process(idToken, null);
        log.debug("ID token validated: sub={}, sid={}", claims.getSubject(), claims.getClaim("sid"));
        return claims;
    }

    // -------------------------------------------------------------------------
    // Logout URL
    // -------------------------------------------------------------------------

    /**
     * Builds the Okta logout URL with id_token_hint and post_logout_redirect_uri.
     *
     * <p>Okta uses the id_token_hint to identify the user session and trigger SLO
     * for all connected applications (OIDC front-channel logout + SAML LogoutRequest).
     */
    public String buildLogoutUrl(String idTokenHint) {
        return oktaConfig.getIssuerUrl() + "/oauth2/v1/logout"
                + "?id_token_hint=" + enc(idTokenHint)
                + "&post_logout_redirect_uri=" + enc(oktaConfig.getPostLogoutRedirectUri());
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private JWKSource<SecurityContext> getJwkSource() throws Exception {
        if (jwkSource == null) {
            synchronized (this) {
                if (jwkSource == null) {
                    String jwksUri = oktaConfig.getIssuerUrl() + "/oauth2/v1/keys";
                    jwkSource = new RemoteJWKSet<>(new URL(jwksUri));
                    log.info("JWK source initialized: {}", jwksUri);
                }
            }
        }
        return jwkSource;
    }

    private String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
