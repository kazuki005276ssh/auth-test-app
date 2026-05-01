package com.example.samlbff.controller;

import com.example.samlbff.config.SamlConfigProperties;
import com.example.samlbff.model.Session;
import com.example.samlbff.service.SamlService;
import com.example.samlbff.service.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;
import java.util.Map;
import java.util.Optional;

/**
 * Handles SAML SP authentication lifecycle endpoints.
 *
 * <ul>
 *   <li>{@code GET /auth/login}  — SP-initiated SSO: build AuthnRequest → redirect to Okta</li>
 *   <li>{@code POST /auth/logout} — SP-initiated SLO: build LogoutRequest → redirect URL returned as JSON</li>
 * </ul>
 */
@RestController
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final SamlService samlService;
    private final SessionService sessionService;
    private final SamlConfigProperties config;

    public AuthController(SamlService samlService, SessionService sessionService,
                          SamlConfigProperties config) {
        this.samlService    = samlService;
        this.sessionService = sessionService;
        this.config         = config;
    }

    /**
     * SP-initiated SSO: builds SAMLAuthnRequest and redirects to the Okta SSO endpoint.
     * Uses HTTP Redirect Binding (DEFLATE + Base64 + URL-encode).
     */
    @GetMapping("/auth/login")
    public ResponseEntity<Void> login() {
        try {
            String redirectUrl = samlService.buildAuthnRequestUrl(null);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, redirectUrl)
                    .build();
        } catch (Exception e) {
            log.error("Failed to build AuthnRequest", e);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, "/?error=login_failed")
                    .build();
        }
    }

    /**
     * SP-initiated SLO: deletes the DynamoDB session, builds a signed SAMLLogoutRequest,
     * and returns the IdP redirect URL as JSON so the frontend can navigate there.
     *
     * <p>Returns 200 JSON {@code {"logoutUrl": "..."}} instead of a direct 302 redirect
     * to allow the browser to clear the HTTPOnly cookie before navigating to Okta.
     *
     * <p>The generated LogoutRequest ID is persisted in DynamoDB so the InResponseTo
     * field in Okta's LogoutResponse can be validated.
     */
    @PostMapping("/auth/logout")
    public ResponseEntity<?> logout(HttpServletRequest request) {
        String sessionId = extractSessionCookie(request);
        ResponseCookie clearCookie = buildClearCookie();

        if (sessionId == null) {
            String fallbackUrl = config.getPostLogoutRedirectUri() != null
                    ? config.getPostLogoutRedirectUri() : "/";
            return ResponseEntity.ok()
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .body(Map.of("logoutUrl", fallbackUrl));
        }

        Optional<Session> sessionOpt = sessionService.getSession(sessionId);
        sessionService.deleteSession(sessionId);

        if (sessionOpt.isEmpty()) {
            String fallbackUrl = config.getPostLogoutRedirectUri() != null
                    ? config.getPostLogoutRedirectUri() : "/";
            return ResponseEntity.ok()
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .body(Map.of("logoutUrl", fallbackUrl));
        }

        try {
            Session session = sessionOpt.get();

            // Generate request ID and persist it for InResponseTo validation
            String requestId = SamlService.generateSamlId();
            sessionService.saveSamlRequestState(requestId, null);

            String logoutUrl = samlService.buildLogoutRequestUrl(requestId, session, null);
            log.info("SP-initiated SLO started: sessionId={}, requestId={}", sessionId, requestId);

            return ResponseEntity.ok()
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .body(Map.of("logoutUrl", logoutUrl));
        } catch (Exception e) {
            log.error("Failed to build LogoutRequest", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("error", "Logout failed"));
        }
    }

    // -------------------------------------------------------------------------
    // Shared utilities
    // -------------------------------------------------------------------------

    /** Extracts the {@code sessionId} cookie value from the request, or null if absent. */
    static String extractSessionCookie(HttpServletRequest request) {
        if (request.getCookies() == null) return null;
        return Arrays.stream(request.getCookies())
                .filter(c -> "sessionId".equals(c.getName()))
                .map(jakarta.servlet.http.Cookie::getValue)
                .findFirst()
                .orElse(null);
    }

    /** Builds a Set-Cookie header that clears the {@code sessionId} cookie. */
    static ResponseCookie buildClearCookie() {
        return ResponseCookie.from("sessionId", "")
                .httpOnly(true).secure(true).sameSite("Lax").path("/").maxAge(0).build();
    }

    /** Builds the session cookie for a newly authenticated user. */
    static ResponseCookie buildSessionCookie(String sessionId) {
        return ResponseCookie.from("sessionId", sessionId)
                .httpOnly(true).secure(true).sameSite("Lax").path("/").maxAge(3600).build();
    }
}
