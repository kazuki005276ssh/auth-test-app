package com.example.authbff.controller;

import com.example.authbff.model.Session;
import com.example.authbff.service.OidcService;
import com.example.authbff.service.SessionService;
import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Arrays;
import java.util.Map;
import java.util.Optional;

/**
 * OIDC Authentication endpoints.
 *
 * <p>Implements the PKCE Authorization Code Flow with Okta as the Identity Provider.
 *
 * <h3>Endpoints</h3>
 * <ul>
 *   <li>{@code GET /auth/login}    - Initiates OIDC auth, redirects to Okta</li>
 *   <li>{@code GET /auth/callback} - Receives Okta callback, creates session</li>
 *   <li>{@code POST /auth/logout}  - Clears session, returns Okta logout URL</li>
 * </ul>
 */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);
    static final String SESSION_COOKIE_NAME = "sessionId";

    private final OidcService oidcService;
    private final SessionService sessionService;

    public AuthController(OidcService oidcService, SessionService sessionService) {
        this.oidcService = oidcService;
        this.sessionService = sessionService;
    }

    // -------------------------------------------------------------------------
    // GET /auth/login
    // -------------------------------------------------------------------------

    /**
     * Initiates the OIDC PKCE Authorization Code Flow.
     *
     * <p>Steps:
     * <ol>
     *   <li>Generate PKCE code_verifier and code_challenge (S256)</li>
     *   <li>Generate random state parameter</li>
     *   <li>Store state → code_verifier in DynamoDB (5-minute TTL)</li>
     *   <li>Redirect browser to Okta authorization URL</li>
     * </ol>
     */
    @GetMapping("/login")
    public void login(HttpServletResponse response) throws Exception {
        String state = oidcService.generateState();
        String codeVerifier = oidcService.generateCodeVerifier();
        String codeChallenge = oidcService.generateCodeChallenge(codeVerifier);

        sessionService.savePkceState(state, codeVerifier);

        String authUrl = oidcService.buildAuthorizationUrl(state, codeChallenge);
        log.debug("Redirecting to Okta: state={}", state);
        response.sendRedirect(authUrl);
    }

    // -------------------------------------------------------------------------
    // GET /auth/callback
    // -------------------------------------------------------------------------

    /**
     * Handles the Okta OIDC callback after user authentication.
     *
     * <p>Steps:
     * <ol>
     *   <li>Validate state parameter (CSRF protection)</li>
     *   <li>Exchange authorization code for tokens (PKCE code_verifier)</li>
     *   <li>Validate ID token (signature, issuer, audience)</li>
     *   <li>Create session in DynamoDB (stores sid for Front-Channel Logout)</li>
     *   <li>Set HTTPOnly session cookie</li>
     *   <li>Redirect to /dashboard</li>
     * </ol>
     *
     * @param code             authorization code from Okta
     * @param state            state parameter for CSRF validation
     * @param error            error code from Okta (if auth failed)
     * @param errorDescription human-readable error description
     */
    @GetMapping("/callback")
    public void callback(
            @RequestParam String code,
            @RequestParam String state,
            @RequestParam(required = false) String error,
            @RequestParam(name = "error_description", required = false) String errorDescription,
            HttpServletResponse response) throws Exception {

        if (error != null) {
            log.error("Okta returned error: {} - {}", error, errorDescription);
            response.sendRedirect("/?error=" + error);
            return;
        }

        // 1. Validate state (retrieves and deletes PKCE code_verifier)
        Optional<String> codeVerifierOpt = sessionService.getPkceCodeVerifier(state);
        if (codeVerifierOpt.isEmpty()) {
            log.warn("Invalid or expired PKCE state: {}", state);
            response.sendRedirect("/?error=invalid_state");
            return;
        }

        String codeVerifier = codeVerifierOpt.get();
        sessionService.deletePkceState(state); // Single-use

        // 2. Exchange authorization code for tokens
        Map<String, Object> tokens = oidcService.exchangeCodeForTokens(code, codeVerifier);
        String idToken = (String) tokens.get("id_token");

        // 3. Validate ID token
        JWTClaimsSet claims = oidcService.validateIdToken(idToken);

        String userId = claims.getSubject();
        String email  = (String) claims.getClaim("email");
        String name   = (String) claims.getClaim("name");
        // Okta session ID - required for Front-Channel Logout lookup
        // Configure Okta to include sid in ID token (OIDC > Signing > Edit > include sid)
        String sid = (String) claims.getClaim("sid");

        if (sid == null) {
            log.warn("'sid' claim missing from ID token. Front-Channel Logout may not work. "
                    + "Enable sid in Okta authorization server claims.");
        }

        // 4. Create application session
        Session session = sessionService.createSession(userId, email, name, sid, idToken);

        // 5. Set session cookie
        ResponseCookie sessionCookie = ResponseCookie.from(SESSION_COOKIE_NAME, session.getSessionId())
                .httpOnly(true)
                .secure(true)
                .path("/")
                .maxAge(3600)
                .sameSite("Lax") // Lax: cookie sent on top-level navigations (OAuth callback)
                .build();

        response.addHeader(HttpHeaders.SET_COOKIE, sessionCookie.toString());

        log.info("Login successful: userId={}, sid={}", userId, sid);
        response.sendRedirect("/dashboard");
    }

    // -------------------------------------------------------------------------
    // POST /auth/logout
    // -------------------------------------------------------------------------

    /**
     * Initiates Single Logout (SLO).
     *
     * <p>Steps:
     * <ol>
     *   <li>Delete DynamoDB session</li>
     *   <li>Clear session cookie (Max-Age=0)</li>
     *   <li>Return Okta logout URL as JSON (frontend navigates to it)</li>
     * </ol>
     *
     * <p>The frontend navigates to the Okta logout URL, which:
     * <ul>
     *   <li>Terminates the Okta session</li>
     *   <li>Sends SAML LogoutRequest to connected SAML apps (if configured)</li>
     *   <li>Sends Front-Channel Logout to connected OIDC apps (if configured)</li>
     *   <li>Redirects back to post_logout_redirect_uri</li>
     * </ul>
     *
     * <p>Returns 200 JSON instead of 302 redirect to avoid cross-origin redirect
     * issues when the frontend uses fetch() with credentials.
     */
    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(HttpServletRequest request,
                                                       HttpServletResponse response) {
        String sessionId = extractSessionCookie(request);
        String idTokenHint = null;

        if (sessionId != null) {
            Optional<Session> session = sessionService.getSession(sessionId);
            if (session.isPresent()) {
                idTokenHint = session.get().getIdToken();
                sessionService.deleteSession(sessionId);
                log.info("Session deleted on logout: sessionId={}", sessionId);
            }
        }

        // Clear session cookie
        ResponseCookie clearCookie = ResponseCookie.from(SESSION_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(true)
                .path("/")
                .maxAge(0)
                .sameSite("Lax")
                .build();

        if (idTokenHint != null) {
            String logoutUrl = oidcService.buildLogoutUrl(idTokenHint);
            return ResponseEntity.ok()
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .body(Map.of("logoutUrl", logoutUrl));
        }

        // No session found: redirect to home
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                .body(Map.of("logoutUrl", "/"));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    static String extractSessionCookie(HttpServletRequest request) {
        if (request.getCookies() == null) return null;
        return Arrays.stream(request.getCookies())
                .filter(c -> SESSION_COOKIE_NAME.equals(c.getName()))
                .map(Cookie::getValue)
                .findFirst()
                .orElse(null);
    }
}
