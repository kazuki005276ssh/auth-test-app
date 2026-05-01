package com.example.authbff.controller;

import com.example.authbff.config.OktaConfigProperties;
import com.example.authbff.service.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * OIDC Front-Channel Logout endpoint.
 *
 * <p>Implements <a href="https://openid.net/specs/openid-connect-frontchannel-1_0.html">
 * OpenID Connect Front-Channel Logout 1.0</a>.
 *
 * <h3>How it works</h3>
 * <p>When a user logs out from a connected application (e.g., the SAML test app),
 * Okta initiates Single Logout (SLO) for all connected apps by embedding an iframe
 * for each app's front-channel logout URI in the user's browser:
 *
 * <pre>
 * &lt;iframe src="https://our-app.cloudfront.net/auth/frontchannel-logout?iss=...&amp;sid=..."&gt;
 * </pre>
 *
 * <p>The user's browser loads this URL, and this endpoint:
 * <ol>
 *   <li>Validates the {@code iss} parameter against the configured Okta issuer</li>
 *   <li>Looks up all DynamoDB sessions with the matching {@code sid} (Okta session ID)</li>
 *   <li>Deletes those sessions (invalidating the user's local session)</li>
 *   <li>Clears the session cookie if present</li>
 *   <li>Returns 200 OK (required by the spec)</li>
 * </ol>
 *
 * <h3>Okta Configuration</h3>
 * <p>In the Okta application settings, configure:
 * <ul>
 *   <li>Front-channel logout: enabled</li>
 *   <li>Logout initiation: front-channel</li>
 *   <li>Front-channel logout URI: {@code https://<CloudFront-domain>/auth/frontchannel-logout}</li>
 * </ul>
 *
 * <h3>SameSite Cookie Note</h3>
 * <p>This endpoint is called via iframe from Okta's domain. With {@code SameSite=Lax},
 * the session cookie is NOT sent in cross-site iframe requests. However, the session
 * is still invalidated via the {@code sid} DynamoDB lookup, which does not require cookies.
 */
@RestController
@RequestMapping("/auth")
public class FrontChannelLogoutController {

    private static final Logger log = LoggerFactory.getLogger(FrontChannelLogoutController.class);

    private final OktaConfigProperties oktaConfig;
    private final SessionService sessionService;

    public FrontChannelLogoutController(OktaConfigProperties oktaConfig,
                                         SessionService sessionService) {
        this.oktaConfig = oktaConfig;
        this.sessionService = sessionService;
    }

    /**
     * Receives and processes OIDC Front-Channel Logout requests from Okta.
     *
     * @param iss issuer identifier (must match configured Okta issuer URL)
     * @param sid Okta session ID to terminate (maps to sessions in DynamoDB via GSI)
     */
    @GetMapping("/frontchannel-logout")
    public ResponseEntity<Void> frontChannelLogout(
            @RequestParam String iss,
            @RequestParam(required = false) String sid,
            HttpServletRequest request,
            HttpServletResponse response) {

        log.info("Front-Channel Logout received: iss={}, sid={}", iss, sid);

        // Validate issuer to prevent unauthorized session termination
        if (!oktaConfig.getIssuerUrl().equals(iss)) {
            log.warn("Invalid issuer in front-channel logout: expected={}, actual={}",
                    oktaConfig.getIssuerUrl(), iss);
            // Return 400 but do not reveal internal details
            return ResponseEntity.badRequest().build();
        }

        // Delete all sessions associated with this Okta session ID
        if (sid != null && !sid.isBlank()) {
            sessionService.deleteSessionBySid(sid);
        }

        // Also attempt to clear any session cookie present in the request.
        // Note: with SameSite=Lax, this cookie may not be sent in cross-site iframes.
        // The DynamoDB deletion above is the primary session termination mechanism.
        String sessionId = AuthController.extractSessionCookie(request);
        if (sessionId != null) {
            sessionService.deleteSession(sessionId);
        }

        // Clear session cookie in response (effective if cookie was present)
        ResponseCookie clearCookie = ResponseCookie.from(AuthController.SESSION_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(true)
                .path("/")
                .maxAge(0)
                .sameSite("Lax")
                .build();

        // Spec requires 200 OK with no content
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                .header("Cache-Control", "no-cache, no-store, must-revalidate")
                .build();
    }
}
