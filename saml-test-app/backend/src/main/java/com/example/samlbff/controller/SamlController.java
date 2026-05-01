package com.example.samlbff.controller;

import com.example.samlbff.config.SamlConfigProperties;
import com.example.samlbff.model.LogoutRequestInfo;
import com.example.samlbff.model.SamlAttributes;
import com.example.samlbff.service.SamlService;
import com.example.samlbff.service.SessionService;
import com.example.samlbff.model.Session;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Handles SAML protocol endpoints.
 *
 * <ul>
 *   <li>{@code POST /saml/acs}      — Assertion Consumer Service (SSO response from Okta)</li>
 *   <li>{@code GET  /saml/slo}      — Single Logout (HTTP Redirect Binding)</li>
 *   <li>{@code POST /saml/slo}      — Single Logout (HTTP POST Binding — optional)</li>
 *   <li>{@code GET  /saml/metadata} — SP metadata XML for Okta registration</li>
 * </ul>
 *
 * <p>SLO flow — IdP-initiated (Okta → SP):
 * <pre>
 *   Okta sends SAMLRequest → GET /saml/slo
 *   → {@link #handleIdpLogoutRequest}: validate sig → delete sessions → build LogoutResponse → 302 Okta
 * </pre>
 *
 * <p>SLO flow — SP-initiated (SP → Okta → SP):
 * <pre>
 *   SP sends LogoutRequest → Okta processes → Okta sends SAMLResponse → GET /saml/slo
 *   → {@link #handleSloResponse}: validate InResponseTo → 302 postLogoutRedirectUri
 * </pre>
 */
@RestController
public class SamlController {

    private static final Logger log = LoggerFactory.getLogger(SamlController.class);

    private final SamlService samlService;
    private final SessionService sessionService;
    private final SamlConfigProperties config;

    public SamlController(SamlService samlService, SessionService sessionService,
                          SamlConfigProperties config) {
        this.samlService    = samlService;
        this.sessionService = sessionService;
        this.config         = config;
    }

    // =========================================================================
    // POST /saml/acs — Assertion Consumer Service
    // =========================================================================

    /**
     * Receives the SAMLResponse from Okta after successful authentication.
     * Validates the assertion, creates a DynamoDB session, and sets the session cookie.
     */
    @PostMapping("/saml/acs")
    public ResponseEntity<Void> assertionConsumerService(
            @RequestParam("SAMLResponse") String samlResponse,
            @RequestParam(value = "RelayState", required = false) String relayState) {
        try {
            SamlAttributes attrs = samlService.processAssertion(samlResponse);
            Session session = sessionService.createSession(
                    attrs.getNameId(), attrs.getNameIdFormat(),
                    attrs.getSessionIndex(), attrs.getEmail(), attrs.getName());

            ResponseCookie cookie = AuthController.buildSessionCookie(session.getSessionId());

            log.info("SAML SSO completed: sessionId={}, email={}", session.getSessionId(), attrs.getEmail());
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.SET_COOKIE, cookie.toString())
                    .header(HttpHeaders.LOCATION, "/dashboard")
                    .build();
        } catch (Exception e) {
            log.error("ACS processing failed", e);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, "/?error=auth_failed")
                    .build();
        }
    }

    // =========================================================================
    // GET /saml/slo — Single Logout (HTTP Redirect Binding)
    // =========================================================================

    /**
     * Handles both directions of SAML SLO via HTTP Redirect Binding:
     * <ul>
     *   <li>SAMLRequest present  → IdP-initiated logout (Okta tells SP to log out)</li>
     *   <li>SAMLResponse present → response to SP-initiated logout</li>
     * </ul>
     */
    @GetMapping("/saml/slo")
    public ResponseEntity<Void> sloGet(
            @RequestParam(value = "SAMLRequest",  required = false) String samlRequest,
            @RequestParam(value = "SAMLResponse", required = false) String samlResponse,
            @RequestParam(value = "RelayState",   required = false) String relayState,
            @RequestParam(value = "SigAlg",       required = false) String sigAlg,
            @RequestParam(value = "Signature",    required = false) String signature,
            HttpServletRequest request) {

        log.info("SLO GET: SAMLRequest={}, SAMLResponse={}, RelayState={}, SigAlg={}, Signature={}, queryString={}",
                samlRequest != null ? "present(" + samlRequest.length() + " chars)" : "null",
                samlResponse != null ? "present(" + samlResponse.length() + " chars)" : "null",
                relayState, sigAlg,
                signature != null ? "present" : "null",
                request.getQueryString());

        if (samlRequest != null) {
            // IdP-initiated SLO: Okta is requesting that SP terminate the session
            return handleIdpLogoutRequest(samlRequest, relayState, sigAlg, signature, request);
        } else if (samlResponse != null) {
            // SP-initiated SLO: Okta's response to our LogoutRequest
            return handleSloResponse(samlResponse, relayState, sigAlg, signature, request);
        }
        log.warn("SLO GET: neither SAMLRequest nor SAMLResponse present");
        return ResponseEntity.badRequest().build();
    }

    /**
     * POST binding handler for SLO.
     * Handles both SAMLResponse (SP-initiated LogoutResponse) and SAMLRequest (IdP-initiated LogoutRequest) via POST.
     * POST binding: Base64-encoded (no DEFLATE), signatures embedded in XML.
     */
    @PostMapping("/saml/slo")
    public ResponseEntity<Void> sloPost(
            @RequestParam(value = "SAMLRequest",  required = false) String samlRequest,
            @RequestParam(value = "SAMLResponse", required = false) String samlResponse,
            @RequestParam(value = "RelayState",   required = false) String relayState,
            HttpServletRequest request) {

        log.info("SLO POST: SAMLRequest={}, SAMLResponse={}, RelayState={}, contentType={}",
                samlRequest != null ? "present(" + samlRequest.length() + " chars)" : "null",
                samlResponse != null ? "present(" + samlResponse.length() + " chars)" : "null",
                relayState, request.getContentType());

        if (samlResponse != null) {
            // SP-initiated SLO: Okta's LogoutResponse via POST binding
            return handleSloResponsePost(samlResponse, relayState, request);
        }
        if (samlRequest != null) {
            // IdP-initiated SLO via POST binding
            return handleIdpLogoutRequestPost(samlRequest, relayState, request);
        }
        log.warn("SLO POST: neither SAMLRequest nor SAMLResponse present");
        return ResponseEntity.badRequest().build();
    }

    // =========================================================================
    // GET /saml/metadata — SP Metadata
    // =========================================================================

    /** Returns SP metadata XML for Okta to use when registering this SP application. */
    @GetMapping("/saml/metadata")
    public ResponseEntity<String> metadata() {
        try {
            String xml = samlService.buildSpMetadataXml();
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_XML)
                    .header(HttpHeaders.CACHE_CONTROL, "no-cache, no-store")
                    .body(xml);
        } catch (Exception e) {
            log.error("Failed to build SP metadata", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    // =========================================================================
    // Private: SLO handlers
    // =========================================================================

    /**
     * Handles Okta's LogoutResponse (SAMLResponse) received via HTTP POST binding.
     * POST binding: Base64-encoded (no DEFLATE), XML signature inside the message.
     */
    private ResponseEntity<Void> handleSloResponsePost(String samlResponse, String relayState,
                                                         HttpServletRequest httpRequest) {
        try {
            String inResponseTo = samlService.processLogoutResponsePost(samlResponse);

            // Validate InResponseTo against stored SAML request state (single-use)
            if (inResponseTo != null) {
                boolean valid = sessionService.validateAndConsumeSamlRequestState(inResponseTo);
                if (!valid) {
                    log.warn("LogoutResponse (POST) InResponseTo not found or expired: {}", inResponseTo);
                }
            }

            log.info("SP-initiated SLO completed (POST binding): inResponseTo={}", inResponseTo);

            String redirectTo = config.getPostLogoutRedirectUri() != null
                    ? config.getPostLogoutRedirectUri() : "/";

            ResponseCookie clearCookie = AuthController.buildClearCookie();
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .header(HttpHeaders.LOCATION, redirectTo)
                    .build();

        } catch (Exception e) {
            log.error("SLO response processing failed (POST binding)", e);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, "/?error=slo_failed")
                    .build();
        }
    }

    /**
     * Handles IdP-initiated LogoutRequest received via HTTP POST Binding.
     * POST binding: Base64-encoded (no DEFLATE), XML signature inside the message.
     * After processing, sends a LogoutResponse back to Okta via HTTP Redirect Binding.
     */
    private ResponseEntity<Void> handleIdpLogoutRequestPost(String samlRequest, String relayState,
                                                              HttpServletRequest httpRequest) {
        try {
            LogoutRequestInfo logoutInfo = samlService.processLogoutRequestPost(samlRequest);

            sessionService.deleteSessionsBySessionIndex(logoutInfo.getSessionIndex());

            String sessionId = AuthController.extractSessionCookie(httpRequest);
            if (sessionId != null) {
                sessionService.deleteSession(sessionId);
            }

            log.info("IdP-initiated SLO completed (POST binding): requestId={}, sessionIndex={}",
                    logoutInfo.getRequestId(), logoutInfo.getSessionIndex());

            String logoutResponseUrl = samlService.buildLogoutResponseUrl(
                    logoutInfo.getRequestId(), relayState);

            ResponseCookie clearCookie = AuthController.buildClearCookie();
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .header(HttpHeaders.LOCATION, logoutResponseUrl)
                    .build();

        } catch (Exception e) {
            log.error("IdP-initiated SLO failed (POST binding)", e);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, "/?error=slo_failed")
                    .build();
        }
    }

    /**
     * SLO Req 1 + 3 + 4: Handle IdP-initiated LogoutRequest (HTTP Redirect Binding).
     *
     * <ol>
     *   <li>Validate signature (Req 5)</li>
     *   <li>Delete matching sessions via SessionIndex GSI (Req 4)</li>
     *   <li>Build and return signed LogoutResponse (Req 3)</li>
     * </ol>
     */
    private ResponseEntity<Void> handleIdpLogoutRequest(String samlRequest, String relayState,
                                                          String sigAlg, String signature,
                                                          HttpServletRequest httpRequest) {
        try {
            // Req 1 + 5: Parse and validate the LogoutRequest (signature verification inside)
            LogoutRequestInfo logoutInfo = samlService.processLogoutRequest(
                    samlRequest, relayState, sigAlg, signature);

            // Req 4: Delete all sessions associated with this SAML SessionIndex
            sessionService.deleteSessionsBySessionIndex(logoutInfo.getSessionIndex());

            // Also clear the current browser session (best-effort, cookie may not be sent
            // in cross-site contexts due to SameSite=Lax)
            String sessionId = AuthController.extractSessionCookie(httpRequest);
            if (sessionId != null) {
                sessionService.deleteSession(sessionId);
            }

            log.info("IdP-initiated SLO completed: requestId={}, sessionIndex={}",
                    logoutInfo.getRequestId(), logoutInfo.getSessionIndex());

            // Req 3: Send signed LogoutResponse back to Okta
            String logoutResponseUrl = samlService.buildLogoutResponseUrl(
                    logoutInfo.getRequestId(), relayState);

            ResponseCookie clearCookie = AuthController.buildClearCookie();
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .header(HttpHeaders.LOCATION, logoutResponseUrl)
                    .build();

        } catch (Exception e) {
            log.error("IdP-initiated SLO failed", e);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, "/?error=slo_failed")
                    .build();
        }
    }

    /**
     * Handles Okta's LogoutResponse (SAMLResponse) after SP-initiated SLO.
     * Validates InResponseTo against stored samlReq_ state, then redirects to post-logout URI.
     */
    private ResponseEntity<Void> handleSloResponse(String samlResponse, String relayState,
                                                     String sigAlg, String signature,
                                                     HttpServletRequest httpRequest) {
        try {
            String inResponseTo = samlService.processLogoutResponse(samlResponse, relayState, sigAlg, signature);

            // Validate InResponseTo against stored SAML request state (single-use)
            if (inResponseTo != null) {
                boolean valid = sessionService.validateAndConsumeSamlRequestState(inResponseTo);
                if (!valid) {
                    log.warn("LogoutResponse InResponseTo not found or expired: {}", inResponseTo);
                    // Non-fatal for test app — proceed to redirect
                }
            }

            log.info("SP-initiated SLO completed: inResponseTo={}", inResponseTo);

            String redirectTo = config.getPostLogoutRedirectUri() != null
                    ? config.getPostLogoutRedirectUri() : "/";

            ResponseCookie clearCookie = AuthController.buildClearCookie();
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.SET_COOKIE, clearCookie.toString())
                    .header(HttpHeaders.LOCATION, redirectTo)
                    .build();

        } catch (Exception e) {
            log.error("SLO response processing failed", e);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, "/?error=slo_failed")
                    .build();
        }
    }
}
