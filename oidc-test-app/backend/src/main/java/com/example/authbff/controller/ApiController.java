package com.example.authbff.controller;

import com.example.authbff.model.Session;
import com.example.authbff.service.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;

/**
 * Protected API endpoints (require valid session cookie).
 *
 * <p>These routes are protected by the Lambda Authorizer in API Gateway.
 * The authorizer validates the sessionId cookie against DynamoDB before
 * the request reaches this controller.
 */
@RestController
@RequestMapping("/api")
public class ApiController {

    private final SessionService sessionService;

    public ApiController(SessionService sessionService) {
        this.sessionService = sessionService;
    }

    /**
     * Returns the authenticated user's information.
     *
     * <p>The Lambda Authorizer has already validated the session cookie.
     * This controller retrieves the full session from DynamoDB using the cookie value.
     *
     * <p>Note: The authorizer context (userId, email) could also be passed via
     * API Gateway context variables, but reading from DynamoDB here ensures
     * we always have the latest session data.
     */
    @GetMapping("/me")
    public ResponseEntity<?> me(HttpServletRequest request) {
        String sessionId = AuthController.extractSessionCookie(request);

        if (sessionId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "No session cookie"));
        }

        Optional<Session> session = sessionService.getSession(sessionId);

        if (session.isEmpty()) {
            return ResponseEntity.status(401).body(Map.of("error", "Session not found or expired"));
        }

        Session s = session.get();
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store, no-cache, must-revalidate")
                .header(HttpHeaders.PRAGMA, "no-cache")
                .body(Map.of(
                        "userId", s.getUserId(),
                        "email",  s.getEmail(),
                        "name",   s.getName()
                ));
    }
}
