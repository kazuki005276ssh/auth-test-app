package com.example.samlbff.controller;

import com.example.samlbff.model.Session;
import com.example.samlbff.service.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;

/**
 * Protected API endpoints — accessible only after Lambda Authorizer validates the session cookie.
 */
@RestController
public class ApiController {

    private final SessionService sessionService;

    public ApiController(SessionService sessionService) {
        this.sessionService = sessionService;
    }

    /**
     * Returns the authenticated user's profile from the DynamoDB session.
     *
     * <p>The Lambda Authorizer has already validated the session cookie before this
     * controller is invoked. We re-read the session here to return fresh data.
     */
    @GetMapping("/api/me")
    public ResponseEntity<Map<String, String>> me(HttpServletRequest request) {
        String sessionId = AuthController.extractSessionCookie(request);
        if (sessionId == null) {
            return ResponseEntity.status(401).build();
        }

        Optional<Session> sessionOpt = sessionService.getSession(sessionId);
        if (sessionOpt.isEmpty()) {
            return ResponseEntity.status(401).build();
        }

        Session session = sessionOpt.get();
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store, no-cache, must-revalidate")
                .header(HttpHeaders.PRAGMA, "no-cache")
                .body(Map.of(
                        "nameId",  session.getNameId()  != null ? session.getNameId()  : "",
                        "email",   session.getEmail()   != null ? session.getEmail()   : "",
                        "name",    session.getName()    != null ? session.getName()    : ""
                ));
    }
}
