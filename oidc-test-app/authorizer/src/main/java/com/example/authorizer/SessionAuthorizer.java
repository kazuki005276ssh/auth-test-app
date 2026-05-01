package com.example.authorizer;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * HTTP API v2 Lambda Authorizer: validates session cookies against DynamoDB.
 *
 * <h3>Request (HTTP API v2 format)</h3>
 * <pre>
 * {
 *   "version": "2.0",
 *   "type": "REQUEST",
 *   "headers": { "cookie": "sessionId=abc123; other=value" },
 *   "identitySource": "sessionId=abc123; other=value",
 *   ...
 * }
 * </pre>
 *
 * <h3>Response (simple response format)</h3>
 * <pre>
 * {
 *   "isAuthorized": true,
 *   "context": { "userId": "user123", "email": "user@example.com" }
 * }
 * </pre>
 *
 * <h3>Authorization Logic</h3>
 * <ol>
 *   <li>Extract {@code sessionId} from Cookie header</li>
 *   <li>Look up session in DynamoDB</li>
 *   <li>Validate session exists, is a user session (not PKCE), and has not expired</li>
 *   <li>Return isAuthorized=true with user context, or isAuthorized=false</li>
 * </ol>
 *
 * <p>Caching is disabled in the CDK stack ({@code resultsCacheTtl=0}) because sessions
 * can be invalidated at any time via Front-Channel Logout.
 */
public class SessionAuthorizer implements RequestHandler<Map<String, Object>, Map<String, Object>> {

    private static final String SESSION_COOKIE_NAME = "sessionId";
    private static final String PKCE_MARKER = "PKCE";

    private final DynamoDbClient dynamoDbClient;
    private final String tableName;

    public SessionAuthorizer() {
        this.dynamoDbClient = DynamoDbClient.builder()
                .httpClient(UrlConnectionHttpClient.create())
                .build();
        this.tableName = System.getenv("SESSION_TABLE_NAME");
    }

    @Override
    @SuppressWarnings("unchecked")
    public Map<String, Object> handleRequest(Map<String, Object> event, Context context) {
        try {
            // Extract Cookie header from HTTP API v2 event
            Map<String, String> headers = (Map<String, String>) event.get("headers");
            if (headers == null) {
                context.getLogger().log("No headers in authorizer event");
                return deny();
            }

            // Cookie header is lowercase in HTTP API v2
            String cookieHeader = headers.get("cookie");
            if (cookieHeader == null || cookieHeader.isBlank()) {
                return deny();
            }

            // Parse sessionId cookie
            String sessionId = parseCookie(cookieHeader, SESSION_COOKIE_NAME);
            if (sessionId == null || sessionId.isBlank()) {
                return deny();
            }

            // Look up session in DynamoDB
            GetItemResponse response = dynamoDbClient.getItem(GetItemRequest.builder()
                    .tableName(tableName)
                    .key(Map.of("sessionId", AttributeValue.fromS(sessionId)))
                    .build());

            if (!response.hasItem()) {
                return deny();
            }

            Map<String, AttributeValue> item = response.item();

            // Reject PKCE state entries (PK starts with "pkce_", userId = "PKCE")
            String userId = item.get("userId").s();
            if (PKCE_MARKER.equals(userId)) {
                return deny();
            }

            // Check TTL (DynamoDB TTL deletion is eventual - guard against stale items)
            long ttl = Long.parseLong(item.get("ttl").n());
            if (ttl < Instant.now().getEpochSecond()) {
                context.getLogger().log("Session expired: " + sessionId);
                return deny();
            }

            // Authorized: pass user context to the backend Lambda
            String email = getStr(item, "email");
            Map<String, String> authorizedContext = new HashMap<>();
            authorizedContext.put("userId", userId);
            authorizedContext.put("email", email);
            authorizedContext.put("sessionId", sessionId);

            return allow(authorizedContext);

        } catch (Exception e) {
            context.getLogger().log("Authorizer error: " + e.getMessage());
            return deny();
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private Map<String, Object> allow(Map<String, String> ctx) {
        Map<String, Object> response = new HashMap<>();
        response.put("isAuthorized", true);
        response.put("context", ctx);
        return response;
    }

    private Map<String, Object> deny() {
        Map<String, Object> response = new HashMap<>();
        response.put("isAuthorized", false);
        return response;
    }

    /**
     * Parses a single cookie value from a Cookie header string.
     * e.g. "sessionId=abc123; Path=/; other=value" → "abc123"
     */
    private String parseCookie(String cookieHeader, String name) {
        for (String part : cookieHeader.split(";")) {
            String trimmed = part.trim();
            if (trimmed.startsWith(name + "=")) {
                return trimmed.substring(name.length() + 1).trim();
            }
        }
        return null;
    }

    private String getStr(Map<String, AttributeValue> item, String key) {
        AttributeValue val = item.get(key);
        return val != null ? val.s() : "";
    }
}
