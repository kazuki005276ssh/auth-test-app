package com.example.samlauthorizer;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;

import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;

/**
 * HTTP API v2 Lambda Authorizer for the SAML SP test application.
 *
 * <p>Validates the {@code sessionId} HTTPOnly cookie against DynamoDB and returns
 * a simple authorizer response (isAuthorized + context).
 *
 * <p>Input event format (HTTP API v2 REQUEST authorizer):
 * <pre>
 * {
 *   "headers": { "cookie": "sessionId=<uuid>; ..." },
 *   ...
 * }
 * </pre>
 *
 * <p>Output format (simple response):
 * <pre>
 * {
 *   "isAuthorized": true,
 *   "context": { "nameId": "...", "email": "...", "sessionId": "..." }
 * }
 * </pre>
 *
 * <p>SAML_STATE marker: sessions with {@code nameId = "SAML_STATE"} are SAML request
 * state entries (not user sessions) and are rejected.
 */
public class SessionAuthorizer implements RequestHandler<Map<String, Object>, Map<String, Object>> {

    private static final String SAML_STATE_MARKER = "SAML_STATE";

    private final DynamoDbClient dynamoDb;
    private final String tableName;

    public SessionAuthorizer() {
        this.dynamoDb  = DynamoDbClient.builder()
                .httpClient(UrlConnectionHttpClient.create())
                .build();
        this.tableName = System.getenv("SESSION_TABLE_NAME");
    }

    @Override
    @SuppressWarnings("unchecked")
    public Map<String, Object> handleRequest(Map<String, Object> event, Context context) {
        try {
            // Extract Cookie header (HTTP API v2 lowercases headers)
            Map<String, String> headers = (Map<String, String>) event.get("headers");
            if (headers == null) return deny();

            String cookieHeader = headers.getOrDefault("cookie", headers.get("Cookie"));
            if (cookieHeader == null) return deny();

            String sessionId = extractSessionId(cookieHeader);
            if (sessionId == null) return deny();

            Optional<Map<String, AttributeValue>> itemOpt = getValidSession(sessionId);
            if (itemOpt.isEmpty()) return deny();

            Map<String, AttributeValue> item = itemOpt.get();
            String nameId = getStr(item, "nameId");
            String email  = getStr(item, "email");

            return allow(Map.of(
                    "nameId",    nameId,
                    "email",     email,
                    "sessionId", sessionId
            ));
        } catch (Exception e) {
            context.getLogger().log("Authorizer error: " + e.getMessage());
            return deny();
        }
    }

    private Optional<Map<String, AttributeValue>> getValidSession(String sessionId) {
        GetItemResponse response = dynamoDb.getItem(GetItemRequest.builder()
                .tableName(tableName)
                .key(Map.of("sessionId", AttributeValue.fromS(sessionId)))
                .build());

        if (!response.hasItem()) return Optional.empty();

        Map<String, AttributeValue> item = response.item();

        // Reject SAML state entries (samlReq_ prefixed records)
        AttributeValue nameIdAttr = item.get("nameId");
        if (nameIdAttr == null || SAML_STATE_MARKER.equals(nameIdAttr.s())) {
            return Optional.empty();
        }

        // Validate TTL
        AttributeValue ttlAttr = item.get("ttl");
        if (ttlAttr == null) return Optional.empty();
        long ttl = Long.parseLong(ttlAttr.n());
        if (ttl < Instant.now().getEpochSecond()) return Optional.empty();

        return Optional.of(item);
    }

    private String extractSessionId(String cookieHeader) {
        return Arrays.stream(cookieHeader.split(";"))
                .map(String::trim)
                .filter(c -> c.startsWith("sessionId="))
                .map(c -> c.substring("sessionId=".length()))
                .findFirst()
                .orElse(null);
    }

    private String getStr(Map<String, AttributeValue> item, String key) {
        AttributeValue val = item.get(key);
        return val != null ? val.s() : "";
    }

    private Map<String, Object> allow(Map<String, String> ctx) {
        return Map.of("isAuthorized", true, "context", ctx);
    }

    private Map<String, Object> deny() {
        return Map.of("isAuthorized", false);
    }
}
