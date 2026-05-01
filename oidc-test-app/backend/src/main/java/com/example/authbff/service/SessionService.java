package com.example.authbff.service;

import com.example.authbff.model.Session;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.*;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Manages user sessions and PKCE states in DynamoDB.
 *
 * <p>Session lifecycle:
 * <ol>
 *   <li>PKCE state: stored temporarily during OIDC authorization (5-min TTL),
 *       PK = "pkce_&lt;state&gt;", userId = "PKCE"</li>
 *   <li>User session: created after OIDC callback, TTL = 1 hour</li>
 *   <li>Front-Channel Logout: sessions looked up by Okta {@code sid} via GSI</li>
 * </ol>
 */
@Service
public class SessionService {

    private static final Logger log = LoggerFactory.getLogger(SessionService.class);

    private static final long SESSION_TTL_SECONDS = 3600L;  // 1 hour
    private static final long PKCE_TTL_SECONDS = 300L;      // 5 minutes
    private static final String PKCE_MARKER = "PKCE";

    private final DynamoDbClient dynamoDbClient;
    private final String tableName;

    public SessionService(DynamoDbClient dynamoDbClient) {
        this.dynamoDbClient = dynamoDbClient;
        this.tableName = System.getenv("SESSION_TABLE_NAME");
    }

    // -------------------------------------------------------------------------
    // User Session Operations
    // -------------------------------------------------------------------------

    /**
     * Creates a new user session in DynamoDB and returns it.
     *
     * @param userId  Okta user subject (sub claim)
     * @param email   user email
     * @param name    user display name
     * @param sid     Okta session ID (for Front-Channel Logout lookup)
     * @param idToken Okta ID token (used as id_token_hint on logout)
     */
    public Session createSession(String userId, String email, String name,
                                 String sid, String idToken) {
        String sessionId = UUID.randomUUID().toString();
        long ttl = Instant.now().getEpochSecond() + SESSION_TTL_SECONDS;

        Map<String, AttributeValue> item = new HashMap<>();
        item.put("sessionId", AttributeValue.fromS(sessionId));
        item.put("userId",    AttributeValue.fromS(userId));
        item.put("email",     AttributeValue.fromS(email != null ? email : ""));
        item.put("name",      AttributeValue.fromS(name  != null ? name  : email != null ? email : ""));
        if (sid != null && !sid.isBlank()) {
            item.put("sid", AttributeValue.fromS(sid));
        }
        item.put("idToken",   AttributeValue.fromS(idToken));
        item.put("ttl",       AttributeValue.fromN(String.valueOf(ttl)));

        dynamoDbClient.putItem(PutItemRequest.builder()
                .tableName(tableName)
                .item(item)
                .build());

        log.debug("Session created: sessionId={}, userId={}, sid={}", sessionId, userId, sid);
        return new Session(sessionId, userId, email, name, sid, idToken, ttl);
    }

    /**
     * Retrieves a session by its session ID.
     * Returns {@link Optional#empty()} if the session is not found or has expired.
     */
    public Optional<Session> getSession(String sessionId) {
        Map<String, AttributeValue> key = Map.of(
                "sessionId", AttributeValue.fromS(sessionId)
        );

        GetItemResponse response = dynamoDbClient.getItem(GetItemRequest.builder()
                .tableName(tableName)
                .key(key)
                .build());

        if (!response.hasItem()) {
            return Optional.empty();
        }

        Map<String, AttributeValue> item = response.item();

        // Skip PKCE state entries
        String userId = item.get("userId").s();
        if (PKCE_MARKER.equals(userId)) {
            return Optional.empty();
        }

        // Guard against DynamoDB TTL eventual consistency (items may linger briefly)
        long ttl = Long.parseLong(item.get("ttl").n());
        if (ttl < Instant.now().getEpochSecond()) {
            log.debug("Session expired: sessionId={}", sessionId);
            return Optional.empty();
        }

        return Optional.of(mapToSession(item));
    }

    /**
     * Deletes a session by session ID.
     */
    public void deleteSession(String sessionId) {
        dynamoDbClient.deleteItem(DeleteItemRequest.builder()
                .tableName(tableName)
                .key(Map.of("sessionId", AttributeValue.fromS(sessionId)))
                .build());
        log.debug("Session deleted: sessionId={}", sessionId);
    }

    /**
     * Deletes all sessions associated with a given Okta session ID (sid).
     *
     * <p>Called during Front-Channel Logout when Okta identifies the session
     * by its own session ID ({@code sid}), not by our app session ID.
     *
     * @param sid Okta session ID from the front-channel logout query parameter
     */
    public void deleteSessionBySid(String sid) {
        if (sid == null || sid.isBlank()) {
            return;
        }

        // Query the GSI to find all app sessions tied to this Okta session
        QueryResponse response = dynamoDbClient.query(QueryRequest.builder()
                .tableName(tableName)
                .indexName("sid-index")
                .keyConditionExpression("sid = :sid")
                .expressionAttributeValues(Map.of(":sid", AttributeValue.fromS(sid)))
                .build());

        for (Map<String, AttributeValue> item : response.items()) {
            String sessionId = item.get("sessionId").s();
            deleteSession(sessionId);
        }

        log.info("Sessions deleted by sid={}, count={}", sid, response.count());
    }

    // -------------------------------------------------------------------------
    // PKCE State Operations
    // -------------------------------------------------------------------------

    /**
     * Stores a PKCE code verifier temporarily (5-minute TTL).
     * Key: "pkce_&lt;state&gt;", distinguishable by userId = "PKCE".
     */
    public void savePkceState(String state, String codeVerifier) {
        long ttl = Instant.now().getEpochSecond() + PKCE_TTL_SECONDS;

        Map<String, AttributeValue> item = new HashMap<>();
        item.put("sessionId", AttributeValue.fromS("pkce_" + state));
        item.put("userId",    AttributeValue.fromS(PKCE_MARKER));
        // Do NOT set sid/email/name - DynamoDB GSI key (sid) cannot be empty string
        // Store codeVerifier in idToken field (reused for PKCE state)
        item.put("idToken",   AttributeValue.fromS(codeVerifier));
        item.put("ttl",       AttributeValue.fromN(String.valueOf(ttl)));

        dynamoDbClient.putItem(PutItemRequest.builder()
                .tableName(tableName)
                .item(item)
                .build());
    }

    /**
     * Retrieves and returns the PKCE code verifier for a given state.
     * Returns {@link Optional#empty()} if the state is not found or has expired.
     */
    public Optional<String> getPkceCodeVerifier(String state) {
        Map<String, AttributeValue> key = Map.of(
                "sessionId", AttributeValue.fromS("pkce_" + state)
        );

        GetItemResponse response = dynamoDbClient.getItem(GetItemRequest.builder()
                .tableName(tableName)
                .key(key)
                .build());

        if (!response.hasItem()) {
            return Optional.empty();
        }

        Map<String, AttributeValue> item = response.item();

        // Validate it's a PKCE entry
        if (!PKCE_MARKER.equals(item.get("userId").s())) {
            return Optional.empty();
        }

        // Check TTL
        long ttl = Long.parseLong(item.get("ttl").n());
        if (ttl < Instant.now().getEpochSecond()) {
            return Optional.empty();
        }

        return Optional.of(item.get("idToken").s()); // codeVerifier stored in idToken field
    }

    /**
     * Deletes the PKCE state for a given state parameter (after use).
     */
    public void deletePkceState(String state) {
        dynamoDbClient.deleteItem(DeleteItemRequest.builder()
                .tableName(tableName)
                .key(Map.of("sessionId", AttributeValue.fromS("pkce_" + state)))
                .build());
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private Session mapToSession(Map<String, AttributeValue> item) {
        return new Session(
                item.get("sessionId").s(),
                item.get("userId").s(),
                getStr(item, "email"),
                getStr(item, "name"),
                getStr(item, "sid"),
                getStr(item, "idToken"),
                Long.parseLong(item.get("ttl").n())
        );
    }

    private String getStr(Map<String, AttributeValue> item, String key) {
        AttributeValue val = item.get(key);
        return val != null ? val.s() : "";
    }
}
