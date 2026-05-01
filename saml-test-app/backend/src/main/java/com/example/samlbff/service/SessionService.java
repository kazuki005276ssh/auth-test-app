package com.example.samlbff.service;

import com.example.samlbff.model.Session;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.*;

import java.time.Instant;
import java.util.*;

/**
 * Manages SAML SP sessions and SAML request state in DynamoDB.
 *
 * <p>Session types stored:
 * <ul>
 *   <li>User session: PK = UUID, nameId = "SAML_STATE" marker absent</li>
 *   <li>SAML request state: PK = "samlReq_&lt;requestId&gt;", nameId = "SAML_STATE"</li>
 * </ul>
 *
 * <p>GSI {@code sessionIndex-index} enables SLO:
 * Okta sends SessionIndex in LogoutRequest → look up app session → delete.
 */
@Service
public class SessionService {

    private static final Logger log = LoggerFactory.getLogger(SessionService.class);

    private static final long SESSION_TTL_SECONDS = 3600L;
    private static final long SAML_STATE_TTL_SECONDS = 300L;
    private static final String SAML_STATE_MARKER = "SAML_STATE";

    private final DynamoDbClient dynamoDbClient;
    private final String tableName;

    public SessionService(DynamoDbClient dynamoDbClient) {
        this.dynamoDbClient = dynamoDbClient;
        this.tableName = System.getenv("SESSION_TABLE_NAME");
    }

    // -------------------------------------------------------------------------
    // User Session CRUD
    // -------------------------------------------------------------------------

    public Session createSession(String nameId, String nameIdFormat, String sessionIndex,
                                 String email, String name) {
        String sessionId = UUID.randomUUID().toString();
        long ttl = Instant.now().getEpochSecond() + SESSION_TTL_SECONDS;

        Map<String, AttributeValue> item = new HashMap<>();
        item.put("sessionId",    AttributeValue.fromS(sessionId));
        item.put("nameId",       AttributeValue.fromS(nameId));
        item.put("nameIdFormat", AttributeValue.fromS(nameIdFormat != null ? nameIdFormat : ""));
        item.put("sessionIndex", AttributeValue.fromS(sessionIndex != null ? sessionIndex : ""));
        item.put("email",        AttributeValue.fromS(email != null ? email : ""));
        item.put("name",         AttributeValue.fromS(name  != null ? name  : ""));
        item.put("ttl",          AttributeValue.fromN(String.valueOf(ttl)));

        dynamoDbClient.putItem(PutItemRequest.builder().tableName(tableName).item(item).build());

        log.debug("SAML session created: sessionId={}, nameId={}, sessionIndex={}",
                sessionId, nameId, sessionIndex);
        return new Session(sessionId, nameId, nameIdFormat, sessionIndex, email, name, ttl);
    }

    public Optional<Session> getSession(String sessionId) {
        GetItemResponse response = dynamoDbClient.getItem(GetItemRequest.builder()
                .tableName(tableName)
                .key(Map.of("sessionId", AttributeValue.fromS(sessionId)))
                .build());

        if (!response.hasItem()) return Optional.empty();

        Map<String, AttributeValue> item = response.item();

        // Skip SAML state entries
        if (SAML_STATE_MARKER.equals(item.get("nameId").s())) return Optional.empty();

        long ttl = Long.parseLong(item.get("ttl").n());
        if (ttl < Instant.now().getEpochSecond()) return Optional.empty();

        return Optional.of(mapToSession(item));
    }

    public void deleteSession(String sessionId) {
        dynamoDbClient.deleteItem(DeleteItemRequest.builder()
                .tableName(tableName)
                .key(Map.of("sessionId", AttributeValue.fromS(sessionId)))
                .build());
        log.debug("Session deleted: sessionId={}", sessionId);
    }

    /**
     * Finds and deletes all sessions matching a SAML SessionIndex.
     * Called during IdP-initiated SLO (Okta sends LogoutRequest with SessionIndex).
     *
     * @param sessionIndex SAML SessionIndex from Okta's LogoutRequest
     * @return list of deleted sessions (for logging)
     */
    public List<Session> deleteSessionsBySessionIndex(String sessionIndex) {
        if (sessionIndex == null || sessionIndex.isBlank()) return List.of();

        QueryResponse response = dynamoDbClient.query(QueryRequest.builder()
                .tableName(tableName)
                .indexName("sessionIndex-index")
                .keyConditionExpression("sessionIndex = :si")
                .expressionAttributeValues(Map.of(":si", AttributeValue.fromS(sessionIndex)))
                .build());

        List<Session> deleted = new ArrayList<>();
        for (Map<String, AttributeValue> item : response.items()) {
            String sid = item.get("sessionId").s();
            getSession(sid).ifPresent(s -> {
                deleteSession(sid);
                deleted.add(s);
            });
        }

        log.info("Sessions deleted by sessionIndex={}, count={}", sessionIndex, deleted.size());
        return deleted;
    }

    // -------------------------------------------------------------------------
    // SAML Request State (for SP-initiated SLO InResponseTo validation)
    // -------------------------------------------------------------------------

    /**
     * Stores a pending SAML request ID temporarily (5-minute TTL).
     * Used to validate the InResponseTo in LogoutResponse.
     */
    public void saveSamlRequestState(String requestId, String relayState) {
        long ttl = Instant.now().getEpochSecond() + SAML_STATE_TTL_SECONDS;

        Map<String, AttributeValue> item = new HashMap<>();
        item.put("sessionId",    AttributeValue.fromS("samlReq_" + requestId));
        item.put("nameId",       AttributeValue.fromS(SAML_STATE_MARKER));
        item.put("nameIdFormat", AttributeValue.fromS(""));
        // GSI key cannot be empty string — omit sessionIndex for SAML state records
        item.put("email",        AttributeValue.fromS(relayState != null ? relayState : ""));
        item.put("name",         AttributeValue.fromS(""));
        item.put("ttl",          AttributeValue.fromN(String.valueOf(ttl)));

        dynamoDbClient.putItem(PutItemRequest.builder().tableName(tableName).item(item).build());
    }

    /** Returns true if a pending request with this ID exists (not expired). */
    public boolean validateAndConsumeSamlRequestState(String requestId) {
        GetItemResponse response = dynamoDbClient.getItem(GetItemRequest.builder()
                .tableName(tableName)
                .key(Map.of("sessionId", AttributeValue.fromS("samlReq_" + requestId)))
                .build());

        if (!response.hasItem()) return false;

        Map<String, AttributeValue> item = response.item();
        long ttl = Long.parseLong(item.get("ttl").n());
        if (ttl < Instant.now().getEpochSecond()) return false;

        // Single-use: delete after validation
        deleteSession("samlReq_" + requestId);
        return true;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private Session mapToSession(Map<String, AttributeValue> item) {
        return new Session(
                item.get("sessionId").s(),
                getStr(item, "nameId"),
                getStr(item, "nameIdFormat"),
                getStr(item, "sessionIndex"),
                getStr(item, "email"),
                getStr(item, "name"),
                Long.parseLong(item.get("ttl").n())
        );
    }

    private String getStr(Map<String, AttributeValue> item, String key) {
        AttributeValue val = item.get(key);
        return val != null ? val.s() : "";
    }
}
