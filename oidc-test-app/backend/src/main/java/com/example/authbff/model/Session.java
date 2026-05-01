package com.example.authbff.model;

/**
 * Represents a user session stored in DynamoDB.
 *
 * <p>DynamoDB schema:
 * <ul>
 *   <li>PK: {@code sessionId} (UUID) - session identifier stored in browser cookie</li>
 *   <li>{@code userId}  - Okta user subject (sub claim)</li>
 *   <li>{@code email}   - user email</li>
 *   <li>{@code name}    - user display name</li>
 *   <li>{@code sid}     - Okta session ID (for Front-Channel Logout lookup via GSI)</li>
 *   <li>{@code idToken} - Okta ID token (used as id_token_hint on logout)</li>
 *   <li>{@code ttl}     - Unix epoch expiry (DynamoDB auto-deletes expired items)</li>
 * </ul>
 *
 * <p>PKCE state entries share the same table with sessionId = "pkce_&lt;state&gt;"
 * and userId = "PKCE" to distinguish them from real sessions.
 */
public class Session {

    private String sessionId;
    private String userId;
    private String email;
    private String name;
    /** Okta session ID - used for Front-Channel Logout (GSI: sid-index) */
    private String sid;
    /** Okta ID token - sent as id_token_hint to Okta's logout endpoint */
    private String idToken;
    /** Unix epoch TTL for DynamoDB auto-expiry */
    private long ttl;

    public Session() {}

    public Session(String sessionId, String userId, String email, String name,
                   String sid, String idToken, long ttl) {
        this.sessionId = sessionId;
        this.userId = userId;
        this.email = email;
        this.name = name;
        this.sid = sid;
        this.idToken = idToken;
        this.ttl = ttl;
    }

    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getSid() { return sid; }
    public void setSid(String sid) { this.sid = sid; }

    public String getIdToken() { return idToken; }
    public void setIdToken(String idToken) { this.idToken = idToken; }

    public long getTtl() { return ttl; }
    public void setTtl(long ttl) { this.ttl = ttl; }
}
