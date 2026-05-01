package com.example.samlbff.model;

/**
 * User session stored in DynamoDB for SAML SP.
 *
 * <p>DynamoDB schema:
 * <ul>
 *   <li>PK: {@code sessionId} (UUID) - stored in browser HTTPOnly cookie</li>
 *   <li>{@code nameId}        - SAML NameID value (e.g. user email from Okta)</li>
 *   <li>{@code nameIdFormat}  - SAML NameID format URN</li>
 *   <li>{@code sessionIndex}  - SAML SessionIndex (for SLO lookup via GSI)</li>
 *   <li>{@code email}         - user email from SAML attributes</li>
 *   <li>{@code name}          - user display name from SAML attributes</li>
 *   <li>{@code ttl}           - Unix epoch expiry for DynamoDB auto-deletion</li>
 * </ul>
 *
 * <p>SAML request state entries share the same table:
 * sessionId = "samlReq_&lt;requestId&gt;", nameId = "SAML_STATE"
 */
public class Session {

    private String sessionId;
    /** SAML NameID value — used as identifier in LogoutRequest */
    private String nameId;
    /** SAML NameID format URN — must match exactly in LogoutRequest */
    private String nameIdFormat;
    /** SAML SessionIndex — used for SLO session lookup via DynamoDB GSI */
    private String sessionIndex;
    private String email;
    private String name;
    private long ttl;

    public Session() {}

    public Session(String sessionId, String nameId, String nameIdFormat,
                   String sessionIndex, String email, String name, long ttl) {
        this.sessionId = sessionId;
        this.nameId = nameId;
        this.nameIdFormat = nameIdFormat;
        this.sessionIndex = sessionIndex;
        this.email = email;
        this.name = name;
        this.ttl = ttl;
    }

    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public String getNameId() { return nameId; }
    public void setNameId(String nameId) { this.nameId = nameId; }
    public String getNameIdFormat() { return nameIdFormat; }
    public void setNameIdFormat(String nameIdFormat) { this.nameIdFormat = nameIdFormat; }
    public String getSessionIndex() { return sessionIndex; }
    public void setSessionIndex(String sessionIndex) { this.sessionIndex = sessionIndex; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public long getTtl() { return ttl; }
    public void setTtl(long ttl) { this.ttl = ttl; }
}
