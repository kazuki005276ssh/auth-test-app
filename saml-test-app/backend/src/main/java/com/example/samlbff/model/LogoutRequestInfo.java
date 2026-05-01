package com.example.samlbff.model;

/**
 * Information extracted from a SAML LogoutRequest received from Okta (IdP-initiated SLO).
 */
public class LogoutRequestInfo {

    /** LogoutRequest ID — used as InResponseTo in the LogoutResponse */
    private final String requestId;
    /** NameID value from LogoutRequest — identifies the user */
    private final String nameId;
    /** NameID format URN */
    private final String nameIdFormat;
    /** SessionIndex from LogoutRequest — identifies the specific session to terminate */
    private final String sessionIndex;

    public LogoutRequestInfo(String requestId, String nameId, String nameIdFormat, String sessionIndex) {
        this.requestId = requestId;
        this.nameId = nameId;
        this.nameIdFormat = nameIdFormat;
        this.sessionIndex = sessionIndex;
    }

    public String getRequestId() { return requestId; }
    public String getNameId() { return nameId; }
    public String getNameIdFormat() { return nameIdFormat; }
    public String getSessionIndex() { return sessionIndex; }
}
