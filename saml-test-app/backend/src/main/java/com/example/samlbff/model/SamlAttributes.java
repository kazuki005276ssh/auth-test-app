package com.example.samlbff.model;

/**
 * User attributes extracted from a validated SAML Assertion.
 */
public class SamlAttributes {

    private final String nameId;
    private final String nameIdFormat;
    /** SAML SessionIndex — required for SLO LogoutRequest */
    private final String sessionIndex;
    private final String email;
    private final String name;

    public SamlAttributes(String nameId, String nameIdFormat,
                          String sessionIndex, String email, String name) {
        this.nameId = nameId;
        this.nameIdFormat = nameIdFormat;
        this.sessionIndex = sessionIndex;
        this.email = email;
        this.name = name;
    }

    public String getNameId() { return nameId; }
    public String getNameIdFormat() { return nameIdFormat; }
    public String getSessionIndex() { return sessionIndex; }
    public String getEmail() { return email; }
    public String getName() { return name; }
}
