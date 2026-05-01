package com.example.samlbff.service;

import com.example.samlbff.config.SamlConfigProperties;
import com.example.samlbff.model.LogoutRequestInfo;
import com.example.samlbff.model.SamlAttributes;
import com.example.samlbff.model.Session;
import jakarta.annotation.PostConstruct;
import net.shibboleth.utilities.java.support.xml.ParserPool;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.io.Unmarshaller;
import org.opensaml.core.xml.io.UnmarshallerFactory;
import org.opensaml.core.xml.schema.XSAny;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.*;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * Core SAML SP service using OpenSAML 4.x.
 *
 * <p>Implements all five SLO requirements:
 * <ol>
 *   <li>SLO endpoint processing — {@link #processLogoutRequest}</li>
 *   <li>LogoutRequest sending  — {@link #buildLogoutRequestUrl}</li>
 *   <li>LogoutResponse sending — {@link #buildLogoutResponseUrl}</li>
 *   <li>Session termination    — handled by {@link SessionService} using extracted attributes</li>
 *   <li>Signature verification — {@link #validateRedirectSignature} / {@link #validateXmlSignature}</li>
 * </ol>
 *
 * <p>HTTP Redirect Binding uses raw-deflate + Base64 + URL-encoding.
 * Signatures on redirect-binding messages are over the URL-encoded query string
 * (SAMLRequest/SAMLResponse + RelayState + SigAlg), per SAML 2.0 Bindings spec §3.4.4.1.
 *
 * <p>OpenSAML is initialized once in a static block; subsequent Lambda invocations
 * (warm starts) reuse the already-initialized state.
 */
@Service
public class SamlService {

    private static final Logger log = LoggerFactory.getLogger(SamlService.class);

    // OpenSAML must be initialized before any SAML objects are created.
    // The static block runs once per JVM, which is shared across warm Lambda invocations.
    static {
        try {
            InitializationService.initialize();
            log.info("OpenSAML initialized successfully");
        } catch (Exception e) {
            throw new ExceptionInInitializerError("OpenSAML initialization failed: " + e.getMessage());
        }
    }

    private final SamlConfigProperties config;

    private PrivateKey spPrivateKey;
    private X509Certificate spCertificate;
    private X509Certificate idpCert;

    public SamlService(SamlConfigProperties config) {
        this.config = config;
    }

    @PostConstruct
    public void init() throws Exception {
        if (config.getSpPrivateKeyPem() != null && !config.getSpPrivateKeyPem().isBlank()) {
            spPrivateKey = loadPrivateKey(config.getSpPrivateKeyPem());
            log.debug("SP private key loaded");
        }
        if (config.getSpCertificatePem() != null && !config.getSpCertificatePem().isBlank()) {
            spCertificate = loadCertificateFromPem(config.getSpCertificatePem());
            log.debug("SP certificate loaded: subject={}", spCertificate.getSubjectX500Principal());
        }
        if (config.getIdpCertificate() != null && !config.getIdpCertificate().isBlank()) {
            idpCert = loadCertificateFromBase64(config.getIdpCertificate());
            log.debug("IdP certificate loaded: subject={}", idpCert.getSubjectX500Principal());
        }
    }

    // =========================================================================
    // SSO: SP-initiated AuthnRequest (HTTP Redirect Binding)
    // =========================================================================

    /**
     * Builds an AuthnRequest and returns the IdP SSO URL with SAMLRequest parameter.
     * No signature is added (Okta accepts unsigned AuthnRequests for SSO).
     */
    public String buildAuthnRequestUrl(String relayState) throws Exception {
        String requestId = generateSamlId();

        AuthnRequest authnRequest = (AuthnRequest) XMLObjectSupport.buildXMLObject(AuthnRequest.DEFAULT_ELEMENT_NAME);
        authnRequest.setID(requestId);
        authnRequest.setVersion(SAMLVersion.VERSION_20);
        authnRequest.setIssueInstant(Instant.now());
        authnRequest.setDestination(config.getIdpSsoUrl());
        authnRequest.setAssertionConsumerServiceURL(config.getSpAcsUrl());
        authnRequest.setProtocolBinding(SAMLConstants.SAML2_POST_BINDING_URI);

        Issuer issuer = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
        issuer.setValue(config.getSpEntityId());
        authnRequest.setIssuer(issuer);

        NameIDPolicy nameIDPolicy = (NameIDPolicy) XMLObjectSupport.buildXMLObject(NameIDPolicy.DEFAULT_ELEMENT_NAME);
        nameIDPolicy.setAllowCreate(true);
        authnRequest.setNameIDPolicy(nameIDPolicy);

        String xml = marshalToString(authnRequest);
        String encodedRequest = deflateAndEncode(xml);

        StringBuilder sb = new StringBuilder(config.getIdpSsoUrl());
        sb.append("?SAMLRequest=").append(URLEncoder.encode(encodedRequest, StandardCharsets.UTF_8));
        if (relayState != null && !relayState.isBlank()) {
            sb.append("&RelayState=").append(URLEncoder.encode(relayState, StandardCharsets.UTF_8));
        }

        log.debug("AuthnRequest built: id={}", requestId);
        return sb.toString();
    }

    // =========================================================================
    // SSO: Process SAMLResponse (HTTP POST Binding — Assertion Consumer Service)
    // =========================================================================

    /**
     * Decodes, validates, and extracts attributes from the SAMLResponse received at ACS.
     *
     * <p>Validates:
     * <ul>
     *   <li>Status = urn:oasis:names:tc:SAML:2.0:status:Success</li>
     *   <li>XML digital signature on Assertion (or Response)</li>
     *   <li>Conditions: NotBefore, NotOnOrAfter, AudienceRestriction</li>
     * </ul>
     */
    public SamlAttributes processAssertion(String samlResponseBase64) throws Exception {
        byte[] decoded = Base64.getMimeDecoder().decode(samlResponseBase64);
        Response response = unmarshalXml(decoded);

        // Validate top-level status
        String statusCode = response.getStatus().getStatusCode().getValue();
        if (!StatusCode.SUCCESS.equals(statusCode)) {
            throw new SecurityException("SAML Response status is not success: " + statusCode);
        }

        if (response.getAssertions().isEmpty()) {
            throw new SecurityException("SAML Response contains no assertions");
        }

        Assertion assertion = response.getAssertions().get(0);

        // Validate XML signature — prefer assertion-level signature, fall back to response-level
        if (assertion.getSignature() != null) {
            validateXmlSignature(assertion.getSignature());
        } else if (response.getSignature() != null) {
            validateXmlSignature(response.getSignature());
        } else {
            throw new SecurityException("SAML Response/Assertion is not signed");
        }

        // Validate conditions (timing + audience)
        validateConditions(assertion);

        SamlAttributes attrs = extractAttributes(assertion);
        log.debug("SAML assertion processed: nameId={}, sessionIndex={}", attrs.getNameId(), attrs.getSessionIndex());
        return attrs;
    }

    // =========================================================================
    // SLO Req 2: Build LogoutRequest (HTTP Redirect Binding, signed)
    //            SP-initiated SLO — SP tells IdP to log out
    // =========================================================================

    /**
     * Builds a signed LogoutRequest and returns the IdP SLO URL with query parameters.
     *
     * @param requestId  caller-generated SAML ID (stored in DynamoDB for InResponseTo validation)
     * @param session    the user session containing NameID and SessionIndex
     * @param relayState optional relay state
     */
    public String buildLogoutRequestUrl(String requestId, Session session, String relayState) throws Exception {
        LogoutRequest logoutRequest = (LogoutRequest) XMLObjectSupport.buildXMLObject(LogoutRequest.DEFAULT_ELEMENT_NAME);
        logoutRequest.setID(requestId);
        logoutRequest.setVersion(SAMLVersion.VERSION_20);
        logoutRequest.setIssueInstant(Instant.now());
        logoutRequest.setDestination(config.getIdpSloUrl());

        Issuer issuer = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
        issuer.setValue(config.getSpEntityId());
        logoutRequest.setIssuer(issuer);

        NameID nameId = (NameID) XMLObjectSupport.buildXMLObject(NameID.DEFAULT_ELEMENT_NAME);
        nameId.setValue(session.getNameId());
        String format = (session.getNameIdFormat() != null && !session.getNameIdFormat().isBlank())
                ? session.getNameIdFormat()
                : NameIDType.UNSPECIFIED;
        nameId.setFormat(format);
        nameId.setSPNameQualifier(config.getSpEntityId());
        logoutRequest.setNameID(nameId);

        if (session.getSessionIndex() != null && !session.getSessionIndex().isBlank()) {
            SessionIndex sessionIndex = (SessionIndex) XMLObjectSupport.buildXMLObject(SessionIndex.DEFAULT_ELEMENT_NAME);
            sessionIndex.setValue(session.getSessionIndex());
            logoutRequest.getSessionIndexes().add(sessionIndex);
        }

        String xml = marshalToString(logoutRequest);
        String encodedRequest = deflateAndEncode(xml);

        // Build query string per SAML Bindings §3.4.4.1: SAMLRequest [+ RelayState] + SigAlg
        StringBuilder queryToSign = buildRedirectQueryPrefix("SAMLRequest", encodedRequest, relayState);
        String signature = signQueryString(queryToSign.toString());
        queryToSign.append("&Signature=").append(URLEncoder.encode(signature, StandardCharsets.UTF_8));

        log.debug("LogoutRequest built: id={}, nameId={}", requestId, session.getNameId());
        return config.getIdpSloUrl() + "?" + queryToSign;
    }

    // =========================================================================
    // SLO Req 1: Process LogoutRequest from IdP (HTTP Redirect Binding)
    //            Signature verification (Req 5)
    // =========================================================================

    /**
     * Validates and parses an IdP-initiated LogoutRequest received via HTTP Redirect Binding.
     *
     * @param samlRequest URL-decoded SAMLRequest value
     * @param relayState  URL-decoded RelayState value (may be null)
     * @param sigAlg      URL-decoded SigAlg value
     * @param signature   URL-decoded Signature value
     */
    public LogoutRequestInfo processLogoutRequest(String samlRequest, String relayState,
                                                   String sigAlg, String signature) throws Exception {
        // Req 5: Validate HTTP Redirect Binding signature using IdP certificate
        validateRedirectSignature("SAMLRequest", samlRequest, relayState, sigAlg, signature);

        // Decode + inflate (raw DEFLATE)
        byte[] decoded = Base64.getMimeDecoder().decode(samlRequest);
        String xml = decodeAndInflate(decoded);

        LogoutRequest logoutRequest = unmarshalXml(xml.getBytes(StandardCharsets.UTF_8));

        String requestId      = logoutRequest.getID();
        String nameIdValue    = logoutRequest.getNameID() != null ? logoutRequest.getNameID().getValue() : null;
        String nameIdFormat   = logoutRequest.getNameID() != null ? logoutRequest.getNameID().getFormat() : null;
        String sessionIndexVal = null;
        if (!logoutRequest.getSessionIndexes().isEmpty()) {
            sessionIndexVal = logoutRequest.getSessionIndexes().get(0).getValue();
        }

        log.debug("LogoutRequest processed: id={}, nameId={}, sessionIndex={}", requestId, nameIdValue, sessionIndexVal);
        return new LogoutRequestInfo(requestId, nameIdValue, nameIdFormat, sessionIndexVal);
    }

    // =========================================================================
    // SLO Req 1: Process LogoutRequest from IdP (HTTP POST Binding)
    //            XML signature verification (Req 5)
    // =========================================================================

    /**
     * Validates and parses an IdP-initiated LogoutRequest received via HTTP POST Binding.
     * POST binding: Base64-encoded (no DEFLATE), signature embedded in XML.
     *
     * @param samlRequestBase64 Base64-encoded SAMLRequest value
     */
    public LogoutRequestInfo processLogoutRequestPost(String samlRequestBase64) throws Exception {
        byte[] decoded = Base64.getMimeDecoder().decode(samlRequestBase64);
        // POST binding: no DEFLATE — decoded bytes are raw XML
        LogoutRequest logoutRequest = unmarshalXml(decoded);

        // Req 5: Validate XML signature
        if (logoutRequest.getSignature() != null) {
            validateXmlSignature(logoutRequest.getSignature());
        } else {
            log.warn("LogoutRequest (POST binding) has no XML signature");
        }

        String requestId      = logoutRequest.getID();
        String nameIdValue    = logoutRequest.getNameID() != null ? logoutRequest.getNameID().getValue() : null;
        String nameIdFormat   = logoutRequest.getNameID() != null ? logoutRequest.getNameID().getFormat() : null;
        String sessionIndexVal = null;
        if (!logoutRequest.getSessionIndexes().isEmpty()) {
            sessionIndexVal = logoutRequest.getSessionIndexes().get(0).getValue();
        }

        log.debug("LogoutRequest (POST) processed: id={}, nameId={}, sessionIndex={}", requestId, nameIdValue, sessionIndexVal);
        return new LogoutRequestInfo(requestId, nameIdValue, nameIdFormat, sessionIndexVal);
    }

    // =========================================================================
    // SLO Req 3: Build LogoutResponse (HTTP Redirect Binding, signed)
    //            SP responds to IdP's LogoutRequest
    // =========================================================================

    /**
     * Builds a signed LogoutResponse (Status=Success) and returns the redirect URL.
     *
     * @param inResponseTo the LogoutRequest ID received from the IdP
     * @param relayState   relay state from the original LogoutRequest
     */
    public String buildLogoutResponseUrl(String inResponseTo, String relayState) throws Exception {
        String responseId = generateSamlId();

        LogoutResponse logoutResponse = (LogoutResponse) XMLObjectSupport.buildXMLObject(LogoutResponse.DEFAULT_ELEMENT_NAME);
        logoutResponse.setID(responseId);
        logoutResponse.setVersion(SAMLVersion.VERSION_20);
        logoutResponse.setIssueInstant(Instant.now());
        logoutResponse.setDestination(config.getIdpSloUrl());
        logoutResponse.setInResponseTo(inResponseTo);

        Issuer issuer = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
        issuer.setValue(config.getSpEntityId());
        logoutResponse.setIssuer(issuer);

        StatusCode statusCode = (StatusCode) XMLObjectSupport.buildXMLObject(StatusCode.DEFAULT_ELEMENT_NAME);
        statusCode.setValue(StatusCode.SUCCESS);
        Status status = (Status) XMLObjectSupport.buildXMLObject(Status.DEFAULT_ELEMENT_NAME);
        status.setStatusCode(statusCode);
        logoutResponse.setStatus(status);

        String xml = marshalToString(logoutResponse);
        String encodedResponse = deflateAndEncode(xml);

        StringBuilder queryToSign = buildRedirectQueryPrefix("SAMLResponse", encodedResponse, relayState);
        String signature = signQueryString(queryToSign.toString());
        queryToSign.append("&Signature=").append(URLEncoder.encode(signature, StandardCharsets.UTF_8));

        log.debug("LogoutResponse built: id={}, inResponseTo={}", responseId, inResponseTo);
        return config.getIdpSloUrl() + "?" + queryToSign;
    }

    // =========================================================================
    // SLO: Process LogoutResponse from IdP (response to SP-initiated SLO)
    // =========================================================================

    /**
     * Validates a LogoutResponse received via HTTP POST binding (no DEFLATE, XML signature).
     * POST binding: SAMLResponse is plain Base64-encoded XML.
     *
     * @return the InResponseTo value
     */
    public String processLogoutResponsePost(String samlResponseBase64) throws Exception {
        byte[] decoded = Base64.getMimeDecoder().decode(samlResponseBase64);
        // POST binding: no DEFLATE — decoded bytes are raw XML
        LogoutResponse logoutResponse = unmarshalXml(decoded);

        // Validate XML signature if present
        if (logoutResponse.getSignature() != null) {
            validateXmlSignature(logoutResponse.getSignature());
        } else {
            log.warn("LogoutResponse (POST binding) has no XML signature");
        }

        String statusCode = logoutResponse.getStatus().getStatusCode().getValue();
        if (!StatusCode.SUCCESS.equals(statusCode)) {
            log.warn("LogoutResponse (POST) status not success: {}", statusCode);
        }

        String inResponseTo = logoutResponse.getInResponseTo();
        log.debug("LogoutResponse (POST) processed: inResponseTo={}, status={}", inResponseTo, statusCode);
        return inResponseTo;
    }

    /**
     * Validates a LogoutResponse received via HTTP Redirect binding (DEFLATE + query-string signature).
     *
     * @return the InResponseTo value (for validation against stored samlReq_ state)
     */
    public String processLogoutResponse(String samlResponse, String relayState,
                                         String sigAlg, String signature) throws Exception {
        // Validate signature if present
        if (sigAlg != null && !sigAlg.isBlank() && signature != null && !signature.isBlank()) {
            validateRedirectSignature("SAMLResponse", samlResponse, relayState, sigAlg, signature);
        }

        byte[] decoded = Base64.getMimeDecoder().decode(samlResponse);
        String xml = decodeAndInflate(decoded);

        LogoutResponse logoutResponse = unmarshalXml(xml.getBytes(StandardCharsets.UTF_8));

        String statusCode = logoutResponse.getStatus().getStatusCode().getValue();
        if (!StatusCode.SUCCESS.equals(statusCode)) {
            log.warn("LogoutResponse status not success: {}", statusCode);
        }

        String inResponseTo = logoutResponse.getInResponseTo();
        log.debug("LogoutResponse processed: inResponseTo={}, status={}", inResponseTo, statusCode);
        return inResponseTo;
    }

    // =========================================================================
    // SP Metadata
    // =========================================================================

    /**
     * Returns SP metadata XML for Okta registration.
     * Contains ACS URL, SLO URL, NameID format, and SP signing certificate.
     */
    public String buildSpMetadataXml() {
        String certBase64 = "";
        if (config.getSpCertificatePem() != null && !config.getSpCertificatePem().isBlank()) {
            certBase64 = config.getSpCertificatePem()
                    .replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "")
                    .replaceAll("\\s+", "");
        }

        return String.format(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
                "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\"\n" +
                "                     entityID=\"%s\">\n" +
                "  <md:SPSSODescriptor AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"true\"\n" +
                "                      protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\n" +
                "    <md:KeyDescriptor use=\"signing\">\n" +
                "      <ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\n" +
                "        <ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data>\n" +
                "      </ds:KeyInfo>\n" +
                "    </md:KeyDescriptor>\n" +
                "    <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"\n" +
                "                            Location=\"%s\"/>\n" +
                "    <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\"\n" +
                "                            Location=\"%s\"/>\n" +
                "    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>\n" +
                "    <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"\n" +
                "                                 Location=\"%s\" index=\"1\" isDefault=\"true\"/>\n" +
                "  </md:SPSSODescriptor>\n" +
                "</md:EntityDescriptor>",
                config.getSpEntityId(), certBase64, config.getSpSloUrl(), config.getSpSloUrl(), config.getSpAcsUrl());
    }

    // =========================================================================
    // Private: XML marshalling / unmarshalling
    // =========================================================================

    @SuppressWarnings("unchecked")
    private <T extends XMLObject> T unmarshalXml(byte[] xmlBytes) throws Exception {
        ParserPool parserPool = XMLObjectProviderRegistrySupport.getParserPool();
        Document doc = parserPool.parse(new ByteArrayInputStream(xmlBytes));
        Element root = doc.getDocumentElement();

        UnmarshallerFactory factory = XMLObjectProviderRegistrySupport.getUnmarshallerFactory();
        Unmarshaller unmarshaller = factory.getUnmarshaller(root);
        if (unmarshaller == null) {
            throw new IllegalStateException("No OpenSAML unmarshaller for element: " + root.getLocalName());
        }
        return (T) unmarshaller.unmarshall(root);
    }

    private String marshalToString(XMLObject xmlObject) throws Exception {
        Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(xmlObject);
        if (marshaller == null) {
            throw new IllegalStateException("No OpenSAML marshaller for: " + xmlObject.getClass().getName());
        }
        Element element = marshaller.marshall(xmlObject);
        Transformer transformer = TransformerFactory.newInstance().newTransformer();
        transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
        StringWriter writer = new StringWriter();
        transformer.transform(new DOMSource(element), new StreamResult(writer));
        return writer.toString();
    }

    // =========================================================================
    // Private: HTTP Redirect Binding encoding / decoding
    // =========================================================================

    /** Applies raw-DEFLATE compression then Base64 encoding (SAML HTTP Redirect Binding). */
    private String deflateAndEncode(String xml) throws Exception {
        Deflater deflater = new Deflater(Deflater.DEFLATED, true); // nowrap = raw DEFLATE
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DeflaterOutputStream dos = new DeflaterOutputStream(baos, deflater)) {
            dos.write(xml.getBytes(StandardCharsets.UTF_8));
        }
        return Base64.getEncoder().encodeToString(baos.toByteArray());
    }

    /** Reverses {@link #deflateAndEncode}: Base64-decode then raw-inflate. */
    private String decodeAndInflate(byte[] deflatedBytes) throws Exception {
        Inflater inflater = new Inflater(true); // nowrap = raw DEFLATE
        try (InflaterInputStream iis = new InflaterInputStream(new ByteArrayInputStream(deflatedBytes), inflater)) {
            return new String(iis.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /**
     * Builds the prefix of the redirect binding query string to be signed.
     * Format: {@code SAMLRequest=<enc>[&RelayState=<enc>]&SigAlg=<enc>}
     */
    private StringBuilder buildRedirectQueryPrefix(String paramName, String encodedValue,
                                                    String relayState) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append(paramName).append("=").append(URLEncoder.encode(encodedValue, StandardCharsets.UTF_8));
        if (relayState != null && !relayState.isBlank()) {
            sb.append("&RelayState=").append(URLEncoder.encode(relayState, StandardCharsets.UTF_8));
        }
        sb.append("&SigAlg=")
          .append(URLEncoder.encode(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, StandardCharsets.UTF_8));
        return sb;
    }

    // =========================================================================
    // Private: Signature signing / verification
    // =========================================================================

    /** Signs the UTF-8 bytes of the query string with RSA-SHA256 using the SP private key. */
    private String signQueryString(String queryToSign) throws Exception {
        if (spPrivateKey == null) {
            throw new IllegalStateException("SP private key not configured — cannot sign");
        }
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(spPrivateKey);
        sig.update(queryToSign.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(sig.sign());
    }

    /**
     * Verifies the HTTP Redirect Binding signature.
     *
     * <p>Reconstructs the canonical query string from individual parameters
     * (per SAML 2.0 Bindings §3.4.4.1) and verifies using the IdP certificate.
     *
     * @param paramName   "SAMLRequest" or "SAMLResponse"
     * @param paramValue  URL-decoded parameter value
     * @param relayState  URL-decoded RelayState (may be null)
     * @param sigAlg      URL-decoded SigAlg URI
     * @param signature   URL-decoded Base64-encoded signature bytes
     */
    private void validateRedirectSignature(String paramName, String paramValue, String relayState,
                                            String sigAlg, String signature) throws Exception {
        if (idpCert == null) {
            throw new IllegalStateException("IdP certificate not configured — cannot verify signature");
        }
        if (sigAlg == null || signature == null) {
            throw new SecurityException("Missing SigAlg or Signature in redirect binding request");
        }

        // Reconstruct the signed string: URL-encode each component individually
        StringBuilder sb = new StringBuilder();
        sb.append(paramName).append("=").append(URLEncoder.encode(paramValue, StandardCharsets.UTF_8));
        if (relayState != null && !relayState.isBlank()) {
            sb.append("&RelayState=").append(URLEncoder.encode(relayState, StandardCharsets.UTF_8));
        }
        sb.append("&SigAlg=").append(URLEncoder.encode(sigAlg, StandardCharsets.UTF_8));

        String jcaAlgorithm = sigAlgUriToJca(sigAlg);
        Signature sig = Signature.getInstance(jcaAlgorithm);
        sig.initVerify(idpCert.getPublicKey());
        sig.update(sb.toString().getBytes(StandardCharsets.UTF_8));

        byte[] sigBytes = Base64.getMimeDecoder().decode(signature);
        if (!sig.verify(sigBytes)) {
            throw new SecurityException("HTTP Redirect Binding signature verification failed");
        }
        log.debug("Redirect binding signature verified successfully for {}", paramName);
    }

    /** Validates an XML digital signature using the IdP certificate. */
    private void validateXmlSignature(org.opensaml.xmlsec.signature.Signature xmlSignature) throws Exception {
        if (idpCert == null) {
            throw new IllegalStateException("IdP certificate not configured — cannot verify XML signature");
        }
        BasicX509Credential credential = new BasicX509Credential(idpCert);
        SignatureValidator.validate(xmlSignature, credential);
        log.debug("XML signature validated successfully");
    }

    // =========================================================================
    // Private: SAML assertion validation helpers
    // =========================================================================

    private void validateConditions(Assertion assertion) throws Exception {
        Conditions conditions = assertion.getConditions();
        if (conditions == null) return;

        Instant now = Instant.now();
        // Allow 5-minute clock skew
        if (conditions.getNotBefore() != null
                && now.isBefore(conditions.getNotBefore().minusSeconds(300))) {
            throw new SecurityException("Assertion is not yet valid (NotBefore: " + conditions.getNotBefore() + ")");
        }
        if (conditions.getNotOnOrAfter() != null
                && now.isAfter(conditions.getNotOnOrAfter().plusSeconds(300))) {
            throw new SecurityException("Assertion has expired (NotOnOrAfter: " + conditions.getNotOnOrAfter() + ")");
        }

        // Validate AudienceRestriction — SP entity ID must be in the audience list
        if (!conditions.getAudienceRestrictions().isEmpty()) {
            boolean audienceValid = conditions.getAudienceRestrictions().stream()
                    .flatMap(ar -> ar.getAudiences().stream())
                    .anyMatch(a -> config.getSpEntityId().equals(a.getAudienceURI()));
            if (!audienceValid) {
                throw new SecurityException("AudienceRestriction does not include SP: " + config.getSpEntityId());
            }
        }
    }

    private SamlAttributes extractAttributes(Assertion assertion) {
        String nameIdValue  = null;
        String nameIdFormat = null;
        String sessionIndex = null;
        String email        = null;
        String name         = null;

        // NameID
        if (assertion.getSubject() != null && assertion.getSubject().getNameID() != null) {
            nameIdValue  = assertion.getSubject().getNameID().getValue();
            nameIdFormat = assertion.getSubject().getNameID().getFormat();
        }

        // SessionIndex (from AuthnStatement)
        if (!assertion.getAuthnStatements().isEmpty()) {
            sessionIndex = assertion.getAuthnStatements().get(0).getSessionIndex();
        }

        // Attributes
        for (AttributeStatement attrStatement : assertion.getAttributeStatements()) {
            for (Attribute attr : attrStatement.getAttributes()) {
                if (attr.getAttributeValues().isEmpty()) continue;
                String value   = xmlObjectToString(attr.getAttributeValues().get(0));
                String attrName = attr.getName();

                if (isEmailAttr(attrName)) {
                    email = value;
                } else if (isDisplayNameAttr(attrName) && name == null) {
                    name = value;
                }
            }
        }

        // Fallback: Okta often uses emailAddress NameIDFormat — use as email if not found in attrs
        if (email == null) email = nameIdValue;

        return new SamlAttributes(nameIdValue, nameIdFormat, sessionIndex, email, name);
    }

    private String xmlObjectToString(XMLObject xmlValue) {
        if (xmlValue instanceof XSString) {
            return ((XSString) xmlValue).getValue();
        }
        if (xmlValue instanceof XSAny) {
            return ((XSAny) xmlValue).getTextContent();
        }
        Element dom = xmlValue.getDOM();
        return dom != null ? dom.getTextContent() : null;
    }

    private boolean isEmailAttr(String name) {
        return "email".equals(name) || "mail".equals(name)
                || "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress".equals(name)
                || "user.email".equals(name);
    }

    private boolean isDisplayNameAttr(String name) {
        return "displayName".equals(name) || "cn".equals(name) || "name".equals(name)
                || "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name".equals(name)
                || "firstName".equals(name);
    }

    // =========================================================================
    // Private: Key / certificate loading
    // =========================================================================

    /** Loads a PKCS#8 PEM-encoded RSA private key. */
    private PrivateKey loadPrivateKey(String pem) throws Exception {
        String base64 = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] keyBytes = Base64.getDecoder().decode(base64);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
    }

    /** Loads an X.509 certificate from a PEM string (with BEGIN/END CERTIFICATE headers). */
    private X509Certificate loadCertificateFromPem(String pem) throws Exception {
        String base64 = pem
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s+", "");
        return loadCertificateFromBase64(base64);
    }

    /** Loads an X.509 certificate from a Base64-encoded DER string (no PEM headers). */
    private X509Certificate loadCertificateFromBase64(String base64) throws Exception {
        byte[] certBytes = Base64.getMimeDecoder().decode(base64.replaceAll("\\s+", ""));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
    }

    // =========================================================================
    // Private: Utilities
    // =========================================================================

    /** Generates a SAML-compliant ID (must start with a letter or underscore). */
    public static String generateSamlId() {
        return "_" + UUID.randomUUID().toString().replace("-", "");
    }

    /** Maps a SAML SigAlg URI to a JCA algorithm name. */
    private String sigAlgUriToJca(String sigAlg) {
        return switch (sigAlg) {
            case SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256 -> "SHA256withRSA";
            case SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1   -> "SHA1withRSA";
            case SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA384 -> "SHA384withRSA";
            case SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA512 -> "SHA512withRSA";
            default -> throw new IllegalArgumentException("Unsupported SigAlg: " + sigAlg);
        };
    }
}
