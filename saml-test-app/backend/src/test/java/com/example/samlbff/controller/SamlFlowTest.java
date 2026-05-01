package com.example.samlbff.controller;

import com.example.samlbff.service.SamlService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutItemResponse;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Integration smoke tests for the SAML SP BFF.
 *
 * Uses {@code @SpringBootTest} with a mocked {@link DynamoDbClient}.
 * OpenSAML is initialized once in {@link SamlService}'s static block when the
 * Spring context starts. The {@code SECRET_ARN} environment variable is not set
 * in tests, so {@code SamlConfigProperties} falls back to placeholder values.
 *
 * Test goals:
 * <ol>
 *   <li>Verify the Spring context (including OpenSAML initialization) loads.</li>
 *   <li>Verify {@code GET /auth/login} builds a SAMLAuthnRequest redirect.</li>
 *   <li>Verify {@code GET /saml/metadata} returns valid SP metadata XML.</li>
 *   <li>Verify {@code GET /api/me} without a cookie returns 401.</li>
 *   <li>Verify {@code POST /auth/logout} without a session returns 200.</li>
 *   <li>Unit-test SAML ID generation (public static utility).</li>
 * </ol>
 */
@SpringBootTest
@AutoConfigureMockMvc
class SamlFlowTest {

    @Autowired
    MockMvc mockMvc;

    @MockBean
    DynamoDbClient dynamoDbClient;

    @Test
    @DisplayName("Spring context + OpenSAML initializes successfully")
    void contextLoads() {
        // Validates Spring wiring and OpenSAML InitializationService.initialize()
    }

    @Test
    @DisplayName("GET /auth/login → 302 redirect with SAMLRequest parameter")
    void login_shouldRedirectWithSamlRequest() throws Exception {
        mockMvc.perform(get("/auth/login"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string(HttpHeaders.LOCATION,
                        allOf(
                                containsString("SAMLRequest="),
                                // Redirect target is the placeholder IdP SSO URL
                                not(emptyString())
                        )));
    }

    @Test
    @DisplayName("GET /saml/metadata → 200 with EntityDescriptor XML")
    void metadata_shouldReturnSpMetadataXml() throws Exception {
        mockMvc.perform(get("/saml/metadata"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_XML))
                .andExpect(content().string(containsString("EntityDescriptor")))
                .andExpect(content().string(containsString("AssertionConsumerService")))
                .andExpect(content().string(containsString("SingleLogoutService")));
    }

    @Test
    @DisplayName("GET /api/me without cookie → 401 Unauthorized")
    void apiMe_withoutSession_shouldReturn401() throws Exception {
        mockMvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("POST /auth/logout without session cookie → 200 with fallback URL")
    void logout_withoutSession_shouldReturn200WithFallbackUrl() throws Exception {
        mockMvc.perform(post("/auth/logout"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.logoutUrl").isString());
    }

    // ── Unit tests for SamlService utility ──────────────────────────────────

    @Test
    @DisplayName("SamlService.generateSamlId() starts with underscore (SAML ID rule)")
    void generateSamlId_shouldStartWithUnderscore() {
        String id = SamlService.generateSamlId();
        assertTrue(id.startsWith("_"),
                "SAML ID must start with '_' or a letter per SAML spec; got: " + id);
    }

    @Test
    @DisplayName("SamlService.generateSamlId() produces unique values")
    void generateSamlId_shouldBeUnique() {
        String id1 = SamlService.generateSamlId();
        String id2 = SamlService.generateSamlId();
        assertNotEquals(id1, id2, "Each generated SAML ID must be unique");
    }

    @Test
    @DisplayName("SamlService.generateSamlId() contains only valid XML NCName characters")
    void generateSamlId_shouldContainOnlyValidChars() {
        String id = SamlService.generateSamlId();
        // SAML IDs are used as XML ID attributes — must be valid NCName after the first char
        assertTrue(id.matches("[_A-Za-z][A-Za-z0-9_\\-\\.]*"),
                "SAML ID must be a valid XML NCName; got: " + id);
    }
}
