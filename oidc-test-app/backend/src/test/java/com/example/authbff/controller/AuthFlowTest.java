package com.example.authbff.controller;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.MockMvc;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;
import software.amazon.awssdk.services.dynamodb.model.GetItemResponse;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.PutItemResponse;

import static org.hamcrest.Matchers.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Integration smoke tests for the OIDC BFF.
 *
 * Uses {@code @SpringBootTest} with a mocked {@link DynamoDbClient}.
 * The {@code SECRET_ARN} environment variable is not set in tests, so
 * {@code OidcConfigProperties} falls back to placeholder values — no real
 * Secrets Manager call is made.
 *
 * Test goals:
 * <ol>
 *   <li>Verify the Spring context loads without errors.</li>
 *   <li>Verify {@code GET /auth/login} initiates PKCE and redirects to Okta.</li>
 *   <li>Verify {@code GET /api/me} without a session cookie returns 401.</li>
 *   <li>Verify {@code POST /auth/logout} without a session returns 200.</li>
 * </ol>
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuthFlowTest {

    @Autowired
    MockMvc mockMvc;

    // Mock DynamoDB so no real AWS calls are made during tests.
    // PutItemResponse is returned for write operations (return value ignored by service).
    // GetItemResponse.builder().build() (hasItem=false) is returned for reads.
    @MockBean
    DynamoDbClient dynamoDbClient;

    @Test
    @DisplayName("Spring context loads successfully")
    void contextLoads() {
        // If the application context fails to start, this test will fail.
        // Validates wiring of all beans: OidcService, SessionService, controllers, etc.
    }

    @Test
    @DisplayName("GET /auth/login → 302 redirect (PKCE flow initiated)")
    void login_shouldRedirectWithPkceParameters() throws Exception {
        // DynamoDB write for PKCE state storage
        when(dynamoDbClient.putItem(any(PutItemRequest.class)))
                .thenReturn(PutItemResponse.builder().build());

        mockMvc.perform(get("/auth/login"))
                .andExpect(status().is3xxRedirection())
                // Redirect URL must contain PKCE parameters
                .andExpect(header().string(HttpHeaders.LOCATION,
                        allOf(
                                containsString("response_type=code"),
                                containsString("code_challenge_method=S256"),
                                containsString("state=")
                        )));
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
}
