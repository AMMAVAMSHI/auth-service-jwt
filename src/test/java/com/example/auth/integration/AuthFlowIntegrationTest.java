package com.example.auth.integration;

import com.example.auth.entity.User;
import com.example.auth.repository.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Full application context (controller + service + security + JPA on H2).
 * Nothing is mocked.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthFlowIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @BeforeEach
    void cleanDatabase() {
        userRepository.deleteAll();
    }

    private String body(String username, String password) throws Exception {
        return objectMapper.writeValueAsString(Map.of("username", username, "password", password));
    }

    private void signup(String username, String password) throws Exception {
        mockMvc.perform(post("/api/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(username, password)))
                .andExpect(status().isCreated());
    }

    /** Signs in and returns the JWT cookie, read from the Set-Cookie header. */
    private Cookie signinAndGetCookie(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/signin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(username, password)))
                .andExpect(status().isOk())
                .andReturn();

        String setCookie = result.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        assertThat(setCookie).startsWith("jwt=");
        String token = setCookie.substring("jwt=".length(), setCookie.indexOf(';'));
        return new Cookie("jwt", token);
    }

    @Test
    @DisplayName("signup -> signin -> access protected endpoint with the cookie")
    void fullHappyPath() throws Exception {
        signup("alice", "secret123");
        Cookie jwt = signinAndGetCookie("alice", "secret123");

        mockMvc.perform(get("/api/user/me").cookie(jwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"));
    }

    @Test
    @DisplayName("password is stored as a BCrypt hash, never plain text")
    void passwordIsHashed() throws Exception {
        signup("alice", "secret123");

        User stored = userRepository.findByUsername("alice").orElseThrow();
        assertThat(stored.getPassword()).isNotEqualTo("secret123").startsWith("$2");
    }

    @Test
    @DisplayName("signup with an existing username -> 409")
    void duplicateSignup_returns409() throws Exception {
        signup("alice", "secret123");

        mockMvc.perform(post("/api/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("alice", "another123")))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("Username already taken"));
    }

    @Test
    @DisplayName("signin with the wrong password -> 401")
    void wrongPassword_returns401() throws Exception {
        signup("alice", "secret123");

        mockMvc.perform(post("/api/auth/signin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("alice", "wrong-password")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid username or password"));
    }

    @Test
    @DisplayName("protected endpoint without a cookie -> 401")
    void protectedWithoutCookie_returns401() throws Exception {
        mockMvc.perform(get("/api/user/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Unauthorized: please sign in"));
    }

    @Test
    @DisplayName("protected endpoint with a tampered cookie -> 401")
    void protectedWithTamperedCookie_returns401() throws Exception {
        mockMvc.perform(get("/api/user/me").cookie(new Cookie("jwt", "not.a.real-token")))
                .andExpect(status().isUnauthorized());
    }
}
