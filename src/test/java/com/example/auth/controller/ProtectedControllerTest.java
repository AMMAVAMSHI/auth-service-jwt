package com.example.auth.controller;

import com.example.auth.config.SecurityConfig;
import com.example.auth.util.JwtUtil;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(ProtectedController.class)
@Import(SecurityConfig.class)
@ActiveProfiles("test")
class ProtectedControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private JwtUtil jwtUtil; // used by JwtAuthFilter

    @Test
    @WithMockUser(username = "alice")
    @DisplayName("GET /api/user/me with an authenticated user -> 200")
    void me_authenticatedUser_returns200() throws Exception {
        mockMvc.perform(get("/api/user/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.message").value("You are authenticated using the JWT cookie"));
    }

    @Test
    @DisplayName("GET /api/user/me with a valid JWT cookie -> 200 (goes through JwtAuthFilter)")
    void me_validJwtCookie_returns200() throws Exception {
        when(jwtUtil.isValid("valid-token")).thenReturn(true);
        when(jwtUtil.extractUsername("valid-token")).thenReturn("alice");

        mockMvc.perform(get("/api/user/me").cookie(new Cookie("jwt", "valid-token")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"));
    }

    @Test
    @DisplayName("GET /api/user/me with an invalid JWT cookie -> 401")
    void me_invalidJwtCookie_returns401() throws Exception {
        when(jwtUtil.isValid("bad-token")).thenReturn(false);

        mockMvc.perform(get("/api/user/me").cookie(new Cookie("jwt", "bad-token")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("Unauthorized: please sign in"));
    }

    @Test
    @DisplayName("GET /api/user/me without any cookie -> 401")
    void me_noCookie_returns401() throws Exception {
        mockMvc.perform(get("/api/user/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Unauthorized: please sign in"));
    }
}
