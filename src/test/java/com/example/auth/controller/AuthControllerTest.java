package com.example.auth.controller;

import com.example.auth.config.SecurityConfig;
import com.example.auth.dto.AuthResponse;
import com.example.auth.exception.InvalidCredentialsException;
import com.example.auth.exception.UserAlreadyExistsException;
import com.example.auth.service.AuthService;
import com.example.auth.util.JwtUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AuthController.class)
@Import(SecurityConfig.class)
@ActiveProfiles("test")
class AuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockBean
    private AuthService authService;

    @MockBean
    private JwtUtil jwtUtil; // needed by JwtAuthFilter and AuthController

    private String json(Map<String, String> body) throws Exception {
        return objectMapper.writeValueAsString(body);
    }

    // ------------------------- signup -------------------------

    @Test
    @DisplayName("POST /api/auth/signup -> 201 with user details")
    void signup_returns201() throws Exception {
        when(authService.signup(any()))
                .thenReturn(new AuthResponse(1L, "alice", "User registered successfully"));

        mockMvc.perform(post("/api/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "alice", "password", "secret123"))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(1))
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.message").value("User registered successfully"));
    }

    @Test
    @DisplayName("POST /api/auth/signup with invalid body -> 400 with field errors")
    void signup_invalidBody_returns400() throws Exception {
        mockMvc.perform(post("/api/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "ab", "password", "123"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.errors.username").value("username must be 3-50 characters"))
                .andExpect(jsonPath("$.errors.password").value("password must be at least 6 characters"));
    }

    @Test
    @DisplayName("POST /api/auth/signup with taken username -> 409")
    void signup_duplicate_returns409() throws Exception {
        when(authService.signup(any()))
                .thenThrow(new UserAlreadyExistsException("Username already taken"));

        mockMvc.perform(post("/api/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "alice", "password", "secret123"))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409))
                .andExpect(jsonPath("$.message").value("Username already taken"));
    }

    // ------------------------- signin -------------------------

    @Test
    @DisplayName("POST /api/auth/signin -> 200 and sets HttpOnly JWT cookie")
    void signin_returns200AndCookie() throws Exception {
        when(authService.signin(any()))
                .thenReturn(new AuthResponse(1L, "alice", "Signed in successfully"));
        when(jwtUtil.generateToken("alice")).thenReturn("fake-jwt-token");
        when(jwtUtil.getExpirationMs()).thenReturn(3_600_000L);

        mockMvc.perform(post("/api/auth/signin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "alice", "password", "secret123"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(cookie().value("jwt", "fake-jwt-token"))
                .andExpect(cookie().httpOnly("jwt", true))
                .andExpect(cookie().maxAge("jwt", 3600))
                .andExpect(cookie().path("jwt", "/"));
    }

    @Test
    @DisplayName("POST /api/auth/signin with bad credentials -> 401")
    void signin_badCredentials_returns401() throws Exception {
        when(authService.signin(any()))
                .thenThrow(new InvalidCredentialsException("Invalid username or password"));

        mockMvc.perform(post("/api/auth/signin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "alice", "password", "wrong"))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid username or password"))
                .andExpect(cookie().doesNotExist("jwt"));
    }

    @Test
    @DisplayName("POST /api/auth/signin with blank fields -> 400")
    void signin_blankFields_returns400() throws Exception {
        mockMvc.perform(post("/api/auth/signin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "", "password", ""))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.username").value("username is required"))
                .andExpect(jsonPath("$.errors.password").value("password is required"));
    }

    // ------------------------- logout -------------------------

    @Test
    @DisplayName("POST /api/auth/logout -> 200 and expires the cookie")
    void logout_clearsCookie() throws Exception {
        mockMvc.perform(post("/api/auth/logout"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out successfully"))
                .andExpect(cookie().maxAge("jwt", 0))
                .andExpect(cookie().value("jwt", ""));
    }
}
