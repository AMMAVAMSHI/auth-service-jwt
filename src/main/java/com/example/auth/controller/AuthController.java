package com.example.auth.controller;

import com.example.auth.dto.AuthResponse;
import com.example.auth.dto.SigninRequest;
import com.example.auth.dto.SignupRequest;
import com.example.auth.service.AuthService;
import com.example.auth.util.JwtUtil;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;
    private final JwtUtil jwtUtil;
    private final String cookieName;

    public AuthController(AuthService authService, JwtUtil jwtUtil,
                          @Value("${jwt.cookie-name}") String cookieName) {
        this.authService = authService;
        this.jwtUtil = jwtUtil;
        this.cookieName = cookieName;
    }

    // POST /api/auth/signup -> 201 Created
    @PostMapping("/signup")
    public ResponseEntity<AuthResponse> signup(@Valid @RequestBody SignupRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.signup(request));
    }

    // POST /api/auth/signin -> 200 OK + JWT cookie
    @PostMapping("/signin")
    public ResponseEntity<AuthResponse> signin(@Valid @RequestBody SigninRequest request) {
        AuthResponse response = authService.signin(request);

        String token = jwtUtil.generateToken(response.getUsername());

        ResponseCookie cookie = ResponseCookie.from(cookieName, token)
                .httpOnly(true)      // JavaScript cannot read it (protects against XSS)
                .secure(false)       // set to true when using HTTPS
                .path("/")
                .maxAge(Duration.ofMillis(jwtUtil.getExpirationMs()))
                .sameSite("Lax")
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(response);
    }

    // POST /api/auth/logout -> clears the cookie
    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout() {
        ResponseCookie cookie = ResponseCookie.from(cookieName, "")
                .httpOnly(true)
                .secure(false)
                .path("/")
                .maxAge(0)           // expire immediately
                .sameSite("Lax")
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(Map.of("message", "Logged out successfully"));
    }
}
