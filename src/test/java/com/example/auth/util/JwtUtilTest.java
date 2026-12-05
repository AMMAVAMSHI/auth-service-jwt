package com.example.auth.util;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class JwtUtilTest {

    private static final String SECRET = Base64.getEncoder().encodeToString(
            "unit-test-secret-key-must-be-at-least-32-bytes-long".getBytes(StandardCharsets.UTF_8));
    private static final String OTHER_SECRET = Base64.getEncoder().encodeToString(
            "a-completely-different-secret-key-32-bytes-min!!".getBytes(StandardCharsets.UTF_8));
    private static final long EXPIRATION_MS = 60_000L;

    private JwtUtil jwtUtil;

    @BeforeEach
    void setUp() {
        jwtUtil = new JwtUtil(SECRET, EXPIRATION_MS);
    }

    @Test
    @DisplayName("generateToken returns a JWT with header.payload.signature")
    void generateToken_returnsThreePartToken() {
        String token = jwtUtil.generateToken("alice");

        assertThat(token).isNotBlank();
        assertThat(token.split("\\.")).hasSize(3);
    }

    @Test
    @DisplayName("extractUsername returns the subject stored in the token")
    void extractUsername_returnsSubject() {
        String token = jwtUtil.generateToken("alice");

        assertThat(jwtUtil.extractUsername(token)).isEqualTo("alice");
    }

    @Test
    @DisplayName("isValid is true for a freshly generated token")
    void isValid_freshToken_true() {
        assertThat(jwtUtil.isValid(jwtUtil.generateToken("alice"))).isTrue();
    }

    @Test
    @DisplayName("isValid is false for an expired token")
    void isValid_expiredToken_false() {
        JwtUtil expiredIssuer = new JwtUtil(SECRET, -1_000L); // already expired
        String expiredToken = expiredIssuer.generateToken("alice");

        assertThat(jwtUtil.isValid(expiredToken)).isFalse();
    }

    @Test
    @DisplayName("isValid is false for a token signed with a different key")
    void isValid_wrongSignature_false() {
        String foreignToken = new JwtUtil(OTHER_SECRET, EXPIRATION_MS).generateToken("alice");

        assertThat(jwtUtil.isValid(foreignToken)).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "garbage", "a.b.c"})
    @DisplayName("isValid is false for null, blank or malformed tokens")
    void isValid_malformed_false(String token) {
        assertThat(jwtUtil.isValid(token)).isFalse();
    }

    @Test
    @DisplayName("getExpirationMs returns the configured value")
    void getExpirationMs_returnsConfiguredValue() {
        assertThat(jwtUtil.getExpirationMs()).isEqualTo(EXPIRATION_MS);
    }
}
