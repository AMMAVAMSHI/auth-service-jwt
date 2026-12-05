package com.example.auth.service;

import com.example.auth.dto.AuthResponse;
import com.example.auth.dto.SigninRequest;
import com.example.auth.dto.SignupRequest;
import com.example.auth.entity.User;
import com.example.auth.exception.InvalidCredentialsException;
import com.example.auth.exception.UserAlreadyExistsException;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private AuthService authService;

    private SignupRequest signupRequest(String username, String password) {
        SignupRequest r = new SignupRequest();
        r.setUsername(username);
        r.setPassword(password);
        return r;
    }

    private SigninRequest signinRequest(String username, String password) {
        SigninRequest r = new SigninRequest();
        r.setUsername(username);
        r.setPassword(password);
        return r;
    }

    private User existingUser(Long id, String username, String hashedPassword) {
        User u = new User();
        ReflectionTestUtils.setField(u, "id", id);
        u.setUsername(username);
        u.setPassword(hashedPassword);
        return u;
    }

    // ------------------------- signup -------------------------

    @Test
    @DisplayName("signup saves the user with a hashed password")
    void signup_success() {
        when(userRepository.existsByUsername("alice")).thenReturn(false);
        when(passwordEncoder.encode("secret123")).thenReturn("hashed-pw");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            ReflectionTestUtils.setField(u, "id", 1L);
            return u;
        });

        AuthResponse response = authService.signup(signupRequest("alice", "secret123"));

        assertThat(response.getId()).isEqualTo(1L);
        assertThat(response.getUsername()).isEqualTo("alice");
        assertThat(response.getMessage()).isEqualTo("User registered successfully");

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        assertThat(captor.getValue().getPassword()).isEqualTo("hashed-pw").isNotEqualTo("secret123");
    }

    @Test
    @DisplayName("signup trims whitespace around the username")
    void signup_trimsUsername() {
        when(userRepository.existsByUsername("alice")).thenReturn(false);
        when(passwordEncoder.encode("secret123")).thenReturn("hashed-pw");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

        AuthResponse response = authService.signup(signupRequest("  alice  ", "secret123"));

        assertThat(response.getUsername()).isEqualTo("alice");
    }

    @Test
    @DisplayName("signup throws when the username is already taken")
    void signup_duplicateUsername_throws() {
        when(userRepository.existsByUsername("alice")).thenReturn(true);

        assertThatThrownBy(() -> authService.signup(signupRequest("alice", "secret123")))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessage("Username already taken");

        verify(userRepository, never()).save(any(User.class));
    }

    // ------------------------- signin -------------------------

    @Test
    @DisplayName("signin succeeds with correct credentials")
    void signin_success() {
        User user = existingUser(5L, "alice", "hashed-pw");
        when(userRepository.findByUsername("alice")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("secret123", "hashed-pw")).thenReturn(true);

        AuthResponse response = authService.signin(signinRequest("alice", "secret123"));

        assertThat(response.getId()).isEqualTo(5L);
        assertThat(response.getUsername()).isEqualTo("alice");
        assertThat(response.getMessage()).isEqualTo("Signed in successfully");
    }

    @Test
    @DisplayName("signin throws when the user does not exist")
    void signin_unknownUser_throws() {
        when(userRepository.findByUsername("ghost")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.signin(signinRequest("ghost", "whatever")))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid username or password");
    }

    @Test
    @DisplayName("signin throws when the password is wrong")
    void signin_wrongPassword_throws() {
        User user = existingUser(5L, "alice", "hashed-pw");
        when(userRepository.findByUsername("alice")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("wrong", "hashed-pw")).thenReturn(false);

        assertThatThrownBy(() -> authService.signin(signinRequest("alice", "wrong")))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid username or password");
    }
}
