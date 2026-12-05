package com.example.auth.repository;

import com.example.auth.entity.User;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.test.context.ActiveProfiles;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DataJpaTest
@ActiveProfiles("test")
class UserRepositoryTest {

    @Autowired
    private UserRepository userRepository;

    private User newUser(String username) {
        User u = new User();
        u.setUsername(username);
        u.setPassword("hashed-pw");
        return u;
    }

    @Test
    @DisplayName("save generates an id and sets createdAt via @PrePersist")
    void save_setsIdAndCreatedAt() {
        User saved = userRepository.save(newUser("alice"));

        assertThat(saved.getId()).isNotNull();
        assertThat(saved.getCreatedAt()).isNotNull();
    }

    @Test
    @DisplayName("findByUsername returns the user when present")
    void findByUsername_found() {
        userRepository.save(newUser("alice"));

        Optional<User> result = userRepository.findByUsername("alice");

        assertThat(result).isPresent();
        assertThat(result.get().getUsername()).isEqualTo("alice");
    }

    @Test
    @DisplayName("findByUsername returns empty when the user does not exist")
    void findByUsername_notFound() {
        assertThat(userRepository.findByUsername("ghost")).isEmpty();
    }

    @Test
    @DisplayName("existsByUsername reflects whether the user exists")
    void existsByUsername() {
        userRepository.save(newUser("alice"));

        assertThat(userRepository.existsByUsername("alice")).isTrue();
        assertThat(userRepository.existsByUsername("bob")).isFalse();
    }

    @Test
    @DisplayName("username must be unique (DB constraint)")
    void duplicateUsername_violatesUniqueConstraint() {
        userRepository.saveAndFlush(newUser("alice"));

        assertThatThrownBy(() -> userRepository.saveAndFlush(newUser("alice")))
                .isInstanceOf(DataIntegrityViolationException.class);
    }
}
