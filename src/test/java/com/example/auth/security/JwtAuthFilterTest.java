package com.example.auth.security;

import com.example.auth.util.JwtUtil;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JwtAuthFilterTest {

    private static final String COOKIE_NAME = "jwt";

    @Mock
    private JwtUtil jwtUtil;

    private JwtAuthFilter filter;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;
    private MockFilterChain chain;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        filter = new JwtAuthFilter(jwtUtil, COOKIE_NAME);
        request = new MockHttpServletRequest();
        response = new MockHttpServletResponse();
        chain = new MockFilterChain();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("valid JWT cookie -> request is authenticated with ROLE_USER")
    void validToken_authenticates() throws Exception {
        request.setCookies(new Cookie(COOKIE_NAME, "good-token"));
        when(jwtUtil.isValid("good-token")).thenReturn(true);
        when(jwtUtil.extractUsername("good-token")).thenReturn("alice");

        filter.doFilter(request, response, chain);

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        assertThat(auth).isNotNull();
        assertThat(auth.getName()).isEqualTo("alice");
        assertThat(auth.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_USER");
        assertThat(chain.getRequest()).isNotNull(); // chain continued
    }

    @Test
    @DisplayName("invalid JWT cookie -> not authenticated, chain still continues")
    void invalidToken_doesNotAuthenticate() throws Exception {
        request.setCookies(new Cookie(COOKIE_NAME, "bad-token"));
        when(jwtUtil.isValid("bad-token")).thenReturn(false);

        filter.doFilter(request, response, chain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(jwtUtil, never()).extractUsername(anyString());
        assertThat(chain.getRequest()).isNotNull();
    }

    @Test
    @DisplayName("no cookies at all -> not authenticated")
    void noCookies_doesNotAuthenticate() throws Exception {
        filter.doFilter(request, response, chain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verifyNoInteractions(jwtUtil);
        assertThat(chain.getRequest()).isNotNull();
    }

    @Test
    @DisplayName("cookie with a different name is ignored")
    void otherCookie_isIgnored() throws Exception {
        request.setCookies(new Cookie("something-else", "good-token"));

        filter.doFilter(request, response, chain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verifyNoInteractions(jwtUtil);
    }
}
