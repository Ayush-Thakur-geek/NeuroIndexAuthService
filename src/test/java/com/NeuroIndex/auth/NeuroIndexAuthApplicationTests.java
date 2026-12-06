package com.NeuroIndex.auth;

import com.NeuroIndex.auth.configurations.SpringSecurity;
import com.NeuroIndex.auth.controllers.AuthController;
import com.NeuroIndex.auth.filters.JwtAuthFilter;
import com.NeuroIndex.auth.repositories.UserRepository;
import com.NeuroIndex.auth.services.*;
import com.NeuroIndex.entity.models.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(properties = {"jwt.secret=local-test-key-with-at-least-32-bytes", "jwt.expiry=3600", "cookie.expiry=3600"})
@ContextConfiguration(classes = {AuthController.class, SpringSecurity.class, JwtAuthFilter.class,
        AuthService.class, UserDetailsServiceImpl.class, JwtService.class})
class NeuroIndexAuthApplicationTests {
    private static final String EMAIL = "sam@example.org";
    private static final String SIGNUP = """
            {"username":"Sam","email":"sam@example.org","password":"local-pass"}
            """;
    @Autowired MockMvc mvc;
    @Autowired PasswordEncoder encoder;
    @MockitoBean UserRepository users;
    @MockitoBean JdbcTemplate jdbc;

    @Test
    void bcryptAllowsAnonymousRequestsAndHashesThePathValue() throws Exception {
        String hash = mvc.perform(get("/api/v1/auth/bcrypt/sample"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertTrue(encoder.matches("sample", hash));
    }

    @Test
    void signupHashesPasswordAndIssuesCookieThatValidates() throws Exception {
        when(users.save(any(User.class))).thenAnswer(call -> {
            User user = call.getArgument(0);
            assertEquals("Sam", user.getUsername());
            assertEquals(EMAIL, user.getEmail());
            assertTrue(encoder.matches("local-pass", user.getPassword()));
            user.setId(42L);
            user.setCreatedDate(Instant.now());
            when(users.findUserByEmail(EMAIL)).thenReturn(Optional.of(user));
            return user;
        });
        Cookie token = mvc.perform(post("/api/v1/auth/signup/user").contentType("application/json").content(SIGNUP))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.id").value(42))
                .andExpect(jsonPath("$.password").doesNotExist()).andExpect(cookie().httpOnly("JwtToken", true))
                .andReturn().getResponse().getCookie("JwtToken");
        assertNotNull(token);
        mvc.perform(get("/api/v1/auth/validate").cookie(token)).andExpect(status().isOk())
                .andExpect(content().string(EMAIL));
    }

    @Test
    void existingEmailRejectsSignup() throws Exception {
        when(users.findUserByEmail(EMAIL)).thenReturn(Optional.of(new User()));
        mvc.perform(post("/api/v1/auth/signup/user").contentType("application/json").content(SIGNUP))
                .andExpect(status().isConflict()).andExpect(cookie().doesNotExist("JwtToken"));
        verify(users, never()).save(any());
    }

    @Test
    void signinAuthenticatesByEmail() throws Exception {
        User user = User.builder().email(EMAIL).username("Sam").password(encoder.encode("local-pass")).build();
        user.setId(42L);
        user.setCreatedDate(Instant.now());
        when(users.findUserByEmail(EMAIL)).thenReturn(Optional.of(user));
        mvc.perform(post("/api/v1/auth/signin/user").contentType("application/json")
                .content("{\"username\":\"sam@example.org\",\"password\":\"local-pass\"}"))
                .andExpect(status().isOk()).andExpect(cookie().exists("JwtToken"));
    }

    @Test
    void signinByStoredUsernameIssuesAValidCookie() throws Exception {
        User user = User.builder().username("demo").email(EMAIL).password(encoder.encode("test")).build();
        user.setId(42L);
        user.setCreatedDate(Instant.now());
        when(users.findTop2ByUsername("demo")).thenReturn(java.util.List.of(user));
        when(users.findUserByEmail(EMAIL)).thenReturn(Optional.of(user));
        String body = """
                {"username":"demo","password":"test"}
                """;
        Cookie token = mvc.perform(post("/api/v1/auth/signin/user").contentType("application/json").content(body))
                .andExpect(status().isOk()).andReturn().getResponse().getCookie("JwtToken");
        assertNotNull(token);
        mvc.perform(get("/api/v1/auth/validate").cookie(token))
                .andExpect(status().isOk()).andExpect(content().string(EMAIL));

        mvc.perform(post("/api/v1/auth/signin/user").contentType("application/json")
                .content(body.replace("test", "wrong")))
                .andExpect(status().isUnauthorized()).andExpect(cookie().doesNotExist("JwtToken"));
    }

    @Test
    void ambiguousUsernameCannotSignIn() throws Exception {
        when(users.findTop2ByUsername("demo")).thenReturn(java.util.List.of(new User(), new User()));
        mvc.perform(post("/api/v1/auth/signin/user").contentType("application/json").content("""
                {"username":"demo","password":"test"}
                """)).andExpect(status().isUnauthorized()).andExpect(cookie().doesNotExist("JwtToken"));
    }

    @Test
    void missingAndInvalidTokensAreRejected() throws Exception {
        mvc.perform(get("/api/v1/auth/validate")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/auth/validate").cookie(new Cookie("JwtToken", "invalid")))
                .andExpect(status().isUnauthorized());
    }
}
