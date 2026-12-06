package com.NeuroIndex.auth.services;

import com.NeuroIndex.auth.dtos.UserDto;
import com.NeuroIndex.auth.dtos.UserSignUpRequestDto;
import com.NeuroIndex.entity.models.User;
import com.NeuroIndex.auth.repositories.UserRepository;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final BCryptPasswordEncoder bCryptPasswordEncoder;

    private final JdbcTemplate jdbc;

    AuthService(UserRepository userRepository, BCryptPasswordEncoder bCryptPasswordEncoder, JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        this.userRepository = userRepository;
        this.bCryptPasswordEncoder = bCryptPasswordEncoder;
    }

    @Transactional
    public UserDto signUpUser(UserSignUpRequestDto requestDto) {
        String email = requestDto.getEmail();
        if (email == null || email.isBlank() || requestDto.getUsername() == null
                || requestDto.getUsername().isBlank() || requestDto.getPassword() == null
                || requestDto.getPassword().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Username, email and password are required");
        }
        // Serialize signups for this email across instances sharing the users table.
        jdbc.query("select pg_advisory_xact_lock(hashtextextended(?, 0))",
                rs -> { }, email);
        if (userRepository.findUserByEmail(email).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Email already registered");
        }
        User user = User.builder()
                .username(requestDto.getUsername())
                .email(requestDto.getEmail())
                .password(bCryptPasswordEncoder.encode(requestDto.getPassword()))
                .build();

        return UserDto.fromUser(userRepository.save(user));
    }
}
