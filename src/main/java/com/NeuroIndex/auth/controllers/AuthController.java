package com.NeuroIndex.auth.controllers;

import com.NeuroIndex.auth.dtos.AuthRequestDto;
import com.NeuroIndex.auth.dtos.UserDto;
import com.NeuroIndex.auth.dtos.UserSignUpRequestDto;
import com.NeuroIndex.auth.services.AuthService;
import com.NeuroIndex.auth.services.JwtService;
import com.NeuroIndex.auth.services.UserDetailsServiceImpl;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.log4j.Log4j2;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;

@RestController
@RequestMapping("/api/v1/auth")
@Log4j2
public class AuthController {

    @Value("${cookie.expiry}")
    private int cookieExpire;

    private final AuthService authService;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    AuthController(
            AuthService authService,
            AuthenticationManager authenticationManager,
            JwtService jwtService
    ) {
        this.authService = authService;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
    }

    @PostMapping("/signup/user")
    public ResponseEntity<UserDto> signUpUser(@RequestBody UserSignUpRequestDto requestDto, HttpServletResponse response) {
        UserDto userDto = authService.signUpUser(requestDto);
        if (userDto == null) {
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        }
        String token = jwtService.createToken(requestDto.getEmail());
        ResponseCookie cookie = ResponseCookie.from("JwtToken", token)
                .httpOnly(true)
                .secure(false)
                .path("/")
                .maxAge(cookieExpire)
                .build();
        response.setHeader(HttpHeaders.SET_COOKIE, cookie.toString());
        return new ResponseEntity<>(userDto, HttpStatus.CREATED);
    }

    @PostMapping("/signin/user")
    public ResponseEntity<?> signInUser(
            @RequestBody AuthRequestDto authRequestDto,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        
        Authentication authentication;
        try {
            authentication = authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(
                    authRequestDto.getUsername(), authRequestDto.getPassword()));
        } catch (BadCredentialsException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        if (authentication.isAuthenticated()) {

            String token = jwtService.createToken(authentication.getName());
            ResponseCookie cookie = ResponseCookie.from("JwtToken", token)
                    .httpOnly(true)
                    .secure(false)
                    .path("/")
                    .maxAge(cookieExpire)
                    .build();
            response.setHeader(HttpHeaders.SET_COOKIE, cookie.toString());
            return new ResponseEntity<>("Successful Authentication", HttpStatus.OK);
        }

        return new ResponseEntity<>(HttpStatus.UNAUTHORIZED);
    }

    @GetMapping("/validate")
    public ResponseEntity<?> validateUser(HttpServletRequest request, Principal principal) {
        Cookie[] cookies = request.getCookies();
        String token = null;
        for (Cookie cookie : cookies) {
            if (cookie.getName().equals("JwtToken")) {
                token = cookie.getValue();
            }
        }
        if (token == null) {
            return new ResponseEntity<>(HttpStatus.UNAUTHORIZED);
        }
        boolean valid = jwtService.validateToken(token, principal.getName());
        if (!valid) {
            return new ResponseEntity<>(HttpStatus.UNAUTHORIZED);
        }
        return ResponseEntity.ok(principal.getName());
    }

    @GetMapping("/bcrypt/{text}")
    public String getCryptedPwd(@PathVariable("text") String password) {
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
        return encoder.encode(password);
    }
}
