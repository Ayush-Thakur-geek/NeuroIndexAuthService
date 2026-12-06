package com.NeuroIndex.auth.services;

import com.NeuroIndex.entity.models.User;
import com.NeuroIndex.auth.repositories.UserRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.log4j.Log4j2;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

@Service
@Log4j2
public class JwtService {

    @Value("${jwt.expiry}")
    private int expiry;

    @Value("${jwt.secret}")
    private String SECRET;

    private UserRepository userRepository;

    public JwtService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public String createToken(String email) {

        Optional<User> user = userRepository.findUserByEmail(email);


        if (!user.isPresent()) {
            throw new IllegalArgumentException("Invalid email");
        }

        Map<String, Object> payLoad = new HashMap<>();
        payLoad.put("email", email);
        payLoad.put("userId", user.get().getId());
        payLoad.put("username", user.get().getUsername());
        payLoad.put("createdAt", user.get().getCreatedDate().toString());

        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expiry*1000L);

        return Jwts.builder()
                .claims(payLoad)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(expiryDate)
                .subject(email)
                .signWith(getSECRET())
                .compact();
    }

    private Claims extractAllPayLoads(String token) {
        return Jwts
                .parser()
                .verifyWith(getSECRET())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllPayLoads(token);
        return claimsResolver.apply(claims);
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    private Boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    public String extractEmail(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    private Object extractPayload(String token, String payLoadKey) {
        Claims claims = extractAllPayLoads(token);
        return claims.get(payLoadKey);
    }

    public Boolean validateToken(String token, String email) {
        final String userEmailFetchedFromToken = extractEmail(token);
        return userEmailFetchedFromToken.equals(email) && !isTokenExpired(token);
    }

    public boolean validateTokenForOtherServices(String token) {
        try {
            if (isTokenExpired(token)) {
                return false;
            }

        }  catch (Exception ex) {
            log.error(ex);
            return false;
        }
        return true;
    }

    private SecretKey getSECRET() {
        return Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8));
    }
}
