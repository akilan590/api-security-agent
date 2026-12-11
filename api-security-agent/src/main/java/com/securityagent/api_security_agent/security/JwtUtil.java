package com.securityagent.api_security_agent.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Base64;

@Component
public class JwtUtil {

    private final Key signingKey;

    private static final Duration TOKEN_LIFETIME = Duration.ofSeconds(30);

    public JwtUtil(@Value("${JWT_SIGNING_KEY:}") String configuredKey) {
        signingKey = configuredKey.isEmpty()
                ? Keys.secretKeyFor(SignatureAlgorithm.HS256)
                : Keys.hmacShaKeyFor(Base64.getDecoder().decode(configuredKey));
    }

    // generates JWT token for a username
    public String generateToken(String username) {
        Instant issuedAt = Instant.now();
        return Jwts.builder()
                // set username as subject
                .setSubject(username)
                // set issue time
                .setIssuedAt(Date.from(issuedAt))
                // set expiry time
                .setExpiration(Date.from(issuedAt.plus(TOKEN_LIFETIME)))
                // sign with secret key
                .signWith(signingKey,
                        SignatureAlgorithm.HS256)
                .compact();
    }

    // extracts username from token
    public String extractUsername(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(signingKey)
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getSubject();
    }

    // checks if token is valid and not expired
    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(signingKey)
                    .build()
                    .parseClaimsJws(token);
            return true;
        } catch (JwtException e) {
            System.out.println("Invalid JWT: " + e.getMessage());
            return false;
        }
    }

}
