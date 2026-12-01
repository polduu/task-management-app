package com.polduu.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.polduu.dto.auth.JwkDto;
import com.polduu.dto.auth.JwksResponseDto;

import java.nio.file.Path;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

@Service
public class JwtService {

    private static final String SESSION_CLAIM = "sid";

    private final RSAPrivateCrtKey signingKey;
    private final String signingKeyId;
    // Every key a token may be verified with, by key id: the current one and optionally the previous one
    private final Map<String, RsaPublicJwk> verificationKeys = new LinkedHashMap<>();
    private final String issuer;
    private final String audience;
    private final long jwtExpirationMs;
    private final Clock clock;
    private final JwtParser parser;

    // Loads the keys at startup, so a bad key stops the app instead of failing per request
    public JwtService(@Value("${jwt.private-key}") String privateKeyPath,
            @Value("${jwt.previous-public-key:}") String previousPublicKeyPath,
            @Value("${jwt.issuer}") String issuer,
            @Value("${jwt.audience}") String audience,
            @Value("${jwt.expiration:900000}") long jwtExpirationMs,
            Clock clock) {
        if (privateKeyPath.isBlank()) throw new IllegalStateException("jwt.private-key is required");
        if (issuer.isBlank()) throw new IllegalStateException("jwt.issuer is required");
        if (audience.isBlank()) throw new IllegalStateException("jwt.audience is required");

        this.signingKey = RsaKeys.readPrivateKey(Path.of(privateKeyPath));
        this.signingKeyId = addVerificationKey(RsaKeys.publicKeyOf(signingKey));
        if (!previousPublicKeyPath.isBlank()) {
            addVerificationKey(RsaKeys.readPublicKey(Path.of(previousPublicKeyPath)));
        }
        this.issuer = issuer;
        this.audience = audience;
        this.jwtExpirationMs = jwtExpirationMs;
        this.clock = clock;
        this.parser = Jwts.parser()
                .keyLocator(header -> {
                    if (! (header instanceof JwsHeader)) return null;
                    RsaPublicJwk jwk = verificationKeys.get(String.valueOf(header.get("kid")));
                    return jwk == null ? null : jwk.toKey();
                })
                .requireIssuer(issuer)
                .requireAudience(audience)
                .clock(() -> Date.from(clock.instant()))
                .build();
    }

    public record AccessToken(UUID userId, UUID sessionId) {}

    // userId is the subject; sessionId ties the token to a refresh-token session so closing it invalidates the token
    public String generateToken(UUID userId, UUID sessionId) {
        Instant now = clock.instant();
        return Jwts.builder()
                .header().keyId(signingKeyId).and()
                .issuer(issuer)
                .audience().add(audience).and()
                .subject(userId.toString())
                .claim(SESSION_CLAIM, sessionId.toString())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusMillis(jwtExpirationMs)))
                .signWith(signingKey, Jwts.SIG.RS256)
                .compact();
    }

    // Verifies algorithm, signature, issuer, audience and expiry; tokens without user or session are rejected
    public AccessToken parseAccessToken(String token) {
        Jws<Claims> jws = parser.parseSignedClaims(token);
        if (!Jwts.SIG.RS256.getId().equals(jws.getHeader().getAlgorithm())) {
            throw new JwtException("Unexpected algorithm");
        }
        Claims claims = jws.getPayload();
        if (claims.getExpiration() == null) throw new JwtException("Missing expiration");
        String subject = claims.getSubject();
        String session = claims.get(SESSION_CLAIM, String.class);
        if (subject == null) throw new JwtException("Missing subject");
        if (session == null) throw new JwtException("Missing session");
        return new AccessToken(UUID.fromString(subject), UUID.fromString(session));
    }

    // Public parts only, for other services to verify tokens
    public JwksResponseDto publicKeys() {
        return new JwksResponseDto(verificationKeys.values().stream()
                .map(jwk -> new JwkDto("RSA", "sig", Jwts.SIG.RS256.getId(), jwk.getId(),
                        (String) jwk.get("n"), (String) jwk.get("e")))
                .toList());
    }

    public long getJwtExpirationTime() {
        return jwtExpirationMs / 1000; // Convert milliseconds to seconds
    }

    // The id is the RFC 7638 thumbprint, so it stays the same across restarts
    private String addVerificationKey(RSAPublicKey key) {
        RsaPublicJwk jwk = Jwks.builder().key(key).idFromThumbprint().build();
        verificationKeys.put(jwk.getId(), jwk);
        return jwk.getId();
    }
}
