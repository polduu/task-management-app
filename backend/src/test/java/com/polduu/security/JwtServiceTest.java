package com.polduu.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigInteger;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.polduu.dto.auth.JwkDto;

import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

class JwtServiceTest {

    private static final String ISSUER = "https://auth.test";
    private static final String AUDIENCE = "test-api";
    private static final long EXPIRATION_MS = 900_000;
    private static final KeyPair KEY_PAIR = TestKeys.generate(2048);
    private static final KeyPair OTHER_KEY_PAIR = TestKeys.generate(2048);
    private static final Path PRIVATE_KEY = TestKeys.writePrivateKey(KEY_PAIR);
    private static final Path OTHER_PRIVATE_KEY = TestKeys.writePrivateKey(OTHER_KEY_PAIR);

    private final JwtService jwtService = service(PRIVATE_KEY, "", ISSUER, AUDIENCE, Clock.systemUTC());

    @Test
    void generateToken_canBeReadBack() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();

        String token = jwtService.generateToken(userId, sessionId);

        assertThat(jwtService.parseAccessToken(token)).isEqualTo(new JwtService.AccessToken(userId, sessionId));
    }

    @Test
    void generateToken_isVerifiableWithThePublicKeyAlone() {
        String token = jwtService.generateToken(UUID.randomUUID(), UUID.randomUUID());

        var jws = Jwts.parser().verifyWith(KEY_PAIR.getPublic()).build().parseSignedClaims(token);

        assertThat(jws.getHeader().getAlgorithm()).isEqualTo("RS256");
        assertThat(jws.getHeader().getKeyId()).isEqualTo(jwtService.publicKeys().keys().getFirst().kid());
        assertThat(jws.getPayload().getIssuer()).isEqualTo(ISSUER);
        assertThat(jws.getPayload().getAudience()).containsExactly(AUDIENCE);
    }

    @Test
    void publicKeys_rebuildTheSigningPublicKey() throws GeneralSecurityException {
        JwkDto jwk = jwtService.publicKeys().keys().getFirst();
        Base64.Decoder decoder = Base64.getUrlDecoder();

        PublicKey rebuilt = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(
                new BigInteger(1, decoder.decode(jwk.n())), new BigInteger(1, decoder.decode(jwk.e()))));

        assertThat(rebuilt).isEqualTo(KEY_PAIR.getPublic());
    }

    @Test
    void parseAccessToken_withTokenSignedByAnotherKey_throws() {
        assertRejected(service(OTHER_PRIVATE_KEY, "", ISSUER, AUDIENCE, Clock.systemUTC())
                .generateToken(UUID.randomUUID(), UUID.randomUUID()));
    }

    @Test
    void parseAccessToken_withForgedKeyId_throws() {
        String kid = jwtService.publicKeys().keys().getFirst().kid();

        assertRejected(validClaims().header().keyId(kid).and().signWith(OTHER_KEY_PAIR.getPrivate()).compact());
    }

    @Test
    void parseAccessToken_withOtherIssuerOrAudience_throws() {
        assertRejected(service(PRIVATE_KEY, "", "https://other.test", AUDIENCE, Clock.systemUTC())
                .generateToken(UUID.randomUUID(), UUID.randomUUID()));
        assertRejected(service(PRIVATE_KEY, "", ISSUER, "other-api", Clock.systemUTC())
                .generateToken(UUID.randomUUID(), UUID.randomUUID()));
    }

    @Test
    void parseAccessToken_withExpiredToken_throws() {
        Clock past = Clock.offset(Clock.systemUTC(), Duration.ofHours(-1));

        assertRejected(service(PRIVATE_KEY, "", ISSUER, AUDIENCE, past)
                .generateToken(UUID.randomUUID(), UUID.randomUUID()));
    }

    @Test
    void parseAccessToken_withHmacSignedWithThePublicKey_throws() {
        String kid = jwtService.publicKeys().keys().getFirst().kid();
        byte[] publicKey = KEY_PAIR.getPublic().getEncoded();

        assertRejected(validClaims().header().keyId(kid).and()
                .signWith(Keys.hmacShaKeyFor(publicKey), Jwts.SIG.HS256).compact());
    }

    @Test
    void parseAccessToken_withAnotherRsaAlgorithm_throws() {
        String kid = jwtService.publicKeys().keys().getFirst().kid();

        assertRejected(validClaims().header().keyId(kid).and()
                .signWith(KEY_PAIR.getPrivate(), Jwts.SIG.RS512).compact());
    }

    @Test
    void rotation_acceptsThePreviousKeyAndPublishesBoth() {
        String oldToken = jwtService.generateToken(UUID.randomUUID(), UUID.randomUUID());
        JwtService rotated = service(OTHER_PRIVATE_KEY, TestKeys.writePublicKey(KEY_PAIR).toString(),
                ISSUER, AUDIENCE, Clock.systemUTC());

        assertThat(rotated.parseAccessToken(oldToken)).isNotNull();
        assertThat(rotated.publicKeys().keys()).extracting(JwkDto::kid)
                .hasSize(2)
                .contains(jwtService.publicKeys().keys().getFirst().kid());
    }

    @Test
    void constructor_withWeakKey_failsFast() {
        Path weakKey = TestKeys.writePrivateKey(TestKeys.generate(1024));

        assertThatThrownBy(() -> service(weakKey, "", ISSUER, AUDIENCE, Clock.systemUTC()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 2048 bits");
    }

    @Test
    void constructor_withUnusableKeyFile_failsFast() {
        Path publicKey = TestKeys.writePublicKey(KEY_PAIR);

        assertThatThrownBy(() -> service(publicKey, "", ISSUER, AUDIENCE, Clock.systemUTC()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("BEGIN PRIVATE KEY");
        assertThatThrownBy(() -> service(Path.of("missing.pem"), "", ISSUER, AUDIENCE, Clock.systemUTC()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Cannot read");
    }

    @Test
    void getJwtExpirationTime_returnsSeconds() {
        assertThat(jwtService.getJwtExpirationTime()).isEqualTo(900);
    }

    private static JwtService service(Path privateKey, String previousPublicKey, String issuer, String audience,
            Clock clock) {
        return new JwtService(privateKey.toString(), previousPublicKey, issuer, audience, EXPIRATION_MS, clock);
    }

    // Everything right except the signature, which each test chooses
    private static JwtBuilder validClaims() {
        return Jwts.builder()
                .issuer(ISSUER)
                .audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claim("sid", UUID.randomUUID().toString())
                .expiration(new Date(System.currentTimeMillis() + EXPIRATION_MS));
    }

    private void assertRejected(String token) {
        assertThatThrownBy(() -> jwtService.parseAccessToken(token)).isInstanceOf(JwtException.class);
    }
}
