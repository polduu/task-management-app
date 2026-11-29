package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

import java.sql.Timestamp;
import java.time.Instant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import com.polduu.TestcontainersConfiguration;
import com.polduu.dto.auth.AuthResponseDto;
import com.polduu.dto.auth.UserLoginRequestDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.dto.auth.VerifyEmailRequestDto;
import com.polduu.exception.ConflictException;
import com.polduu.exception.InvalidCredentialsException;
import com.polduu.exception.InvalidVerificationTokenException;
import com.polduu.service.UserService;
import com.polduu.service.email.EmailSender;

/**
 * Email verification against a real Postgres, with only the mail server faked. Not @Transactional
 * on purpose: the email is only sent once the registration commits. Every test uses its own email
 * because registrations are rate limited per email.
 */
@SpringBootTest(properties = TestcontainersConfiguration.PROPERTIES)
@Import(TestcontainersConfiguration.class)
class EmailVerificationIntegrationTest {

    private static final String PASSWORD = "secret123";

    @Autowired EmailVerificationService emailVerificationService;
    @Autowired UserService userService;
    @Autowired JdbcTemplate jdbcTemplate;
    @MockitoBean EmailSender emailSender;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.update("delete from pending_registrations");
        jdbcTemplate.update("delete from refresh_tokens");
        jdbcTemplate.update("delete from user_identities");
        jdbcTemplate.update("delete from users");
    }

    @Test
    void theAccountOnlyExistsAfterVerifying() {
        String token = register("ana", "ana@test.com", PASSWORD);
        assertThat(userService.existsByEmail("ana@test.com")).isFalse();

        AuthResponseDto response = verifyEmail(token, PASSWORD);

        assertThat(response.user().username()).isEqualTo("ana");
        assertThat(response.user().email()).isEqualTo("ana@test.com");
        assertThat(userService.logInUser(new UserLoginRequestDto("ana@test.com", PASSWORD)).accessToken())
                .isNotBlank();
        assertThat(pendingCount()).isZero();
    }

    @Test
    void theLinkWorksOnlyOnce() {
        String token = register("bob", "bob@test.com", PASSWORD);
        verifyEmail(token, PASSWORD);

        assertThatThrownBy(() -> verifyEmail(token, PASSWORD))
                .isInstanceOf(InvalidVerificationTokenException.class);
    }

    // Someone registering with another person's email must not block or take over the owner
    @Test
    void registeringSomeoneElsesEmail_doesNotAffectTheOwner() {
        String intruderToken = register("intruder", "eva@test.com", "intruder-password");
        String ownerToken = register("eva", "eva@test.com", PASSWORD);

        assertThatThrownBy(() -> verifyEmail(intruderToken, PASSWORD))
                .isInstanceOf(InvalidCredentialsException.class);

        assertThat(verifyEmail(ownerToken, PASSWORD).user().username()).isEqualTo("eva");
        assertThatThrownBy(() -> verifyEmail(intruderToken, "intruder-password"))
                .isInstanceOf(InvalidVerificationTokenException.class);
    }

    @Test
    void verify_whenTheUsernameWasTakenMeanwhile_throwsConflict() {
        String first = register("leo", "leo@test.com", PASSWORD);
        String second = register("leo", "other.leo@test.com", PASSWORD);
        verifyEmail(first, PASSWORD);

        assertThatThrownBy(() -> verifyEmail(second, PASSWORD)).isInstanceOf(ConflictException.class);

        assertThat(userService.existsByEmail("other.leo@test.com")).isFalse();
    }

    @Test
    void register_withAnExistingAccount_warnsTheOwnerAndStoresNothing() {
        verifyEmail(register("mar", "mar@test.com", PASSWORD), PASSWORD);

        emailVerificationService.register(
                new UserRegisterRequestDto("mar2", "mar@test.com", PASSWORD, "Mar"));

        verify(emailSender, timeout(5000)).sendAlreadyRegistered("mar@test.com");
        assertThat(pendingCount()).isZero();
    }

    @Test
    void cleanup_deletesOnlyExpiredRegistrations() {
        String expired = register("old", "old@test.com", PASSWORD);
        register("new", "new@test.com", PASSWORD);
        jdbcTemplate.update("update pending_registrations set expires_at = ? where token_hash = ?",
                Timestamp.from(Instant.now().minusSeconds(60)), RefreshTokenService.hash(expired));

        emailVerificationService.cleanupExpiredRegistrations();

        assertThat(jdbcTemplate.queryForList("select email from pending_registrations", String.class))
                .containsExactly("new@test.com");
    }

    // Registers and returns the token that was emailed
    private String register(String username, String email, String password) {
        // Forget earlier emails, so a second registration of the same address waits for its own
        clearInvocations(emailSender);
        emailVerificationService.register(new UserRegisterRequestDto(username, email, password, "Test"));
        ArgumentCaptor<String> token = ArgumentCaptor.forClass(String.class);
        verify(emailSender, timeout(5000)).sendVerification(eq(email), token.capture());
        return token.getValue();
    }

    private AuthResponseDto verifyEmail(String token, String password) {
        return emailVerificationService.verify(new VerifyEmailRequestDto(token, password));
    }

    private int pendingCount() {
        return jdbcTemplate.queryForObject("select count(*) from pending_registrations", Integer.class);
    }
}
