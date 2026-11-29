package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

import java.sql.Timestamp;
import java.time.Instant;

import org.junit.jupiter.api.AfterEach;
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
import com.polduu.dto.auth.ForgotPasswordRequestDto;
import com.polduu.dto.auth.RefreshTokenRequestDto;
import com.polduu.dto.auth.ResetPasswordRequestDto;
import com.polduu.dto.auth.UserLoginRequestDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.exception.InvalidCredentialsException;
import com.polduu.exception.InvalidRefreshTokenException;
import com.polduu.exception.InvalidVerificationTokenException;
import com.polduu.service.UserService;
import com.polduu.service.email.EmailSender;

/**
 * Password reset against a real Postgres, with only the mail server faked. Not @Transactional on
 * purpose: the emails are only sent once the transaction commits. Every test uses its own email
 * because requests are rate limited per email.
 */
@SpringBootTest(properties = TestcontainersConfiguration.PROPERTIES)
@Import(TestcontainersConfiguration.class)
class PasswordResetIntegrationTest {

    private static final String OLD_PASSWORD = "secret123";
    private static final String NEW_PASSWORD = "new-secret456";

    @Autowired PasswordResetService passwordResetService;
    @Autowired UserService userService;
    @Autowired JdbcTemplate jdbcTemplate;
    @MockitoBean EmailSender emailSender;

    // Also after each test: other classes delete users, which leftover tokens would block
    @BeforeEach
    @AfterEach
    void cleanDatabase() {
        jdbcTemplate.update("delete from password_reset_tokens");
        jdbcTemplate.update("delete from refresh_tokens");
        jdbcTemplate.update("delete from user_identities");
        jdbcTemplate.update("delete from users");
    }

    @Test
    void reset_changesThePassword_endsSessions_andConfirmsByEmail() {
        AuthResponseDto session = createUser("ana", "ana@test.com");
        String token = requestReset("ana@test.com");

        reset(token);

        assertThatThrownBy(() -> logIn("ana@test.com", OLD_PASSWORD))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThat(logIn("ana@test.com", NEW_PASSWORD).accessToken()).isNotBlank();
        assertThatThrownBy(() -> userService.refreshToken(new RefreshTokenRequestDto(session.refreshToken())))
                .isInstanceOf(InvalidRefreshTokenException.class);
        verify(emailSender, timeout(5000)).sendPasswordResetConfirmation("ana@test.com");
    }

    @Test
    void reset_disablesEveryLinkOfThatUser() {
        createUser("bob", "bob@test.com");
        String first = requestReset("bob@test.com");
        String second = requestReset("bob@test.com");

        reset(second);

        assertThatThrownBy(() -> reset(second)).isInstanceOf(InvalidVerificationTokenException.class);
        assertThatThrownBy(() -> reset(first)).isInstanceOf(InvalidVerificationTokenException.class);
    }

    @Test
    void reset_doesNotTouchOtherAccounts() {
        createUser("eva", "eva@test.com");
        AuthResponseDto other = createUser("leo", "leo@test.com");
        String otherToken = requestReset("leo@test.com");

        reset(requestReset("eva@test.com"));

        assertThat(logIn("leo@test.com", OLD_PASSWORD).accessToken()).isNotBlank();
        assertThat(userService.refreshToken(new RefreshTokenRequestDto(other.refreshToken())).accessToken())
                .isNotBlank();
        reset(otherToken);
    }

    @Test
    void reset_letsAnAccountWithoutPasswordSetOne() {
        createUser("mar", "mar@test.com");
        jdbcTemplate.update("update users set password_hash = null");

        reset(requestReset("mar@test.com"));

        assertThat(logIn("mar@test.com", NEW_PASSWORD).accessToken()).isNotBlank();
    }

    @Test
    void forgotPassword_withUnknownEmail_storesNothing() {
        passwordResetService.forgotPassword(new ForgotPasswordRequestDto("nobody@test.com"));

        assertThat(tokenCount()).isZero();
    }

    @Test
    void expiredTokens_areRejected_andCleanedUp() {
        createUser("old", "old@test.com");
        String expired = requestReset("old@test.com");
        jdbcTemplate.update("update password_reset_tokens set expires_at = ?",
                Timestamp.from(Instant.now().minusSeconds(60)));
        requestReset("old@test.com");

        assertThatThrownBy(() -> reset(expired)).isInstanceOf(InvalidVerificationTokenException.class);
        passwordResetService.cleanupExpiredTokens();

        assertThat(tokenCount()).isEqualTo(1);
    }

    private AuthResponseDto createUser(String username, String email) {
        return userService.createUser(new UserRegisterRequestDto(username, email, OLD_PASSWORD, "Test"));
    }

    // Asks for a reset and returns the token that was emailed
    private String requestReset(String email) {
        clearInvocations(emailSender);
        passwordResetService.forgotPassword(new ForgotPasswordRequestDto(email));
        ArgumentCaptor<String> token = ArgumentCaptor.forClass(String.class);
        verify(emailSender, timeout(5000)).sendPasswordReset(eq(email), token.capture());
        return token.getValue();
    }

    private void reset(String token) {
        passwordResetService.resetPassword(new ResetPasswordRequestDto(token, NEW_PASSWORD));
    }

    private AuthResponseDto logIn(String email, String password) {
        return userService.logInUser(new UserLoginRequestDto(email, password));
    }

    private int tokenCount() {
        return jdbcTemplate.queryForObject("select count(*) from password_reset_tokens", Integer.class);
    }
}
