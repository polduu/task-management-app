package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

import java.util.UUID;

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
import com.polduu.dto.auth.ChangePasswordRequestDto;
import com.polduu.dto.auth.ForgotPasswordRequestDto;
import com.polduu.dto.auth.RefreshTokenRequestDto;
import com.polduu.dto.auth.ResetPasswordRequestDto;
import com.polduu.dto.auth.UserLoginRequestDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.exception.InvalidCredentialsException;
import com.polduu.exception.InvalidRefreshTokenException;
import com.polduu.exception.InvalidVerificationTokenException;
import com.polduu.exception.ReauthenticationRequiredException;
import com.polduu.security.JwtService;
import com.polduu.service.UserService;
import com.polduu.service.email.EmailSender;

/** Password change against a real Postgres, with only the mail server faked. */
@SpringBootTest(properties = TestcontainersConfiguration.PROPERTIES)
@Import(TestcontainersConfiguration.class)
class PasswordChangeIntegrationTest {

    private static final String OLD_PASSWORD = "secret123";
    private static final String NEW_PASSWORD = "new-secret456";

    @Autowired PasswordChangeService passwordChangeService;
    @Autowired PasswordResetService passwordResetService;
    @Autowired UserService userService;
    @Autowired JwtService jwtService;
    @Autowired JdbcTemplate jdbcTemplate;
    @MockitoBean EmailSender emailSender;

    @BeforeEach
    @AfterEach
    void cleanDatabase() {
        jdbcTemplate.update("delete from password_reset_tokens");
        jdbcTemplate.update("delete from refresh_tokens");
        jdbcTemplate.update("delete from user_identities");
        jdbcTemplate.update("delete from users");
    }

    @Test
    void change_keepsTheCurrentSession_endsTheOthers_andNotifies() {
        AuthResponseDto current = createUser("amy", "amy@test.com");
        AuthResponseDto other = logIn("amy@test.com", OLD_PASSWORD);

        change(current, OLD_PASSWORD);

        assertThat(refresh(current).accessToken()).isNotBlank();
        assertThatThrownBy(() -> refresh(other)).isInstanceOf(InvalidRefreshTokenException.class);
        assertThatThrownBy(() -> logIn("amy@test.com", OLD_PASSWORD)).isInstanceOf(InvalidCredentialsException.class);
        assertThat(logIn("amy@test.com", NEW_PASSWORD).accessToken()).isNotBlank();
        verify(emailSender, timeout(5000)).sendPasswordChanged("amy@test.com");
    }

    @Test
    void change_withAWrongPassword_changesNothing() {
        AuthResponseDto current = createUser("ben", "ben@test.com");
        AuthResponseDto other = logIn("ben@test.com", OLD_PASSWORD);

        assertThatThrownBy(() -> change(current, "wrong-password"))
                .isInstanceOf(ReauthenticationRequiredException.class);

        assertThat(refresh(other).accessToken()).isNotBlank();
        assertThat(logIn("ben@test.com", OLD_PASSWORD).accessToken()).isNotBlank();
    }

    @Test
    void change_disablesPendingResetLinks() {
        AuthResponseDto current = createUser("cat", "cat@test.com");
        passwordResetService.forgotPassword(new ForgotPasswordRequestDto("cat@test.com"));
        ArgumentCaptor<String> token = ArgumentCaptor.forClass(String.class);
        verify(emailSender, timeout(5000)).sendPasswordReset(eq("cat@test.com"), token.capture());

        change(current, OLD_PASSWORD);

        assertThatThrownBy(() -> passwordResetService.resetPassword(
                new ResetPasswordRequestDto(token.getValue(), "another-secret")))
                .isInstanceOf(InvalidVerificationTokenException.class);
    }

    @Test
    void change_onAnAccountWithoutPassword_setsTheFirstOneAfterARecentLogin() {
        AuthResponseDto current = createUser("dot", "dot@test.com");
        jdbcTemplate.update("update users set password_hash = null");

        change(current, null);

        assertThat(logIn("dot@test.com", NEW_PASSWORD).accessToken()).isNotBlank();
    }

    private AuthResponseDto createUser(String username, String email) {
        return userService.createUser(new UserRegisterRequestDto(username, email, OLD_PASSWORD, "Test"));
    }

    private void change(AuthResponseDto session, String currentPassword) {
        UUID sessionId = jwtService.parseAccessToken(session.accessToken()).sessionId();
        passwordChangeService.changePassword(session.user().id(), sessionId,
                new ChangePasswordRequestDto(currentPassword, NEW_PASSWORD));
    }

    private AuthResponseDto logIn(String email, String password) {
        return userService.logInUser(new UserLoginRequestDto(email, password));
    }

    private AuthResponseDto refresh(AuthResponseDto session) {
        return userService.refreshToken(new RefreshTokenRequestDto(session.refreshToken()));
    }
}
