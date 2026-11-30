package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import com.polduu.TestcontainersConfiguration;
import com.polduu.dto.auth.AuthResponseDto;
import com.polduu.dto.auth.DeleteAccountRequestDto;
import com.polduu.dto.auth.ForgotPasswordRequestDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.exception.ReauthenticationRequiredException;
import com.polduu.security.JwtService;
import com.polduu.service.UserService;
import com.polduu.service.email.EmailSender;

/** Account deletion against a real Postgres, so the foreign keys are enforced. */
@SpringBootTest(properties = TestcontainersConfiguration.PROPERTIES)
@Import(TestcontainersConfiguration.class)
class AccountDeletionIntegrationTest {

    private static final String PASSWORD = "secret123";

    @Autowired AccountDeletionService accountDeletionService;
    @Autowired PasswordResetService passwordResetService;
    @Autowired RefreshTokenService refreshTokenService;
    @Autowired UserService userService;
    @Autowired JwtService jwtService;
    @Autowired JdbcTemplate jdbcTemplate;
    @MockitoBean EmailSender emailSender;

    @BeforeEach
    @AfterEach
    void cleanDatabase() {
        jdbcTemplate.update("delete from pending_registrations");
        jdbcTemplate.update("delete from password_reset_tokens");
        jdbcTemplate.update("delete from refresh_tokens");
        jdbcTemplate.update("delete from user_identities");
        jdbcTemplate.update("delete from users");
    }

    // An account with a row in every table that refers to it
    @Test
    void delete_removesEverythingOfTheUser_endsItsSessions_andNotifies() {
        AuthResponseDto account = createUser("amy", "amy@test.com");
        linkGoogle(account);
        passwordResetService.forgotPassword(new ForgotPasswordRequestDto("amy@test.com"));
        addPendingRegistration("amy@test.com");

        delete(account, PASSWORD);

        assertThat(count("users")).isZero();
        assertThat(count("user_identities")).isZero();
        assertThat(count("password_reset_tokens")).isZero();
        assertThat(count("refresh_tokens")).isZero();
        assertThat(count("pending_registrations")).isZero();
        assertThat(refreshTokenService.isSessionActive(sessionOf(account))).isFalse();
        verify(emailSender, timeout(5000)).sendAccountDeleted("amy@test.com");
    }

    @Test
    void delete_doesNotTouchOtherAccounts() {
        AuthResponseDto account = createUser("ben", "ben@test.com");
        AuthResponseDto other = createUser("cat", "cat@test.com");
        linkGoogle(other);

        delete(account, PASSWORD);

        assertThat(count("users")).isEqualTo(1);
        assertThat(count("user_identities")).isEqualTo(1);
        assertThat(refreshTokenService.isSessionActive(sessionOf(other))).isTrue();
    }

    @Test
    void delete_withAWrongPassword_changesNothing() {
        AuthResponseDto account = createUser("dan", "dan@test.com");

        assertThatThrownBy(() -> delete(account, "wrong-password"))
                .isInstanceOf(ReauthenticationRequiredException.class);

        assertThat(count("users")).isEqualTo(1);
        assertThat(refreshTokenService.isSessionActive(sessionOf(account))).isTrue();
        verify(emailSender, never()).sendAccountDeleted("dan@test.com");
    }

    @Test
    void delete_onAnAccountWithoutPassword_worksAfterARecentLogin() {
        AuthResponseDto account = createUser("eve", "eve@test.com");
        jdbcTemplate.update("update users set password_hash = null");
        linkGoogle(account);

        delete(account, null);

        assertThat(count("users")).isZero();
    }

    private AuthResponseDto createUser(String username, String email) {
        return userService.createUser(new UserRegisterRequestDto(username, email, PASSWORD, "Test"));
    }

    private void delete(AuthResponseDto account, String password) {
        accountDeletionService.deleteAccount(account.user().id(), sessionOf(account),
                new DeleteAccountRequestDto(password));
    }

    private UUID sessionOf(AuthResponseDto account) {
        return jwtService.parseAccessToken(account.accessToken()).sessionId();
    }

    private void linkGoogle(AuthResponseDto account) {
        jdbcTemplate.update("insert into user_identities (id, user_id, provider, provider_id) values (?, ?, 'GOOGLE', ?)",
                UUID.randomUUID(), account.user().id(), account.user().id().toString());
    }

    private void addPendingRegistration(String email) {
        jdbcTemplate.update("""
                insert into pending_registrations
                (id, email, full_name, password_hash, username, token_hash, created_at, expires_at)
                values (?, ?, 'Test', 'hash', 'pending', 'token-hash', now(), now() + interval '1 day')""",
                UUID.randomUUID(), email);
    }

    private int count(String table) {
        return jdbcTemplate.queryForObject("select count(*) from " + table, Integer.class);
    }
}
