package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import com.polduu.TestcontainersConfiguration;
import com.polduu.dto.auth.AuthResponseDto;
import com.polduu.dto.auth.ForgotPasswordRequestDto;
import com.polduu.dto.auth.RefreshTokenRequestDto;
import com.polduu.dto.auth.ResetPasswordRequestDto;
import com.polduu.dto.auth.UserLoginRequestDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.exception.InvalidCredentialsException;
import com.polduu.exception.InvalidRefreshTokenException;
import com.polduu.security.JwtService;
import com.polduu.service.UserService;
import com.polduu.service.email.EmailSender;

/**
 * Revoking sessions while another request is creating one, against a real Postgres. Each test keeps
 * the first operation uncommitted until the second one is waiting for it, so the overlap is certain.
 */
@SpringBootTest(properties = TestcontainersConfiguration.PROPERTIES)
@Import(TestcontainersConfiguration.class)
class SessionRevocationIntegrationTest {

    private static final String PASSWORD = "secret123";

    @Autowired UserService userService;
    @Autowired PasswordResetService passwordResetService;
    @Autowired RefreshTokenService refreshTokenService;
    @Autowired JwtService jwtService;
    @Autowired JdbcTemplate jdbcTemplate;
    @Autowired PlatformTransactionManager transactionManager;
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
    void loginWithTheOldPassword_duringAReset_isRejected() throws Exception {
        createUser("ada", "ada@test.com");
        String resetToken = requestReset("ada@test.com");

        CompletableFuture<AuthResponseDto> login = overlap(
                () -> reset(resetToken),
                () -> logIn("ada@test.com"));

        assertThatThrownBy(() -> login.get(30, TimeUnit.SECONDS))
                .hasCauseInstanceOf(InvalidCredentialsException.class);
    }

    @Test
    void refresh_duringAReset_isRejected() throws Exception {
        AuthResponseDto session = createUser("ben", "ben@test.com");
        String resetToken = requestReset("ben@test.com");

        CompletableFuture<AuthResponseDto> refresh = overlap(
                () -> reset(resetToken),
                () -> refresh(session.refreshToken()));

        assertThatThrownBy(() -> refresh.get(30, TimeUnit.SECONDS))
                .hasCauseInstanceOf(InvalidRefreshTokenException.class);
    }

    @Test
    void logoutAll_duringALogin_closesTheNewSession() throws Exception {
        AuthResponseDto registered = createUser("cleo", "cleo@test.com");
        AtomicReference<AuthResponseDto> login = new AtomicReference<>();

        overlap(
                () -> login.set(logIn("cleo@test.com")),
                () -> logoutAll(registered)).get(30, TimeUnit.SECONDS);

        assertThat(isActive(login.get())).isFalse();
    }

    @Test
    void logoutAll_duringARefresh_closesTheNewToken() throws Exception {
        AuthResponseDto registered = createUser("dan", "dan@test.com");
        AtomicReference<AuthResponseDto> refreshed = new AtomicReference<>();

        overlap(
                () -> refreshed.set(refresh(registered.refreshToken())),
                () -> logoutAll(registered)).get(30, TimeUnit.SECONDS);

        assertThat(isActive(refreshed.get())).isFalse();
    }

    @Test
    void logout_duringARefresh_closesTheNewToken() throws Exception {
        AuthResponseDto registered = createUser("fay", "fay@test.com");
        AtomicReference<AuthResponseDto> refreshed = new AtomicReference<>();

        overlap(
                () -> refreshed.set(refresh(registered.refreshToken())),
                () -> {
                    userService.logoutUser(new RefreshTokenRequestDto(registered.refreshToken()));
                    return null;
                }).get(30, TimeUnit.SECONDS);

        assertThat(isActive(refreshed.get())).isFalse();
    }

    // Starts the second operation while the first one is done but not committed, then commits
    private <T> CompletableFuture<T> overlap(Runnable first, Supplier<T> second) {
        AtomicReference<CompletableFuture<T>> result = new AtomicReference<>();
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            first.run();
            result.set(CompletableFuture.supplyAsync(second));
            waitUntilBlockedOrDone(result.get());
        });
        return result.get();
    }

    private void waitUntilBlockedOrDone(CompletableFuture<?> operation) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!operation.isDone() && waitingLocks() == 0) {
            assertThat(System.nanoTime()).isLessThan(deadline);
            Thread.onSpinWait();
        }
    }

    private int waitingLocks() {
        return jdbcTemplate.queryForObject("select count(*) from pg_locks where not granted", Integer.class);
    }

    private AuthResponseDto createUser(String username, String email) {
        return userService.createUser(new UserRegisterRequestDto(username, email, PASSWORD, "Test"));
    }

    private String requestReset(String email) {
        passwordResetService.forgotPassword(new ForgotPasswordRequestDto(email));
        ArgumentCaptor<String> token = ArgumentCaptor.forClass(String.class);
        verify(emailSender, timeout(5000)).sendPasswordReset(eq(email), token.capture());
        return token.getValue();
    }

    private void reset(String token) {
        passwordResetService.resetPassword(new ResetPasswordRequestDto(token, "new-secret456"));
    }

    private AuthResponseDto logIn(String email) {
        return userService.logInUser(new UserLoginRequestDto(email, PASSWORD));
    }

    private AuthResponseDto refresh(String refreshToken) {
        return userService.refreshToken(new RefreshTokenRequestDto(refreshToken));
    }

    private Void logoutAll(AuthResponseDto auth) {
        userService.logoutAllSessions(auth.user().id());
        return null;
    }

    private boolean isActive(AuthResponseDto auth) {
        return refreshTokenService.isSessionActive(jwtService.parseAccessToken(auth.accessToken()).sessionId());
    }
}
