package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.polduu.exception.ReauthenticationRequiredException;
import com.polduu.model.User;

@ExtendWith(MockitoExtension.class)
class ReauthenticationServiceTest {

    @Mock PasswordEncoder passwordEncoder;
    @Mock RefreshTokenService refreshTokenService;

    @InjectMocks ReauthenticationService reauthenticationService;

    private final UUID sessionId = UUID.randomUUID();
    private final User withPassword = User.builder().passwordHash("hash").build();
    private final User withoutPassword = User.builder().build();

    // Lenient: one test replaces it with a closed session
    @BeforeEach
    void setUp() {
        lenient().when(refreshTokenService.isSessionActive(sessionId)).thenReturn(true);
    }

    // Closed between authenticating the request and this check
    @Test
    void require_withAClosedSession_isRejectedEvenWithTheCorrectPassword() {
        when(refreshTokenService.isSessionActive(sessionId)).thenReturn(false);

        assertRejected(withPassword, "secret", "Session is no longer active");

        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void require_withTheCorrectPassword_passes() {
        when(passwordEncoder.matches("secret", "hash")).thenReturn(true);

        assertThatCode(() -> reauthenticationService.require(withPassword, "secret", sessionId))
                .doesNotThrowAnyException();
    }

    // A recent login must not replace the password when the account has one
    @Test
    void require_withAWrongPassword_isRejected() {
        assertRejected(withPassword, "wrong", "Password confirmation required");

        verify(refreshTokenService, never()).startedWithin(any(), any());
    }

    @Test
    void require_withoutThePassword_isRejected() {
        assertRejected(withPassword, null, "Password confirmation required");

        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void require_onAnAccountWithoutPassword_passesAfterARecentLogin() {
        when(refreshTokenService.startedWithin(sessionId, ReauthenticationService.RECENT_LOGIN_WINDOW))
                .thenReturn(true);

        assertThatCode(() -> reauthenticationService.require(withoutPassword, null, sessionId))
                .doesNotThrowAnyException();
    }

    @Test
    void require_onAnAccountWithoutPasswordAndAnOldLogin_isRejected() {
        assertRejected(withoutPassword, null, "Recent login required");
    }

    private void assertRejected(User user, String password, String message) {
        assertThatThrownBy(() -> reauthenticationService.require(user, password, sessionId))
                .isInstanceOf(ReauthenticationRequiredException.class)
                .hasMessage(message);
    }
}
