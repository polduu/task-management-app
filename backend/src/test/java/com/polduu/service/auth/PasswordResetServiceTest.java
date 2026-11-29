package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;

import com.polduu.dto.auth.ForgotPasswordRequestDto;
import com.polduu.dto.auth.ResetPasswordRequestDto;
import com.polduu.exception.InvalidVerificationTokenException;
import com.polduu.model.PasswordResetToken;
import com.polduu.model.User;
import com.polduu.repository.PasswordResetTokenRepository;
import com.polduu.security.RateLimiter;
import com.polduu.service.UserService;
import com.polduu.service.email.PasswordChangedEvent;
import com.polduu.service.email.PasswordResetRequestedEvent;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final String EMAIL = "pol@test.com";

    @Mock RateLimiter rateLimiter;
    @Mock UserService userService;
    @Mock ApplicationEventPublisher events;
    @Mock PasswordResetTokenRepository repository;

    private PasswordResetService service;
    private final User user = new User();

    @BeforeEach
    void setUp() {
        service = new PasswordResetService(rateLimiter, userService, events,
                Clock.fixed(NOW, ZoneOffset.UTC), repository);
        user.setId(UUID.randomUUID());
        user.setEmail(EMAIL);
        user.setPasswordHash("old-hash");
    }

    @Test
    void forgotPassword_storesTheTokenHash_andPublishesTheRawToken() {
        when(userService.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        service.forgotPassword(new ForgotPasswordRequestDto(EMAIL));

        ArgumentCaptor<PasswordResetToken> saved = ArgumentCaptor.forClass(PasswordResetToken.class);
        verify(repository).save(saved.capture());
        ArgumentCaptor<PasswordResetRequestedEvent> event =
                ArgumentCaptor.forClass(PasswordResetRequestedEvent.class);
        verify(events).publishEvent(event.capture());

        verify(rateLimiter).check("forgot-password:" + EMAIL, 3, Duration.ofHours(1));
        assertThat(event.getValue().email()).isEqualTo(EMAIL);
        assertThat(saved.getValue().getUser()).isSameAs(user);
        assertThat(saved.getValue().getTokenHash())
                .isEqualTo(RefreshTokenService.hash(event.getValue().token()))
                .isNotEqualTo(event.getValue().token());
        assertThat(saved.getValue().getExpiresAt()).isEqualTo(NOW.plus(Duration.ofHours(1)));
    }

    @Test
    void forgotPassword_withUnknownEmail_doesNothing() {
        when(userService.findByEmail(EMAIL)).thenReturn(Optional.empty());

        service.forgotPassword(new ForgotPasswordRequestDto(EMAIL));

        verifyNoInteractions(repository, events);
    }

    @Test
    void resetPassword_changesThePassword_andEndsEverySession() {
        PasswordResetToken token = stubToken(NOW.plusSeconds(60));
        when(userService.lockById(user.getId())).thenReturn(user);
        when(repository.consume(token.getId())).thenReturn(1);
        when(userService.hashPassword("new-secret")).thenReturn("new-hash");

        service.resetPassword(new ResetPasswordRequestDto("token", "new-secret"));

        assertThat(user.getPasswordHash()).isEqualTo("new-hash");
        verify(userService).logoutAllSessions(user.getId());
        verify(repository).deleteByUserId(user.getId());
        verify(events).publishEvent(new PasswordChangedEvent(EMAIL));
    }

    @Test
    void resetPassword_withUnknownToken_isRejected() {
        assertThatThrownBy(() -> service.resetPassword(new ResetPasswordRequestDto("unknown", "new-secret")))
                .isInstanceOf(InvalidVerificationTokenException.class);

        verifyNoInteractions(userService, events);
    }

    @Test
    void resetPassword_withTokenExpiringNow_isRejected() {
        stubToken(NOW);

        assertThatThrownBy(() -> service.resetPassword(new ResetPasswordRequestDto("token", "new-secret")))
                .isInstanceOf(InvalidVerificationTokenException.class);

        assertThat(user.getPasswordHash()).isEqualTo("old-hash");
        verifyNoInteractions(userService, events);
    }

    // Another request used the link between the lookup and the lock
    @Test
    void resetPassword_withTokenConsumedMeanwhile_changesNothing() {
        PasswordResetToken token = stubToken(NOW.plusSeconds(60));
        when(userService.lockById(user.getId())).thenReturn(user);
        when(repository.consume(token.getId())).thenReturn(0);

        assertThatThrownBy(() -> service.resetPassword(new ResetPasswordRequestDto("token", "new-secret")))
                .isInstanceOf(InvalidVerificationTokenException.class);

        assertThat(user.getPasswordHash()).isEqualTo("old-hash");
        verify(userService, never()).logoutAllSessions(user.getId());
        verifyNoInteractions(events);
    }

    private PasswordResetToken stubToken(Instant expiresAt) {
        PasswordResetToken token = new PasswordResetToken();
        token.setId(UUID.randomUUID());
        token.setUser(user);
        token.setExpiresAt(expiresAt);
        when(repository.findByTokenHash(RefreshTokenService.hash("token"))).thenReturn(Optional.of(token));
        return token;
    }
}
