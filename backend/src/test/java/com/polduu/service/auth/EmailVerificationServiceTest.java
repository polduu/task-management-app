package com.polduu.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;

import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.dto.auth.VerifyEmailRequestDto;
import com.polduu.exception.ConflictException;
import com.polduu.exception.InvalidCredentialsException;
import com.polduu.exception.InvalidVerificationTokenException;
import com.polduu.model.PendingRegistration;
import com.polduu.repository.PendingRegistrationRepository;
import com.polduu.security.RateLimiter;
import com.polduu.service.UserService;
import com.polduu.service.email.AlreadyRegisteredEvent;
import com.polduu.service.email.VerificationRequestedEvent;

@ExtendWith(MockitoExtension.class)
class EmailVerificationServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final String EMAIL = "pol@test.com";
    private static final UserRegisterRequestDto REQUEST =
            new UserRegisterRequestDto("pol", EMAIL, "secret123", "Pol Test");

    @Mock RateLimiter rateLimiter;
    @Mock UserService userService;
    @Mock ApplicationEventPublisher events;
    @Mock PendingRegistrationRepository repository;

    private EmailVerificationService service;

    @BeforeEach
    void setUp() {
        service = new EmailVerificationService(rateLimiter, userService, events,
                Clock.fixed(NOW, ZoneOffset.UTC), repository);
    }

    @Test
    void register_storesTheTokenHash_andPublishesTheRawToken() {
        when(userService.hashPassword("secret123")).thenReturn("hashed");

        service.register(REQUEST);

        ArgumentCaptor<PendingRegistration> saved = ArgumentCaptor.forClass(PendingRegistration.class);
        verify(repository).save(saved.capture());
        ArgumentCaptor<VerificationRequestedEvent> event = ArgumentCaptor.forClass(VerificationRequestedEvent.class);
        verify(events).publishEvent(event.capture());

        assertThat(event.getValue().email()).isEqualTo(EMAIL);
        assertThat(saved.getValue().getTokenHash())
                .isEqualTo(RefreshTokenService.hash(event.getValue().token()))
                .isNotEqualTo(event.getValue().token());
        assertThat(saved.getValue().getPasswordHash()).isEqualTo("hashed");
        assertThat(saved.getValue().getExpiresAt()).isEqualTo(NOW.plus(Duration.ofHours(24)));
        verify(userService, never()).createUser(any());
    }

    @Test
    void register_withRegisteredEmail_onlyWarnsTheOwner() {
        when(userService.existsByEmail(EMAIL)).thenReturn(true);

        service.register(REQUEST);

        verify(events).publishEvent(new AlreadyRegisteredEvent(EMAIL));
        verify(events, never()).publishEvent(any(VerificationRequestedEvent.class));
        verifyNoInteractions(repository);
    }

    @Test
    void register_withTakenUsername_throwsConflict() {
        when(userService.existsByUsername("pol")).thenReturn(true);

        assertThatThrownBy(() -> service.register(REQUEST)).isInstanceOf(ConflictException.class);

        verifyNoInteractions(repository, events);
    }

    @Test
    void verify_withValidTokenAndPassword_createsTheUserWithTheirData() {
        stubPending(NOW.plusSeconds(60));

        service.verify(new VerifyEmailRequestDto("token", "secret123"));

        verify(userService).createUser(REQUEST);
        verify(repository).deleteByEmail(EMAIL);
    }

    @Test
    void verify_withUnknownToken_isRejected() {
        assertThatThrownBy(() -> service.verify(new VerifyEmailRequestDto("unknown", "secret123")))
                .isInstanceOf(InvalidVerificationTokenException.class);

        verifyNoInteractions(userService);
    }

    @Test
    void verify_withExpiredToken_isRejected() {
        stubPending(NOW.minusSeconds(1));

        assertThatThrownBy(() -> service.verify(new VerifyEmailRequestDto("token", "secret123")))
                .isInstanceOf(InvalidVerificationTokenException.class);

        verifyNoInteractions(userService);
    }

    @Test
    void verify_withWrongPassword_createsNothing() {
        stubPending(NOW.plusSeconds(60));
        doThrow(new InvalidCredentialsException())
                .when(userService).checkPasswordHashMatches("wrong", "hashed");

        assertThatThrownBy(() -> service.verify(new VerifyEmailRequestDto("token", "wrong")))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(userService, never()).createUser(any());
        verify(repository, never()).deleteByEmail(any());
    }

    private void stubPending(Instant expiresAt) {
        PendingRegistration pending = new PendingRegistration();
        pending.setUsername("pol");
        pending.setEmail(EMAIL);
        pending.setFullName("Pol Test");
        pending.setPasswordHash("hashed");
        pending.setExpiresAt(expiresAt);
        when(repository.findByTokenHash(RefreshTokenService.hash("token"))).thenReturn(Optional.of(pending));
    }
}
