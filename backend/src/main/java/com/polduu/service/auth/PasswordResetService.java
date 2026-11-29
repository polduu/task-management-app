package com.polduu.service.auth;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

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


@Service 
public class PasswordResetService {

    private final RateLimiter rateLimiter;
    private final UserService userService;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Clock clock;
    private final ApplicationEventPublisher events;
    private final PasswordResetTokenRepository passwordResetTokenRepository;

    public PasswordResetService(RateLimiter rateLimiter, UserService userService, ApplicationEventPublisher events, Clock clock, 
                                PasswordResetTokenRepository passwordResetTokenRepository) {
        this.rateLimiter = rateLimiter;
        this.userService = userService;
        this.events = events;
        this.clock = clock;
        this.passwordResetTokenRepository = passwordResetTokenRepository;
    }

    @Transactional
    public void forgotPassword(ForgotPasswordRequestDto request) {
        
        rateLimiter.check("forgot-password:" + request.email(), 3, Duration.ofHours(1));
        Optional<User> user = userService.findByEmail(request.email());
        if (user.isEmpty()) {
            return;
        }
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        Instant now = clock.instant();
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        PasswordResetToken passwordResetToken = new PasswordResetToken();
        passwordResetToken.setUser(user.get());
        passwordResetToken.setTokenHash(RefreshTokenService.hash(token));
        passwordResetToken.setCreatedAt(now);
        passwordResetToken.setExpiresAt(now.plusSeconds(3600));
        passwordResetTokenRepository.save(passwordResetToken);
        events.publishEvent(new PasswordResetRequestedEvent(request.email(), token));
    }

    @Transactional
    public void resetPassword(ResetPasswordRequestDto request) {
        PasswordResetToken passwordResetToken = passwordResetTokenRepository.findByTokenHash(RefreshTokenService.hash(request.token()))
                .orElseThrow(() -> new InvalidVerificationTokenException("Invalid or expired password reset token"));
        if (!passwordResetToken.getExpiresAt().isAfter(clock.instant())) {
            throw new InvalidVerificationTokenException("Invalid or expired password reset token");
        }
        User user = userService.lockById(passwordResetToken.getUser().getId());
        if (passwordResetTokenRepository.consume(passwordResetToken.getId()) == 0) {
            throw new InvalidVerificationTokenException("Invalid or expired password reset token");
        }
        user.setPasswordHash(userService.hashPassword(request.newPassword()));
        userService.logoutAllSessions(user.getId());
        passwordResetTokenRepository.deleteByUserId(user.getId());
        events.publishEvent(new PasswordChangedEvent(user.getEmail()));
    }

    @Scheduled (cron = "0 0 3 * * *")
    @Transactional 
    public void cleanupExpiredTokens() {
        passwordResetTokenRepository.deleteByExpiresAtBefore(clock.instant());
    }
}
