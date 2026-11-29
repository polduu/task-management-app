package com.polduu.service.auth;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import com.polduu.dto.auth.AuthResponseDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.dto.auth.VerifyEmailRequestDto;
import com.polduu.exception.ConflictException;
import com.polduu.exception.InvalidVerificationTokenException;
import com.polduu.model.PendingRegistration;
import com.polduu.repository.PendingRegistrationRepository;
import com.polduu.security.RateLimiter;
import com.polduu.service.UserService;
import com.polduu.service.email.AlreadyRegisteredEvent;
import com.polduu.service.email.VerificationRequestedEvent;

import org.springframework.transaction.annotation.Transactional;

@Service 
public class EmailVerificationService {

    private final RateLimiter rateLimiter;
    private final UserService userService;
    private final PendingRegistrationRepository pendingRegistrationRepository;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Clock clock;
    private final ApplicationEventPublisher events;

    

    public EmailVerificationService(RateLimiter rateLimiter, UserService userService, ApplicationEventPublisher events, Clock clock, PendingRegistrationRepository pendingRegistrationRepository) {
        this.rateLimiter = rateLimiter;
        this.userService = userService;
        this.events = events;
        this.clock = clock;
        this.pendingRegistrationRepository = pendingRegistrationRepository;
    }

    @Transactional 
    public void register(UserRegisterRequestDto request) {
        rateLimiter.check("register:" + request.email(), 3, Duration.ofHours(1));
        
        if (userService.existsByUsername(request.username())) {
            throw new ConflictException("Username already taken");
        }
        String passwordHash = userService.hashPassword(request.password());
        
        if (userService.existsByEmail(request.email())) {
            events.publishEvent(new AlreadyRegisteredEvent(request.email()));
            return;
        }
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Instant now = clock.instant();

        PendingRegistration pendingRegistration =  new PendingRegistration();
        pendingRegistration.setEmail(request.email());
        pendingRegistration.setUsername(request.username());
        pendingRegistration.setFullName(request.fullName());
        pendingRegistration.setPasswordHash(passwordHash);
        pendingRegistration.setTokenHash(RefreshTokenService.hash(token));
        pendingRegistration.setCreatedAt(now);
        pendingRegistration.setExpiresAt(now.plusSeconds(Duration.ofHours(24).getSeconds()));
        pendingRegistrationRepository.save(pendingRegistration);
        events.publishEvent(new VerificationRequestedEvent(request.email(), token));
    }

    @Transactional
    public AuthResponseDto verify(VerifyEmailRequestDto request) {
        String tokenHash = RefreshTokenService.hash(request.token());
        PendingRegistration pendingRegistration = pendingRegistrationRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new InvalidVerificationTokenException("Invalid or expired verification token"));
        if (pendingRegistration.getExpiresAt().isBefore(clock.instant())) {
            throw new InvalidVerificationTokenException("Invalid or expired verification token");
        }
        userService.checkPasswordHashMatches(request.password(), pendingRegistration.getPasswordHash());
        AuthResponseDto authResponse = userService.createUser(new UserRegisterRequestDto(pendingRegistration.getUsername(),pendingRegistration.getEmail(),
                request.password(), pendingRegistration.getFullName()));
        pendingRegistrationRepository.deleteByEmail(pendingRegistration.getEmail());
        return authResponse;
    }

    @Scheduled (cron = "0 0 3 * * *")
    @Transactional 
    public void cleanupExpiredRegistrations() {
        pendingRegistrationRepository.deleteByExpiresAtBefore(clock.instant());
    }
    
}
