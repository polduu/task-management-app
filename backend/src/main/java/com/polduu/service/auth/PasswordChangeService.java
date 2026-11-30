package com.polduu.service.auth;

import java.util.UUID;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.polduu.dto.auth.ChangePasswordRequestDto;
import com.polduu.model.User;
import com.polduu.repository.PasswordResetTokenRepository;
import com.polduu.service.UserService;
import com.polduu.service.email.PasswordChangedEvent;



@Service 
public class PasswordChangeService {
    private final UserService userService;
    private final ReauthenticationService reauthenticationService;
    private final RefreshTokenService refreshTokenService;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final ApplicationEventPublisher events;

    public PasswordChangeService(UserService userService, ReauthenticationService reauthenticationService,
            RefreshTokenService refreshTokenService, PasswordResetTokenRepository passwordResetTokenRepository,
            ApplicationEventPublisher events) {
        this.userService = userService;
        this.reauthenticationService = reauthenticationService;
        this.refreshTokenService = refreshTokenService;
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.events = events;
    }

    @Transactional
    public void changePassword(UUID userId, UUID sessionId, ChangePasswordRequestDto request) {
        
        User userLocked = userService.lockById(userId);
        reauthenticationService.require(userLocked, request.currentPassword(), sessionId);
        String newPasswordHash = userService.hashPassword(request.newPassword());
        userLocked.setPasswordHash(newPasswordHash);
        passwordResetTokenRepository.deleteByUserId(userId);
        refreshTokenService.endOtherSessions(userId, sessionId);
        events.publishEvent(new PasswordChangedEvent(userLocked.getEmail()));
    }
}

