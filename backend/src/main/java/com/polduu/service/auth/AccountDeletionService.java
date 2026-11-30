package com.polduu.service.auth;

import java.util.List;
import java.util.UUID;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.polduu.dto.auth.DeleteAccountRequestDto;
import com.polduu.model.User;
import com.polduu.repository.PasswordResetTokenRepository;
import com.polduu.repository.PendingRegistrationRepository;
import com.polduu.repository.RefreshTokenRepository;
import com.polduu.repository.UserIdentityRepository;
import com.polduu.repository.UserRepository;
import com.polduu.service.UserService;
import com.polduu.service.email.AccountDeletedEvent;

@Service 
public class AccountDeletionService {
    
    private final UserService userService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final ReauthenticationService reauthenticationService;
    private final PendingRegistrationRepository pendingRegistrationRepository;
    private final ApplicationEventPublisher events;
    private final UserRepository userRepository;
    private final UserIdentityRepository userIdentityRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    
    public AccountDeletionService(UserService userService, RefreshTokenRepository refreshTokenRepository, 
                                    ReauthenticationService reauthenticationService, PendingRegistrationRepository pendingRegistrationRepository, ApplicationEventPublisher events
                                    , UserRepository userRepository, UserIdentityRepository userIdentityRepository, PasswordResetTokenRepository passwordResetTokenRepository) {
        this.userService = userService;
        this.refreshTokenRepository = refreshTokenRepository;
        this.reauthenticationService = reauthenticationService;
        this.pendingRegistrationRepository = pendingRegistrationRepository;
        this.events = events;
        this.userRepository = userRepository;
        this.userIdentityRepository = userIdentityRepository;
        this.passwordResetTokenRepository = passwordResetTokenRepository;

    }

    @Transactional 
    public void deleteAccount(UUID userId, UUID sessionId, DeleteAccountRequestDto request) {
        User lockedUser = userService.lockById(userId);
        String password = request.password();
        reauthenticationService.require(lockedUser, password, sessionId);
        passwordResetTokenRepository.deleteByUserId(userId);
        refreshTokenRepository.deleteByUserId(userId);
        userIdentityRepository.deleteByUserId(userId);
        pendingRegistrationRepository.deleteByEmail(lockedUser.getEmail());
        userRepository.deleteAllByIdInBatch(List.of(userId));
        events.publishEvent(new AccountDeletedEvent(lockedUser.getEmail()));
        
    }

}
