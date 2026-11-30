package com.polduu.service.auth;

import java.time.Duration;
import java.util.UUID;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.polduu.exception.ReauthenticationRequiredException;
import com.polduu.model.User;

@Service 
public class ReauthenticationService {
    
    static final Duration RECENT_LOGIN_WINDOW = Duration.ofMinutes(5);

    private final PasswordEncoder passwordEncoder;
    private final RefreshTokenService refreshTokenService;

    public ReauthenticationService(PasswordEncoder passwordEncoder, RefreshTokenService refreshTokenService) {
        this.passwordEncoder = passwordEncoder;
        this.refreshTokenService = refreshTokenService;
    }

    public void require(User user, String password, UUID sessionId) {
        requireActiveSession(sessionId);
        if (user.getPasswordHash() != null) {
            if (password == null || !passwordEncoder.matches(password, user.getPasswordHash())) {
                throw new ReauthenticationRequiredException("Password confirmation required");
            }
        } else if (!refreshTokenService.startedWithin(sessionId, RECENT_LOGIN_WINDOW)) {
            throw new ReauthenticationRequiredException("Recent login required");
        }
    }

    public void requireActiveSession(UUID sessionId) {
        if (!refreshTokenService.isSessionActive(sessionId)) {
            throw new ReauthenticationRequiredException("Session is no longer active");
        }
    }
}
