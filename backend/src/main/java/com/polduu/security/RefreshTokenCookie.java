package com.polduu.security;

import java.time.Duration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

@Component
public class RefreshTokenCookie {
    public static final String NAME = "refresh_token";
    private static final String SAME_SITE = "Strict";
    private static final String PATH = "/api/auth";
    private final Duration maxAge;
    private final boolean secure;

    public RefreshTokenCookie(@Value("${app.refresh-cookie.secure}") boolean secure,
            @Value("${jwt.refresh-expiration:7d}") Duration maxAge) {
        this.secure = secure;
        this.maxAge = maxAge;
    }

    public String create(String refreshToken) {
        return ResponseCookie.from(NAME, refreshToken)
                .httpOnly(true).secure(secure).sameSite(SAME_SITE)
                .path(PATH).maxAge(maxAge).build().toString();
    }

    public String clearCookie() {
        return ResponseCookie.from(NAME, "")
                .httpOnly(true).secure(secure).sameSite(SAME_SITE)
                .path(PATH).maxAge(Duration.ZERO).build().toString();
    }
}
