package com.polduu.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.polduu.exception.TooManyRequestsException;

class RateLimiterTest {

    private static final Instant NOW = Instant.parse("2026-11-28T12:00:00Z");
    private static final Duration HOUR = Duration.ofHours(1);
    private static final String KEY = "register:pol@test.com";

    private final Clock clock = mock(Clock.class);
    private final RateLimiter rateLimiter = new RateLimiter(clock, Duration.ofMinutes(1), 1);

    @BeforeEach
    void setUp() {
        at(Duration.ZERO);
    }

    @Test
    void check_beyondTheLimit_isRejectedUntilItsOwnWindowEnds() {
        useUpTheLimit();

        // The default window is one minute: this key must outlive it, and the cleanup too
        at(Duration.ofMinutes(59));
        rateLimiter.purgeExpiredWindows();
        assertThatThrownBy(this::request).isInstanceOf(TooManyRequestsException.class);

        at(HOUR);
        assertThatCode(this::request).doesNotThrowAnyException();
    }

    @Test
    void check_countsEveryKeySeparately() {
        useUpTheLimit();

        assertThatCode(() -> rateLimiter.check("register:other@test.com", 3, HOUR))
                .doesNotThrowAnyException();
    }

    private void useUpTheLimit() {
        for (int i = 0; i < 3; i++) {
            request();
        }
        assertThatThrownBy(this::request).isInstanceOf(TooManyRequestsException.class);
    }

    private void request() {
        rateLimiter.check(KEY, 3, HOUR);
    }

    private void at(Duration elapsed) {
        when(clock.instant()).thenReturn(NOW.plus(elapsed));
    }
}
