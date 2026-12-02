package com.polduu.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import com.polduu.config.AppConfig;
import com.polduu.dto.auth.AuthResponseDto;
import com.polduu.dto.user.UserResponseDto;
import com.polduu.exception.GlobalExceptionHandler;
import com.polduu.security.JwtService;
import com.polduu.security.RateLimiter;
import com.polduu.security.RefreshTokenCookie;
import com.polduu.security.SecurityConfig;
import com.polduu.service.UserService;
import com.polduu.service.auth.AccountDeletionService;
import com.polduu.service.auth.AccountLinkingService;
import com.polduu.service.auth.EmailVerificationService;
import com.polduu.service.auth.PasswordChangeService;
import com.polduu.service.auth.PasswordResetService;
import com.polduu.service.auth.RefreshTokenService;

// Each test uses its own IP or user, so counters don't leak between them
@WebMvcTest(value = AuthController.class, properties = {
        "rate-limit.login-per-email=2",
        "rate-limit.login-per-ip=3",
        "rate-limit.public-per-ip=1",
        "rate-limit.account-per-user=2"
})
@Import({SecurityConfig.class, GlobalExceptionHandler.class, AppConfig.class, RateLimiter.class,
        RefreshTokenCookie.class})
class RateLimitTest {

    @Autowired MockMvc mockMvc;

    @MockitoBean UserService userService;
    @MockitoBean EmailVerificationService emailVerificationService;
    @MockitoBean PasswordResetService passwordResetService;
    @MockitoBean AccountDeletionService accountDeletionService;
    @MockitoBean PasswordChangeService passwordChangeService;
    @MockitoBean AccountLinkingService accountLinkingService;
    @MockitoBean JwtService jwtService;
    @MockitoBean RefreshTokenService refreshTokenService;

    // The controller reads the tokens of these responses, so a mock returning null would fail
    @BeforeEach
    void stubSessions() {
        AuthResponseDto session = new AuthResponseDto("access", "refresh", 900L,
                new UserResponseDto(UUID.randomUUID(), "pol", "pol@test.com", "Pol", null));
        when(userService.logInUser(any())).thenReturn(session);
        when(userService.googleLogin(any())).thenReturn(session);
        when(emailVerificationService.verify(any())).thenReturn(session);
    }

    @Test
    void login_isLimitedPerEmail_soColleaguesOnTheSameIpKeepTheirOwnAttempts() throws Exception {
        for (int i = 0; i < 2; i++) {
            mockMvc.perform(login("10.0.0.1", "ana@test.com")).andExpect(status().isOk());
        }

        mockMvc.perform(login("10.0.0.1", "ANA@test.com"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
        mockMvc.perform(login("10.0.0.2", "ana@test.com")).andExpect(status().isOk());

        verify(userService, times(3)).logInUser(any());
    }

    @Test
    void login_isAlsoLimitedPerIp_acrossEmails() throws Exception {
        for (String email : List.of("a@test.com", "b@test.com", "c@test.com")) {
            mockMvc.perform(login("10.0.0.3", email)).andExpect(status().isOk());
        }

        mockMvc.perform(login("10.0.0.3", "d@test.com")).andExpect(status().isTooManyRequests());
    }

    @Test
    void otherPublicEndpoints_useTheirOwnPerIpLimit() throws Exception {
        mockMvc.perform(google()).andExpect(status().isOk());

        mockMvc.perform(google()).andExpect(status().isTooManyRequests());
    }

    // Limits password guessing against a verification link
    @Test
    void verifyEmail_isLimitedPerIp() throws Exception {
        mockMvc.perform(verifyEmail().with(from("10.0.0.6"))).andExpect(status().isCreated());

        mockMvc.perform(verifyEmail().with(from("10.0.0.6"))).andExpect(status().isTooManyRequests());
    }

    @Test
    void passwordReset_isLimitedPerIpOnBothRoutes() throws Exception {
        mockMvc.perform(forgotPassword().with(from("10.0.0.7"))).andExpect(status().isAccepted());
        mockMvc.perform(forgotPassword().with(from("10.0.0.7"))).andExpect(status().isTooManyRequests());

        mockMvc.perform(resetPassword().with(from("10.0.0.7"))).andExpect(status().isNoContent());
        mockMvc.perform(resetPassword().with(from("10.0.0.7"))).andExpect(status().isTooManyRequests());
    }

    @Test
    void publicRoutes_areLimitedPerIpEvenWithAToken() throws Exception {
        for (int i = 0; i < 2; i++) {
            UsernamePasswordAuthenticationToken freshUser =
                    new UsernamePasswordAuthenticationToken(UUID.randomUUID(), null, List.of());
            var result = mockMvc.perform(google().with(from("10.0.0.4")).with(authentication(freshUser)));
            result.andExpect(i == 0 ? status().isOk() : status().isTooManyRequests());
        }
    }

    @Test
    void encodedPath_sharesTheLimitOfTheRoute() throws Exception {
        mockMvc.perform(google().with(from("10.0.0.5"))).andExpect(status().isOk());

        mockMvc.perform(post(URI.create("/api/auth/googl%65"))
                        .with(from("10.0.0.5"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idToken\":\"id-token\"}"))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void accountChanges_shareOneLimitPerUser() throws Exception {
        UsernamePasswordAuthenticationToken user =
                new UsernamePasswordAuthenticationToken(UUID.randomUUID(), null, List.of());

        for (String provider : List.of("google", "github")) {
            mockMvc.perform(unlink(provider).with(authentication(user))).andExpect(status().isNoContent());
        }

        mockMvc.perform(unlink("google").with(authentication(user))).andExpect(status().isTooManyRequests());
    }

    // Limits password guessing with a stolen access token, whatever IP it comes from
    @Test
    void changePassword_isLimitedPerUserAcrossIps() throws Exception {
        UsernamePasswordAuthenticationToken user =
                new UsernamePasswordAuthenticationToken(UUID.randomUUID(), null, List.of());
        user.setDetails(UUID.randomUUID());

        for (String ip : List.of("10.0.1.1", "10.0.1.2")) {
            mockMvc.perform(changePassword().with(from(ip)).with(authentication(user)))
                    .andExpect(status().isNoContent());
        }

        mockMvc.perform(changePassword().with(from("10.0.1.3")).with(authentication(user)))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void deleteAccount_sharesTheUserLimitOfTheOtherAccountChanges() throws Exception {
        UsernamePasswordAuthenticationToken user =
                new UsernamePasswordAuthenticationToken(UUID.randomUUID(), null, List.of());
        user.setDetails(UUID.randomUUID());

        for (int i = 0; i < 2; i++) {
            mockMvc.perform(deleteAccount().with(from("10.0.2." + i)).with(authentication(user)))
                    .andExpect(status().isNoContent());
        }

        mockMvc.perform(deleteAccount().with(from("10.0.2.9")).with(authentication(user)))
                .andExpect(status().isTooManyRequests());
    }

    private static RequestPostProcessor from(String ip) {
        return request -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }

    private static MockHttpServletRequestBuilder login(String ip, String email) {
        return post("/api/auth/login")
                .with(from(ip))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email":"%s","password":"secret123"}
                        """.formatted(email));
    }

    private static MockHttpServletRequestBuilder google() {
        return post("/api/auth/google")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"idToken":"id-token"}
                        """);
    }

    private static MockHttpServletRequestBuilder verifyEmail() {
        return post("/api/auth/verify-email")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"token":"mail-token","password":"secret123"}
                        """);
    }

    private static MockHttpServletRequestBuilder forgotPassword() {
        return post("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email":"pol@test.com"}
                        """);
    }

    private static MockHttpServletRequestBuilder resetPassword() {
        return post("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"token":"mail-token","newPassword":"secret123"}
                        """);
    }

    private static MockHttpServletRequestBuilder changePassword() {
        return post("/api/auth/change-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"currentPassword":"secret123","newPassword":"new-secret456"}
                        """);
    }

    private static MockHttpServletRequestBuilder deleteAccount() {
        return post("/api/auth/delete-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"password":"secret123"}
                        """);
    }

    private static MockHttpServletRequestBuilder unlink(String provider) {
        return post("/api/auth/" + provider + "/unlink")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}");
    }
}
