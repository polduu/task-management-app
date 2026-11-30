package com.polduu.controller;

import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.annotation.CurrentSecurityContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.polduu.dto.auth.AuthResponseDto;
import com.polduu.dto.auth.ChangePasswordRequestDto;
import com.polduu.dto.auth.DeleteAccountRequestDto;
import com.polduu.dto.auth.ForgotPasswordRequestDto;
import com.polduu.dto.auth.GitHubAuthRequestDto;
import com.polduu.dto.auth.GoogleAuthRequestDto;
import com.polduu.dto.auth.LinkGitHubRequestDto;
import com.polduu.dto.auth.LinkGoogleRequestDto;
import com.polduu.dto.auth.LinkedAccountsResponseDto;
import com.polduu.dto.auth.RefreshTokenRequestDto;
import com.polduu.dto.auth.ResetPasswordRequestDto;
import com.polduu.dto.auth.UnlinkAccountRequestDto;
import com.polduu.dto.auth.UserLoginRequestDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import com.polduu.dto.auth.VerifyEmailRequestDto;
import com.polduu.model.AuthProvider;
import com.polduu.security.RateLimiter;
import com.polduu.service.UserService;
import com.polduu.service.auth.AccountDeletionService;
import com.polduu.service.auth.AccountLinkingService;
import com.polduu.service.auth.EmailVerificationService;
import com.polduu.service.auth.PasswordChangeService;
import com.polduu.service.auth.PasswordResetService;

import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;


@RestController
@Slf4j 
@Tag (name = "Auth Controller", description = "Controller for user authentication operations")
@RequestMapping ("/api/auth")
public class AuthController {

    private final UserService userService;
    private final AccountLinkingService accountLinkingService;
    private final RateLimiter rateLimiter;
    private final EmailVerificationService emailVerificationService;
    private final PasswordResetService passwordResetService;
    private final PasswordChangeService passwordChangeService;
    private final AccountDeletionService accountDeletionService;

    public AuthController(UserService userService, AccountLinkingService accountLinkingService,RateLimiter rateLimiter, 
                            EmailVerificationService emailVerificationService, PasswordResetService passwordResetService, 
                            PasswordChangeService passwordChangeService, AccountDeletionService accountDeletionService) {
        this.rateLimiter = rateLimiter;
        this.userService = userService;
        this.accountLinkingService = accountLinkingService;
        this.emailVerificationService = emailVerificationService;
        this.passwordResetService = passwordResetService;
        this.passwordChangeService = passwordChangeService;
        this.accountDeletionService = accountDeletionService;
    }

    @PostMapping ("/register")
    @ResponseStatus (code = HttpStatus.ACCEPTED)
    public void register(@Valid @RequestBody UserRegisterRequestDto user) {
        log.info("Register endpoint hit");
        emailVerificationService.register(user);
    }

    @PostMapping ("/verify-email")
    @ResponseStatus (code = HttpStatus.CREATED)
    public AuthResponseDto verifyEmail(@Valid @RequestBody VerifyEmailRequestDto request) {
        log.info("Verify email endpoint hit");
        return emailVerificationService.verify(request);
    }

    @PostMapping ("/google")
    public AuthResponseDto googleLogin(@Valid @RequestBody GoogleAuthRequestDto googleAuthRequest) {
        log.info("Google login endpoint hit");
        return userService.googleLogin(googleAuthRequest);
    }

    @GetMapping ("/identities")
    public LinkedAccountsResponseDto getLinkedAccounts(@AuthenticationPrincipal UUID userId) {
        return accountLinkingService.getLinkedAccounts(userId);
    }

    @PostMapping ("/google/link")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void linkGoogle(@AuthenticationPrincipal UUID userId,
            @CurrentSecurityContext(expression = "authentication.details") UUID sessionId,
            @Valid @RequestBody LinkGoogleRequestDto request) {
        log.info("Google link endpoint hit");
        accountLinkingService.linkGoogleAccount(userId, sessionId, request);
    }

    @PostMapping ("/google/unlink")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void unlinkGoogle(@AuthenticationPrincipal UUID userId,
            @CurrentSecurityContext(expression = "authentication.details") UUID sessionId,
            @Valid @RequestBody UnlinkAccountRequestDto request) {
        log.info("Google unlink endpoint hit");
        accountLinkingService.unlinkAccount(userId, sessionId, AuthProvider.GOOGLE, request.password());
    }

    @PostMapping ("/github")
    public AuthResponseDto githubLogin(@Valid @RequestBody GitHubAuthRequestDto githubAuthRequest) {
        log.info("GitHub login endpoint hit");
        return userService.githubLogin(githubAuthRequest);
    }

    @PostMapping ("/github/link")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void linkGitHub(@AuthenticationPrincipal UUID userId,
            @CurrentSecurityContext(expression = "authentication.details") UUID sessionId,
            @Valid @RequestBody LinkGitHubRequestDto request) {
        log.info("GitHub link endpoint hit");
        accountLinkingService.linkGitHubAccount(userId, sessionId, request);
    }

    @PostMapping ("/github/unlink")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void unlinkGitHub(@AuthenticationPrincipal UUID userId,
            @CurrentSecurityContext(expression = "authentication.details") UUID sessionId,
            @Valid @RequestBody UnlinkAccountRequestDto request) {
        log.info("GitHub unlink endpoint hit");
        accountLinkingService.unlinkAccount(userId, sessionId, AuthProvider.GITHUB, request.password());
    }

    @PostMapping ("/login")
    public AuthResponseDto loginUser(@Valid @RequestBody UserLoginRequestDto userLoginRequestDto,
            HttpServletRequest request) {
        log.info("Login endpoint hit");
        rateLimiter.checkLogin(request.getRemoteAddr(), userLoginRequestDto.email());
        return userService.logInUser(userLoginRequestDto);
    }

    @PostMapping ("/refresh")
    public AuthResponseDto refreshToken(@Valid @RequestBody RefreshTokenRequestDto refreshTokenRequest) {
        log.info("Refreshing token");
        return userService.refreshToken(refreshTokenRequest);
    }

    @PostMapping ("/logout")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void logoutUser(@Valid @RequestBody RefreshTokenRequestDto refreshTokenRequest) {
        log.info("Logout endpoint hit");
        userService.logoutUser(refreshTokenRequest);
    }

    // Requires an access token: it is not in the public routes of SecurityConfig
    @PostMapping ("/logout-all")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void logoutAllSessions(@AuthenticationPrincipal UUID userId) {
        log.info("Logout-all endpoint hit");
        userService.logoutAllSessions(userId);
    }

    @PostMapping("/forgot-password")
    @ResponseStatus(code = HttpStatus.ACCEPTED)
    public void forgotPassword(@Valid @RequestBody ForgotPasswordRequestDto request) {
        log.info("Forgot password endpoint hit");
        passwordResetService.forgotPassword(request);
    }

    @PostMapping ("/reset-password")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void resetPassword(@Valid @RequestBody ResetPasswordRequestDto request) {
        log.info("Reset password endpoint hit");
        passwordResetService.resetPassword(request);
    }

    @PostMapping ("/change-password")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void changePassword(@AuthenticationPrincipal UUID userId,
            @CurrentSecurityContext(expression = "authentication.details") UUID sessionId,
            @Valid @RequestBody ChangePasswordRequestDto request) {
        log.info("Change password endpoint hit");
        passwordChangeService.changePassword(userId, sessionId, request);
    }

    @PostMapping ("/delete-account")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void deleteAccount(@AuthenticationPrincipal UUID userId,
            @CurrentSecurityContext(expression = "authentication.details") UUID sessionId,
            @Valid @RequestBody DeleteAccountRequestDto request) {
        log.info("Delete account endpoint hit");
        accountDeletionService.deleteAccount(userId, sessionId, request);
    }

}
