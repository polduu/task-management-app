package com.polduu.controller;

import java.util.UUID;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.annotation.CurrentSecurityContext;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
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
import com.polduu.exception.InvalidRefreshTokenException;
import com.polduu.model.AuthProvider;
import com.polduu.security.RateLimiter;
import com.polduu.security.RefreshTokenCookie;
import com.polduu.service.UserService;
import com.polduu.service.auth.AccountDeletionService;
import com.polduu.service.auth.AccountLinkingService;
import com.polduu.service.auth.EmailVerificationService;
import com.polduu.service.auth.PasswordChangeService;
import com.polduu.service.auth.PasswordResetService;

import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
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
    private final RefreshTokenCookie refreshTokenCookie;

    private static final String CLIENT_TYPE_HEADER = "X-Client-Type";
    private static final int MAX_REFRESH_TOKEN_LENGTH = 256;

    public AuthController(UserService userService, AccountLinkingService accountLinkingService, RateLimiter rateLimiter, 
                            EmailVerificationService emailVerificationService, PasswordResetService passwordResetService, 
                            PasswordChangeService passwordChangeService, AccountDeletionService accountDeletionService, 
                            RefreshTokenCookie refreshTokenCookie) {
        this.rateLimiter = rateLimiter;
        this.userService = userService;
        this.accountLinkingService = accountLinkingService;
        this.emailVerificationService = emailVerificationService;
        this.passwordResetService = passwordResetService;
        this.passwordChangeService = passwordChangeService;
        this.accountDeletionService = accountDeletionService;
        this.refreshTokenCookie = refreshTokenCookie;
    }

    @PostMapping ("/register")
    @ResponseStatus (code = HttpStatus.ACCEPTED)
    public void register(@Valid @RequestBody UserRegisterRequestDto user) {
        log.info("Register endpoint hit");
        emailVerificationService.register(user);
    }

    @PostMapping ("/verify-email")
    @ResponseStatus (code = HttpStatus.CREATED)
    public AuthResponseDto verifyEmail(@Valid @RequestBody VerifyEmailRequestDto request,
            @RequestHeader(name = CLIENT_TYPE_HEADER, required = false) String clientType,
            HttpServletResponse response) {
        log.info("Verify email endpoint hit");
        return deliver(emailVerificationService.verify(request), clientType, response);
    }

    @PostMapping ("/google")
    public AuthResponseDto googleLogin(@Valid @RequestBody GoogleAuthRequestDto googleAuthRequest,
            @RequestHeader(name = CLIENT_TYPE_HEADER, required = false) String clientType,
            HttpServletResponse response) {
        log.info("Google login endpoint hit");
        return deliver(userService.googleLogin(googleAuthRequest), clientType, response);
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
    public AuthResponseDto githubLogin(@Valid @RequestBody GitHubAuthRequestDto githubAuthRequest,
            @RequestHeader(name = CLIENT_TYPE_HEADER, required = false) String clientType,
            HttpServletResponse response) {
        log.info("GitHub login endpoint hit");
        return deliver(userService.githubLogin(githubAuthRequest), clientType, response);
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
            HttpServletRequest request,
            @RequestHeader(name = CLIENT_TYPE_HEADER, required = false) String clientType,
            HttpServletResponse response) {
        log.info("Login endpoint hit");
        rateLimiter.checkLogin(request.getRemoteAddr(), userLoginRequestDto.email());
        return deliver(userService.logInUser(userLoginRequestDto), clientType, response);
    }

    // A refresh token that arrives in the cookie always comes back in the cookie, whatever the request claims
    @PostMapping ("/refresh")
    public AuthResponseDto refreshToken(@RequestBody(required = false) RefreshTokenRequestDto refreshTokenRequest,
            @CookieValue(name = RefreshTokenCookie.NAME, required = false) String cookieToken,
            HttpServletResponse response) {
        log.info("Refreshing token");
        boolean fromCookie = isUsable(cookieToken);
        String token = fromCookie ? cookieToken : bodyToken(refreshTokenRequest);
        if (!isUsable(token)) {
            throw new InvalidRefreshTokenException("Invalid refresh token");
        }
        AuthResponseDto authResponse = userService.refreshToken(new RefreshTokenRequestDto(token));
        return fromCookie ? withCookie(authResponse, response) : authResponse;
    }

    @PostMapping ("/logout")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void logoutUser(@RequestBody(required = false) RefreshTokenRequestDto refreshTokenRequest,
            @CookieValue(name = RefreshTokenCookie.NAME, required = false) String cookieToken,
            HttpServletResponse response) {
        log.info("Logout endpoint hit");
        // Clear first so a failure while closing the session does not leave the cookie behind
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.clearCookie());
        String token = isUsable(cookieToken) ? cookieToken : bodyToken(refreshTokenRequest);
        if (isUsable(token)) {
            userService.logoutUser(new RefreshTokenRequestDto(token));
        }
    }

    // Requires an access token: it is not in the public routes of SecurityConfig
    @PostMapping ("/logout-all")
    @ResponseStatus (code = HttpStatus.NO_CONTENT)
    public void logoutAllSessions(@AuthenticationPrincipal UUID userId, HttpServletResponse response) {
        log.info("Logout-all endpoint hit");
        userService.logoutAllSessions(userId);
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.clearCookie());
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
            @Valid @RequestBody DeleteAccountRequestDto request, HttpServletResponse response) {
        log.info("Delete account endpoint hit");
        accountDeletionService.deleteAccount(userId, sessionId, request);
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.clearCookie());
    }

    /* HELPER METHODS */

    private AuthResponseDto withCookie(AuthResponseDto auth, HttpServletResponse response) {
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.create(auth.refreshToken()));
        return new AuthResponseDto(auth.accessToken(), null, auth.expiresIn(), auth.user());
    }

    private static String bodyToken(RefreshTokenRequestDto body) {
        return body == null ? null : body.refreshToken();
    }

    private static boolean isUsable(String token) {
        return token != null && !token.isBlank() && token.length() <= MAX_REFRESH_TOKEN_LENGTH;
    }

    private AuthResponseDto deliver(AuthResponseDto auth, String clientType, HttpServletResponse response) {
        return "mobile".equalsIgnoreCase(clientType) ? auth : withCookie(auth, response);
    }
}
