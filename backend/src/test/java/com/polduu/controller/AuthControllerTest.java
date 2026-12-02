package com.polduu.controller;

import com.polduu.dto.auth.LinkGitHubRequestDto;
import com.polduu.dto.auth.LinkGoogleRequestDto;
import com.polduu.dto.auth.LinkedAccountsResponseDto;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import com.polduu.exception.ReauthenticationRequiredException;
import com.polduu.model.AuthProvider;
import java.util.Locale;
import static org.mockito.Mockito.doThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.UUID;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;

import com.polduu.dto.auth.AuthResponseDto;
import com.polduu.dto.auth.UserRegisterRequestDto;
import org.springframework.web.client.RestClientException;
import com.polduu.dto.user.UserResponseDto;
import com.polduu.exception.ConflictException;
import com.polduu.config.AppConfig;
import com.polduu.exception.ExternalAccountRejectedException;
import com.polduu.exception.GlobalExceptionHandler;
import com.polduu.exception.InvalidCredentialsException;
import com.polduu.exception.InvalidRefreshTokenException;
import com.polduu.security.JwtService;
import com.polduu.security.RateLimiter;
import com.polduu.security.RefreshTokenCookie;
import com.polduu.security.SecurityConfig;
import com.polduu.service.UserService;
import com.polduu.service.auth.AccountLinkingService;
import com.polduu.service.auth.EmailVerificationService;
import com.polduu.service.auth.PasswordResetService;
import com.polduu.service.auth.AccountDeletionService;
import com.polduu.dto.auth.DeleteAccountRequestDto;
import com.polduu.service.auth.PasswordChangeService;
import com.polduu.dto.auth.ChangePasswordRequestDto;
import com.polduu.dto.auth.ForgotPasswordRequestDto;
import com.polduu.dto.auth.ResetPasswordRequestDto;
import com.polduu.service.auth.RefreshTokenService;
import com.polduu.dto.auth.VerifyEmailRequestDto;
import com.polduu.exception.InvalidVerificationTokenException;

@WebMvcTest(AuthController.class)
@Import({SecurityConfig.class, GlobalExceptionHandler.class, AppConfig.class, RateLimiter.class,
        RefreshTokenCookie.class})
class AuthControllerTest {

        @Autowired MockMvc mockMvc;

        @MockitoBean UserService userService;
        @MockitoBean EmailVerificationService emailVerificationService;
        @MockitoBean PasswordResetService passwordResetService;
        @MockitoBean AccountDeletionService accountDeletionService;
        @MockitoBean PasswordChangeService passwordChangeService;
        @MockitoBean AccountLinkingService accountLinkingService;
        @MockitoBean JwtService jwtService; // lo necesita JwtAuthenticationFilter
        @MockitoBean RefreshTokenService refreshTokenService; // idem

        private static final String EMAIL = "pol@test.com";
        private static final String USERNAME = "pol";
        private static final String FULLNAME = "Pol";
        private static final String REFRESH_TOKEN = "refresh";
        private static final String ACCESS_TOKEN = "access";
        private static final String VERIFY_BODY = """
                {"token":"mail-token","password":"secret123"}
                """;

        private static final String LOGIN_BODY = """
                {"email":"pol@test.com","password":"secret123"}
                """;

        private AuthResponseDto authResponse() {
                return new AuthResponseDto(ACCESS_TOKEN, REFRESH_TOKEN, 900L,
                        new UserResponseDto(UUID.randomUUID(), USERNAME, EMAIL, FULLNAME, null));
        }

        // Login Tests

        @Test
        void login_fromTheWeb_setsTheRefreshTokenInAnHttpOnlyCookie() throws Exception {
                when(userService.logInUser(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(LOGIN_BODY))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.accessToken").value("access"))
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refresh_token=refresh")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("HttpOnly")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Secure")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("SameSite=Strict")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Path=/api/auth")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=604800")));
        }

        @Test
        void login_fromAMobileClient_returnsTheRefreshTokenInTheBodyWithoutCookie() throws Exception {
                when(userService.logInUser(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/login")
                        .header("X-Client-Type", "mobile")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(LOGIN_BODY))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refreshToken").value(REFRESH_TOKEN))
                        .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        @Test
        void login_withAnUnknownClientType_isTreatedAsTheWeb() throws Exception {
                when(userService.logInUser(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/login")
                        .header("X-Client-Type", "desktop")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(LOGIN_BODY))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().exists(HttpHeaders.SET_COOKIE));
        }

        @Test
        void login_withInvalidCredentials_returns401() throws Exception {
                when(userService.logInUser(any()))
                        .thenThrow(new InvalidCredentialsException());

                mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"email":"pol@test.com","password":"wrong"}
                        """))
                        .andExpect(status().isUnauthorized())
                        .andExpect(jsonPath("$.message").value("Invalid credentials"));
        }

        @Test
        void login_withInvalidBody_returns400WithFieldErrors() throws Exception {
                mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors").exists());
        }

        @Test
        void login_withExpiredBearerToken_stillWorks() throws Exception {
                when(jwtService.parseAccessToken(any())).thenThrow(new JwtException("expired"));
                when(userService.logInUser(any())).thenReturn(new AuthResponseDto(ACCESS_TOKEN, REFRESH_TOKEN, 900L,
                new UserResponseDto(UUID.randomUUID(), USERNAME, EMAIL, FULLNAME, null)));

        mockMvc.perform(post("/api/auth/login")
                .header("Authorization", "Bearer expired.token")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email":"pol@test.com","password":"secret123"}
                        """))
                .andExpect(status().isOk());
        }

        @Test
        void login_withMalformedJson_returns400() throws Exception {
                mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{not json"))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.message").value("Malformed request body"));
        }

        @Test
        void login_withWrongContentType_returns415() throws Exception {
                mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("hello"))
                        .andExpect(status().isUnsupportedMediaType());
        }

        /*------------------------------------------------------------------------------------------------*/

        // Register Tests
        @Test
        void register_withValidBody_returns202WithoutTokens() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody("pol", EMAIL, "secret123", "Pol")))
                        .andExpect(status().isAccepted())
                        .andExpect(content().string(""));

                verify(emailVerificationService).register(new UserRegisterRequestDto("pol", EMAIL, "secret123", "Pol"));
                verify(userService, never()).createUser(any());
        }

        @Test
        void register_withInvalidBody_returns400WithFieldErrors() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors").exists());
        }

        @Test
        void register_withExistingUsername_returns409() throws Exception {
                doThrow(new ConflictException("Username already taken"))
                        .when(emailVerificationService).register(any());

                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody("pol", EMAIL, "secret123", "Pol")))
                        .andExpect(status().isConflict())
                        .andExpect(jsonPath("$.message").value("Username already taken"));
        }

        @Test
        void register_withInvalidEmail_returns400() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"pol","email":"not-an-email","password":"secret123","fullName":"Pol"}
                                """))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.email").exists());
        }

        @Test
        void register_withShortPassword_returns400() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"pol","email":"pol@test.com","password":"123","fullName":"Pol"}
                                """))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.password").exists());
        }

        @ParameterizedTest
        @ValueSource(strings = {"ab", "a b", "pol!", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
        void register_withInvalidUsername_returns400(String username) throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody(username, "pol@test.com", "secret123", "Pol")))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.username").exists());

                verify(emailVerificationService, never()).register(any());
        }

        @Test
        void register_withTooLongFullName_returns400() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody("pol", "pol@test.com", "secret123", "a".repeat(101))))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.fullName").exists());
        }

        // BCrypt only uses the first 72 bytes; "ñ" takes 2 bytes in UTF-8
        @Test
        void register_withPasswordOf72Bytes_returns202() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody("pol", "pol@test.com", "ñ".repeat(36), "Pol")))
                        .andExpect(status().isAccepted());
        }

        @Test
        void register_withPasswordOver72Bytes_returns400() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody("pol", "pol@test.com", "ñ".repeat(37), "Pol")))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.password").value("Password is too long"));

                verify(emailVerificationService, never()).register(any());
        }

        @Test
        void register_normalizesEmailToLowercase() throws Exception {
                mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody("pol", " Pol@Test.COM ", "secret123", "Pol")))
                        .andExpect(status().isAccepted());

                verify(emailVerificationService).register(argThat(request -> request.email().equals("pol@test.com")));
        }

        @Test
        void login_normalizesEmailToLowercase() throws Exception {
                when(userService.logInUser(any())).thenReturn(new AuthResponseDto(ACCESS_TOKEN, REFRESH_TOKEN, 900L,
                        new UserResponseDto(UUID.randomUUID(), USERNAME, EMAIL, FULLNAME, null)));

                mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"email":" Pol@Test.COM ","password":"secret123"}
                        """))
                        .andExpect(status().isOk());

                verify(userService).logInUser(argThat(request -> request.email().equals("pol@test.com")));
        }

        private static String registerBody(String username, String email, String password, String fullName) {
                return """
                        {"username":"%s","email":"%s","password":"%s","fullName":"%s"}
                        """.formatted(username, email, password, fullName);
        }

        /*------------------------------------------------------------------------------------------------*/

        // Verify Email Tests

        @Test
        void verifyEmail_withoutAccessToken_returns201WithTokens() throws Exception {
                when(emailVerificationService.verify(new VerifyEmailRequestDto("mail-token", "secret123")))
                        .thenReturn(new AuthResponseDto(ACCESS_TOKEN, REFRESH_TOKEN, 900L,
                                new UserResponseDto(UUID.randomUUID(), USERNAME, EMAIL, FULLNAME, null)));

                mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VERIFY_BODY))
                        .andExpect(status().isCreated())
                        .andExpect(jsonPath("$.accessToken").value(ACCESS_TOKEN))
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refresh_token=refresh")));
        }

        @Test
        void verifyEmail_fromAMobileClient_returnsTheRefreshTokenInTheBody() throws Exception {
                when(emailVerificationService.verify(new VerifyEmailRequestDto("mail-token", "secret123")))
                        .thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/verify-email")
                        .header("X-Client-Type", "mobile")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VERIFY_BODY))
                        .andExpect(status().isCreated())
                        .andExpect(jsonPath("$.refreshToken").value(REFRESH_TOKEN))
                        .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        @Test
        void verifyEmail_withEmptyBody_returns400WithFieldErrors() throws Exception {
                mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.token").exists())
                        .andExpect(jsonPath("$.fieldErrors.password").exists());

                verify(emailVerificationService, never()).verify(any());
        }

        @Test
        void verifyEmail_withUnknownToken_returns400() throws Exception {
                when(emailVerificationService.verify(any()))
                        .thenThrow(new InvalidVerificationTokenException("Invalid or expired verification token"));

                mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VERIFY_BODY))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.message").value("Invalid or expired verification token"));
        }

        @Test
        void verifyEmail_withWrongPassword_returns401() throws Exception {
                when(emailVerificationService.verify(any())).thenThrow(new InvalidCredentialsException());

                mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VERIFY_BODY))
                        .andExpect(status().isUnauthorized());
        }

        /*------------------------------------------------------------------------------------------------*/

        // Password Reset Tests

        @Test
        void forgotPassword_withoutAccessToken_returns202AndNormalizesEmail() throws Exception {
                mockMvc.perform(post("/api/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":" Pol@Test.com "}
                                """))
                        .andExpect(status().isAccepted())
                        .andExpect(content().string(""));

                verify(passwordResetService).forgotPassword(new ForgotPasswordRequestDto(EMAIL));
        }

        @Test
        void forgotPassword_withInvalidEmail_returns400() throws Exception {
                mockMvc.perform(post("/api/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"not-an-email"}
                                """))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.email").exists());

                verify(passwordResetService, never()).forgotPassword(any());
        }

        @Test
        void resetPassword_withoutAccessToken_returns204() throws Exception {
                mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetBody("new-secret")))
                        .andExpect(status().isNoContent());

                verify(passwordResetService).resetPassword(new ResetPasswordRequestDto("mail-token", "new-secret"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"12345", "ññññññññññññññññññññññññññññññññññññña"})
        void resetPassword_withInvalidPassword_returns400(String password) throws Exception {
                mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetBody(password)))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.newPassword").exists());

                verify(passwordResetService, never()).resetPassword(any());
        }

        @Test
        void resetPassword_withInvalidToken_returns400() throws Exception {
                doThrow(new InvalidVerificationTokenException("Invalid or expired password reset token"))
                        .when(passwordResetService).resetPassword(any());

                mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetBody("new-secret")))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.message").value("Invalid or expired password reset token"));
        }

        private static String resetBody(String password) {
                return """
                        {"token":"mail-token","newPassword":"%s"}
                        """.formatted(password);
        }

        /*------------------------------------------------------------------------------------------------*/

        // Refresh Token Tests

        @Test 
        void refreshToken_withValidBody_returns200() throws Exception {
                var response = new AuthResponseDto(ACCESS_TOKEN, REFRESH_TOKEN, 900L, 
                        new UserResponseDto(UUID.randomUUID(), USERNAME, EMAIL, FULLNAME, null));
                when(userService.refreshToken(any())).thenReturn(response);

                mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"refreshToken":"refresh"}
                        """))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.accessToken").value("access"))
                        .andExpect(jsonPath("$.refreshToken").value("refresh"));
        }

        @Test
        void refreshToken_withTheCookie_answersOnlyWithANewCookie() throws Exception {
                when(userService.refreshToken(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/refresh")
                        .cookie(new Cookie("refresh_token", "old-token")))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.accessToken").value(ACCESS_TOKEN))
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refresh_token=refresh")));

                verify(userService).refreshToken(argThat(request -> request.refreshToken().equals("old-token")));
        }

        // A token that arrives in a cookie must never come back readable, whatever the client claims
        @Test
        void refreshToken_withTheCookieAndAMobileHeader_stillKeepsTheTokenOutOfTheBody() throws Exception {
                when(userService.refreshToken(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/refresh")
                        .header("X-Client-Type", "mobile")
                        .cookie(new Cookie("refresh_token", "old-token")))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().exists(HttpHeaders.SET_COOKIE));
        }

        @Test
        void refreshToken_withTheBody_doesNotSetACookie() throws Exception {
                when(userService.refreshToken(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"refreshToken":"old-token"}
                        """))
                        .andExpect(status().isOk())
                        .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        @Test
        void refreshToken_withoutAnyToken_returns401WithoutTouchingTheCookie() throws Exception {
                mockMvc.perform(post("/api/auth/refresh"))
                        .andExpect(status().isUnauthorized())
                        .andExpect(jsonPath("$.message").value("Invalid refresh token"))
                        .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));

                verify(userService, never()).refreshToken(any());
        }

        // A losing concurrent refresh must not erase the cookie the winning tab just received
        @Test
        void refreshToken_withARejectedCookie_returns401WithoutClearingIt() throws Exception {
                when(userService.refreshToken(any()))
                        .thenThrow(new InvalidRefreshTokenException("Invalid refresh token"));

                mockMvc.perform(post("/api/auth/refresh")
                        .cookie(new Cookie("refresh_token", "used-token")))
                        .andExpect(status().isUnauthorized())
                        .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        @Test
        void refreshToken_withAnEmptyBodyAndNoCookie_returns401() throws Exception {
                mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isUnauthorized())
                        .andExpect(jsonPath("$.message").value("Invalid refresh token"));

                verify(userService, never()).refreshToken(any());
        }

        // Some HTTP clients always send a JSON body, even when the token travels in the cookie
        @Test
        void refreshToken_withTheCookieAndAnEmptyBody_usesTheCookie() throws Exception {
                when(userService.refreshToken(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/refresh")
                        .cookie(new Cookie("refresh_token", "old-token"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().exists(HttpHeaders.SET_COOKIE));

                verify(userService).refreshToken(argThat(request -> request.refreshToken().equals("old-token")));
        }

        // The cookie is the one the browser keeps, so it is the one that must rotate
        @Test
        void refreshToken_withTheCookieAndABodyToken_usesTheCookie() throws Exception {
                when(userService.refreshToken(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/refresh")
                        .cookie(new Cookie("refresh_token", "cookie-token"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"refreshToken":"body-token"}
                        """))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refresh_token=refresh")));

                verify(userService).refreshToken(argThat(request -> request.refreshToken().equals("cookie-token")));
        }

        @Test
        void refreshToken_withATokenOver256Characters_returns401() throws Exception {
                mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + "a".repeat(257) + "\"}"))
                        .andExpect(status().isUnauthorized());

                verify(userService, never()).refreshToken(any());
        }

        @Test
        void refreshToken_withInvalidToken_returns401() throws Exception {
                when(userService.refreshToken(any()))
                        .thenThrow(new InvalidRefreshTokenException("Invalid refresh token"));

                mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"refreshToken":"invalid"}
                        """))
                        .andExpect(status().isUnauthorized())
                        .andExpect(jsonPath("$.message").value("Invalid refresh token"));
        }

        /*------------------------------------------------------------------------------------------------*/

        // Logout Tests

        @Test 
        void logoutUser_withValidBody_returns204() throws Exception {
                mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"refreshToken":"refresh"}
                        """))
                        .andExpect(status().isNoContent());
                
                verify(userService).logoutUser(any());
        }

        @Test
        void logoutUser_withTheCookie_endsThatSessionAndClearsTheCookie() throws Exception {
                mockMvc.perform(post("/api/auth/logout")
                        .cookie(new Cookie("refresh_token", "refresh")))
                        .andExpect(status().isNoContent())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refresh_token=;")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Path=/api/auth")));

                verify(userService).logoutUser(argThat(request -> request.refreshToken().equals("refresh")));
        }

        @Test
        void logoutUser_withoutAnyToken_returns204AndStillClearsTheCookie() throws Exception {
                mockMvc.perform(post("/api/auth/logout"))
                        .andExpect(status().isNoContent())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

                verify(userService, never()).logoutUser(any());
        }

        @Test
        void logoutUser_withAnEmptyBody_returns204AndClearsTheCookie() throws Exception {
                mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isNoContent())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

                verify(userService, never()).logoutUser(any());
        }

        // The cookie must go even if closing the session fails, or the browser keeps a token the user dropped
        @Test
        void logoutUser_whenClosingTheSessionFails_stillClearsTheCookie() throws Exception {
                doThrow(new InvalidRefreshTokenException("Invalid refresh token"))
                        .when(userService).logoutUser(any());

                mockMvc.perform(post("/api/auth/logout")
                        .cookie(new Cookie("refresh_token", "refresh")))
                        .andExpect(status().isUnauthorized())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));
        }

        /*------------------------------------------------------------------------------------------------*/

        // Logout-all Tests

        @Test
        void logoutAllSessions_withToken_endsEverySessionOfThatUser() throws Exception {
                UUID userId = UUID.randomUUID();

                mockMvc.perform(post("/api/auth/logout-all")
                        .with(authentication(new UsernamePasswordAuthenticationToken(userId, null, List.of()))))
                        .andExpect(status().isNoContent())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

                verify(userService).logoutAllSessions(userId);
        }

        @Test
        void logoutAllSessions_withoutToken_returns401() throws Exception {
                mockMvc.perform(post("/api/auth/logout-all"))
                        .andExpect(status().isUnauthorized());

                verify(userService, never()).logoutAllSessions(any());
        }

        // Google Tests

        @Test
        void googleLogin_withoutAccessToken_returns200() throws Exception {
                when(userService.googleLogin(any())).thenReturn(new AuthResponseDto(ACCESS_TOKEN, REFRESH_TOKEN, 900L,
                        new UserResponseDto(UUID.randomUUID(), USERNAME, EMAIL, FULLNAME, null)));

                mockMvc.perform(post("/api/auth/google")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"idToken":"id-token"}
                        """))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.accessToken").value(ACCESS_TOKEN))
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().exists(HttpHeaders.SET_COOKIE));
        }

        @Test
        void googleLogin_withBlankIdToken_returns400() throws Exception {
                mockMvc.perform(post("/api/auth/google")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"idToken":" "}
                        """))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.idToken").exists());

                verify(userService, never()).googleLogin(any());
        }

        @Test
        void linkGoogle_withToken_linksThatUser() throws Exception {
                UUID userId = UUID.randomUUID();
                UUID sessionId = UUID.randomUUID();

                mockMvc.perform(post("/api/auth/google/link")
                        .with(authentication(session(userId, sessionId)))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"idToken":"id-token"}
                        """))
                        .andExpect(status().isNoContent());

                verify(accountLinkingService).linkGoogleAccount(userId, sessionId, new LinkGoogleRequestDto("id-token", null));
        }

        @Test
        void linkGoogle_withoutToken_returns401() throws Exception {
                mockMvc.perform(post("/api/auth/google/link")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"idToken":"id-token"}
                        """))
                        .andExpect(status().isUnauthorized());

                verify(accountLinkingService, never()).linkGoogleAccount(any(), any(), any());
        }

        @Test
        void linkGitHub_withAuthenticatedUser_returns204() throws Exception {
                UUID userId = UUID.randomUUID();
                UUID sessionId = UUID.randomUUID();

                mockMvc.perform(post("/api/auth/github/link")
                        .with(authentication(session(userId, sessionId)))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"code":"gh-code"}
                        """))
                        .andExpect(status().isNoContent());

                verify(accountLinkingService).linkGitHubAccount(userId, sessionId, new LinkGitHubRequestDto("gh-code", null));
        }

        @Test
        void linkGitHub_withoutToken_returns401() throws Exception {
                mockMvc.perform(post("/api/auth/github/link")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"code":"gh-code"}
                        """))
                        .andExpect(status().isUnauthorized());

                verify(accountLinkingService, never()).linkGitHubAccount(any(), any(), any());
        }

        @Test
        void githubLogin_fromTheWeb_setsTheRefreshTokenInACookieOnly() throws Exception {
                when(userService.githubLogin(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/github")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"code":"gh-code"}
                        """))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refreshToken").doesNotExist())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refresh_token=refresh")))
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("HttpOnly")));
        }

        @Test
        void githubLogin_fromAMobileClient_returnsTheRefreshTokenInTheBody() throws Exception {
                when(userService.githubLogin(any())).thenReturn(authResponse());

                mockMvc.perform(post("/api/auth/github")
                        .header("X-Client-Type", "mobile")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"code":"gh-code"}
                        """))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refreshToken").value(REFRESH_TOKEN))
                        .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        @Test
        void githubLogin_whenGitHubIsUnavailable_returns502() throws Exception {
                when(userService.githubLogin(any())).thenThrow(new RestClientException("boom"));

                mockMvc.perform(post("/api/auth/github")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"code":"gh-code"}
                        """))
                        .andExpect(status().isBadGateway())
                        .andExpect(jsonPath("$.message").value("External service unavailable"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"google", "github"})
        void unlink_withAuthenticatedUser_returns204(String provider) throws Exception {
                UUID userId = UUID.randomUUID();
                UUID sessionId = UUID.randomUUID();

                mockMvc.perform(post("/api/auth/" + provider + "/unlink")
                        .with(authentication(session(userId, sessionId)))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"password":"secret"}
                        """))
                        .andExpect(status().isNoContent());

                verify(accountLinkingService).unlinkAccount(userId, sessionId,
                        AuthProvider.valueOf(provider.toUpperCase(Locale.ROOT)), "secret");
        }

        @ParameterizedTest
        @ValueSource(strings = {"google", "github"})
        void unlink_withoutToken_returns401(String provider) throws Exception {
                mockMvc.perform(post("/api/auth/" + provider + "/unlink")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isUnauthorized());

                verify(accountLinkingService, never()).unlinkAccount(any(), any(), any(), any());
        }

        @Test
        void unlink_withoutReauthentication_returns403() throws Exception {
                doThrow(new ReauthenticationRequiredException("Password confirmation required"))
                        .when(accountLinkingService).unlinkAccount(any(), any(), any(), any());

                mockMvc.perform(post("/api/auth/github/unlink")
                        .with(authentication(session(UUID.randomUUID(), UUID.randomUUID())))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isForbidden())
                        .andExpect(jsonPath("$.message").value("Password confirmation required"));
        }

        @Test
        void identities_withAuthenticatedUser_returnsTheirLinkedAccounts() throws Exception {
                UUID userId = UUID.randomUUID();
                when(accountLinkingService.getLinkedAccounts(userId))
                        .thenReturn(new LinkedAccountsResponseDto(List.of(AuthProvider.GITHUB), true));

                mockMvc.perform(get("/api/auth/identities")
                        .with(authentication(session(userId, UUID.randomUUID()))))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.providers[0]").value("GITHUB"))
                        .andExpect(jsonPath("$.hasPassword").value(true));
        }

        @Test
        void identities_withoutToken_returns401() throws Exception {
                mockMvc.perform(get("/api/auth/identities"))
                        .andExpect(status().isUnauthorized());

                verify(accountLinkingService, never()).getLinkedAccounts(any());
        }

        @Test
        void linkGitHub_withRejectedCode_returns400() throws Exception {
                doThrow(new ExternalAccountRejectedException())
                        .when(accountLinkingService).linkGitHubAccount(any(), any(), any());

                mockMvc.perform(post("/api/auth/github/link")
                        .with(authentication(session(UUID.randomUUID(), UUID.randomUUID())))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"code":"gh-code"}
                        """))
                        .andExpect(status().isBadRequest());
        }

        private static UsernamePasswordAuthenticationToken session(UUID userId, UUID sessionId) {
                UsernamePasswordAuthenticationToken token =
                        new UsernamePasswordAuthenticationToken(userId, null, List.of());
                token.setDetails(sessionId);
                return token;
        }

        // Change password

        @Test
        void changePassword_usesTheUserAndSessionOfTheToken() throws Exception {
                UUID userId = UUID.randomUUID();
                UUID sessionId = UUID.randomUUID();
                var principal = new UsernamePasswordAuthenticationToken(userId, null, List.of());
                principal.setDetails(sessionId);

                mockMvc.perform(post("/api/auth/change-password")
                        .with(authentication(principal))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(changeBody("new-secret")))
                        .andExpect(status().isNoContent());

                verify(passwordChangeService).changePassword(userId, sessionId,
                        new ChangePasswordRequestDto("secret123", "new-secret"));
        }

        @Test
        void changePassword_withoutAccessToken_returns401() throws Exception {
                mockMvc.perform(post("/api/auth/change-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(changeBody("new-secret")))
                        .andExpect(status().isUnauthorized());

                verify(passwordChangeService, never()).changePassword(any(), any(), any());
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "      ", "short",
                "a-password-that-is-longer-than-the-seventy-two-bytes-bcrypt-can-hash-0123456789"})
        void changePassword_withInvalidNewPassword_returns400(String password) throws Exception {
                var principal = new UsernamePasswordAuthenticationToken(UUID.randomUUID(), null, List.of());
                principal.setDetails(UUID.randomUUID());

                mockMvc.perform(post("/api/auth/change-password")
                        .with(authentication(principal))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(changeBody(password)))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.newPassword").exists());

                verify(passwordChangeService, never()).changePassword(any(), any(), any());
        }

        // Accounts created with Google or GitHub have no current password to send
        @Test
        void changePassword_withoutCurrentPassword_reachesTheService() throws Exception {
                var principal = new UsernamePasswordAuthenticationToken(UUID.randomUUID(), null, List.of());
                principal.setDetails(UUID.randomUUID());

                mockMvc.perform(post("/api/auth/change-password")
                        .with(authentication(principal))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                        {"newPassword":"new-secret"}
                        """))
                        .andExpect(status().isNoContent());
        }

        private static String changeBody(String newPassword) {
                return """
                        {"currentPassword":"secret123","newPassword":"%s"}
                        """.formatted(newPassword);
        }

        // Delete account

        @ParameterizedTest
        @ValueSource(strings = {"{\"password\":\"secret123\"}", "{}"})
        void deleteAccount_usesTheUserAndSessionOfTheToken(String body) throws Exception {
                UUID userId = UUID.randomUUID();
                UUID sessionId = UUID.randomUUID();
                var principal = new UsernamePasswordAuthenticationToken(userId, null, List.of());
                principal.setDetails(sessionId);

                mockMvc.perform(post("/api/auth/delete-account")
                        .with(authentication(principal))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                        .andExpect(status().isNoContent())
                        .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

                verify(accountDeletionService).deleteAccount(userId, sessionId,
                        new DeleteAccountRequestDto(body.equals("{}") ? null : "secret123"));
        }

        @Test
        void deleteAccount_withoutAccessToken_returns401() throws Exception {
                mockMvc.perform(post("/api/auth/delete-account")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                        .andExpect(status().isUnauthorized());

                verify(accountDeletionService, never()).deleteAccount(any(), any(), any());
        }

        @Test
        void deleteAccount_withATooLongPassword_returns400() throws Exception {
                var principal = new UsernamePasswordAuthenticationToken(UUID.randomUUID(), null, List.of());
                principal.setDetails(UUID.randomUUID());

                mockMvc.perform(post("/api/auth/delete-account")
                        .with(authentication(principal))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"password\":\"%s\"}".formatted("a".repeat(73))))
                        .andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.fieldErrors.password").exists());

                verify(accountDeletionService, never()).deleteAccount(any(), any(), any());
        }
}
