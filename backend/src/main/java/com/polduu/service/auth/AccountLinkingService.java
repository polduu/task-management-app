package com.polduu.service.auth;

import java.util.UUID;
import java.util.function.Supplier;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.polduu.dto.auth.LinkGitHubRequestDto;
import com.polduu.dto.auth.LinkGoogleRequestDto;
import com.polduu.dto.auth.LinkedAccountsResponseDto;
import com.polduu.exception.ConflictException;
import com.polduu.exception.ExternalAccountRejectedException;
import com.polduu.exception.InvalidCredentialsException;
import com.polduu.exception.ResourceNotFoundException;
import com.polduu.model.AuthProvider;
import com.polduu.model.User;
import com.polduu.model.UserIdentity;
import com.polduu.repository.UserIdentityRepository;
import com.polduu.repository.UserRepository;
import com.polduu.service.email.AccountLinkedEvent;
import com.polduu.service.email.AccountUnlinkedEvent;
import com.polduu.service.oauth.GitHubClient;
import com.polduu.service.oauth.GoogleAuthClient;

import lombok.extern.slf4j.Slf4j;

/** Sign-in methods of an existing account: listing, linking and unlinking external providers. */
@Slf4j
@Service
@Transactional
public class AccountLinkingService {


    private final UserRepository userRepository;
    private final UserIdentityRepository userIdentityRepository;
    private final GoogleAuthClient googleAuthClient;
    private final GitHubClient gitHubClient;
    private final TransactionOperations transactions;
    private final ReauthenticationService reauthenticationService;
    private final ApplicationEventPublisher events;

    public AccountLinkingService(UserRepository userRepository, UserIdentityRepository userIdentityRepository,
            GoogleAuthClient googleAuthClient, GitHubClient gitHubClient, TransactionOperations transactions, 
            ReauthenticationService reauthenticationService, ApplicationEventPublisher events) {
        this.userRepository = userRepository;
        this.userIdentityRepository = userIdentityRepository;
        this.googleAuthClient = googleAuthClient;
        this.gitHubClient = gitHubClient;
        this.transactions = transactions;
        this.reauthenticationService = reauthenticationService;
        this.events = events;
    }

    @Transactional(readOnly = true)
    public LinkedAccountsResponseDto getLinkedAccounts(UUID userId) {
        boolean hasPassword = findUser(userId).getPasswordHash() != null;
        return new LinkedAccountsResponseDto(
                userIdentityRepository.findByUserId(userId).stream()
                        .map(UserIdentity::getProvider)
                        .sorted()
                        .toList(),
                hasPassword);
    }

    public void linkGoogleAccount(UUID userId, UUID sessionId, LinkGoogleRequestDto request) {
        reauthenticationService.require(findUser(userId), request.password(), sessionId);

        GoogleIdToken.Payload payload = verifyExternalAccount(() -> googleAuthClient.verify(request.idToken()));
        if (!Boolean.TRUE.equals(payload.getEmailVerified())) {
            log.warn("Google link rejected for user {}: email not verified", userId);
            throw new ExternalAccountRejectedException();
        }
        addIdentity(userId, sessionId, AuthProvider.GOOGLE, payload.getSubject());
    }

    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void linkGitHubAccount(UUID userId, UUID sessionId, LinkGitHubRequestDto request) {
        reauthenticationService.require(findUser(userId), request.password(), sessionId);

        String providerId = verifyExternalAccount(
                () -> gitHubClient.fetchProfile(gitHubClient.exchangeCode(request.code())).id());
        transactions.executeWithoutResult(status -> addIdentity(userId, sessionId, AuthProvider.GITHUB, providerId));
    }

    // The clients report a rejected token as invalid credentials, which would read as an expired session here
    private static <T> T verifyExternalAccount(Supplier<T> verification) {
        try {
            return verification.get();
        } catch (InvalidCredentialsException e) {
            throw new ExternalAccountRejectedException();
        }
    }

    // Never leaves the account without a way to sign in
    public void unlinkAccount(UUID userId, UUID sessionId, AuthProvider provider, String password) {
        User user = userRepository.findByIdForUpdate(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        reauthenticationService.require(user, password, sessionId);

        UserIdentity identity = userIdentityRepository.findByUserIdAndProvider(userId, provider)
                .orElseThrow(() -> new ResourceNotFoundException("Account not linked"));
        if (user.getPasswordHash() == null && userIdentityRepository.countByUserId(userId) <= 1) {
            throw new ConflictException("Cannot unlink the only sign-in method");
        }
        userIdentityRepository.delete(identity);
        events.publishEvent(new AccountUnlinkedEvent(user.getEmail(), provider));
        log.info("{} account unlinked from user {}", provider, userId);
    }

    private void addIdentity(UUID userId, UUID sessionId, AuthProvider provider, String providerId) {
        User user = userRepository.findByIdForUpdate(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        reauthenticationService.requireActiveSession(sessionId);
        boolean linkedElsewhere = userIdentityRepository.findByProviderAndProviderId(provider, providerId)
                .filter(other -> !other.getUser().getId().equals(userId))
                .isPresent();
        if (linkedElsewhere) {
            log.warn("{} link rejected for user {}: account linked to another user", provider, userId);
            throw new ConflictException("External account already linked");
        }
        if (userIdentityRepository.existsByUserIdAndProvider(userId, provider)) {
            log.warn("{} link rejected for user {}: already linked", provider, userId);
            throw new ConflictException("External account already linked");
        }
        userIdentityRepository.save(UserIdentity.of(user, provider, providerId));
        events.publishEvent(new AccountLinkedEvent(user.getEmail(), provider));
        log.info("{} account linked to user {}", provider, userId);
    }

    private User findUser(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }
}
