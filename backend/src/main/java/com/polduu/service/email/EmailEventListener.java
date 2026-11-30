package com.polduu.service.email;

import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;

@Component 
public class EmailEventListener {
    
    private final EmailSender emailSender;

    public EmailEventListener(EmailSender emailSender) {
        this.emailSender = emailSender;
    }

    @Async 
    @TransactionalEventListener 
    public void onVerificationRequestedEvent(VerificationRequestedEvent event) {
        emailSender.sendVerification(event.email(), event.token());
    }

    @Async
    @TransactionalEventListener
    public void onAlreadyRegisteredEvent(AlreadyRegisteredEvent event) {
        emailSender.sendAlreadyRegistered(event.email());
    }

    @Async
    @TransactionalEventListener
    public void onPasswordResetRequestedEvent(PasswordResetRequestedEvent event) {
        emailSender.sendPasswordReset(event.email(), event.token());    
    }

    @Async
    @TransactionalEventListener
    public void onPasswordChangedEvent(PasswordChangedEvent event) {
        emailSender.sendPasswordChanged(event.email());  
    }

    @Async
    @TransactionalEventListener
    public void onAccountLinkedEvent(AccountLinkedEvent event) {
        emailSender.sendAccountLinked(event.email(), event.provider());
    }

    @Async
    @TransactionalEventListener
    public void onAccountUnlinkedEvent(AccountUnlinkedEvent event) {
        emailSender.sendAccountUnlinked(event.email(), event.provider());
    }

    @Async
    @TransactionalEventListener
    public void onAccountDeletedEvent(AccountDeletedEvent event) {
        emailSender.sendAccountDeleted(event.email());
    }
}
