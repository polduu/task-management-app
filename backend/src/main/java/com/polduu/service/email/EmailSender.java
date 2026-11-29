package com.polduu.service.email;


public interface EmailSender {
    
    void sendVerification(String email, String token);
    void sendAlreadyRegistered(String email);
    void sendPasswordReset(String email, String token);
    void sendPasswordResetConfirmation(String email);

}
