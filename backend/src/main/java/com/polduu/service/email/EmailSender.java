package com.polduu.service.email;

import com.polduu.model.AuthProvider;

public interface EmailSender {
    
    void sendVerification(String email, String token);
    void sendAlreadyRegistered(String email);
    void sendPasswordReset(String email, String token);
    void sendPasswordChanged(String email);
    void sendAccountLinked(String email, AuthProvider provider);
    void sendAccountUnlinked(String email, AuthProvider provider);
    void sendAccountDeleted(String email);
}
