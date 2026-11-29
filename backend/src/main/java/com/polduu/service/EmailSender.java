package com.polduu.service;


public interface EmailSender {
    
    void sendVerification(String email, String token);
    void sendAlreadyRegistered(String email);

}
