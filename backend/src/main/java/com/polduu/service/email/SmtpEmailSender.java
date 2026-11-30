package com.polduu.service.email;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

import com.polduu.model.AuthProvider;

@Service 
public class SmtpEmailSender implements EmailSender {
    
    private final JavaMailSender javaMailSender;
    private final String mailFrom;
    private final String frontendUrl;

    public SmtpEmailSender(JavaMailSender javaMailSender, 
                            @Value ("${app.mail.from}")String mailFrom, 
                            @Value ("${app.frontend.url}")String frontendUrl) {
        this.javaMailSender = javaMailSender;
        this.mailFrom = mailFrom;
        this.frontendUrl = frontendUrl;
    }

    @Override 
    public void sendVerification(String email, String token) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("Verify your email address");
        message.setText("Please verify your email address by clicking the following link: " + frontendUrl + "/#token=" + token 
        + "\n\nThe link expires in 24 hours. If you did not sign up, ignore this email.");
        javaMailSender.send(message);
    }

    @Override
    public void sendAlreadyRegistered(String email) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("You are already registered");
        message.setText("Someone tried to register (hopefully you) with your email address, but it is already registered. If this was you, please log in. If not, ignore this email.");
        javaMailSender.send(message);
    }

    @Override
    public void sendPasswordReset(String email, String token) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("Password Reset Request");
        message.setText("You requested a password reset. Please click the following link to reset your password: " + frontendUrl + "/#reset-password?token=" + token 
        + "\n\nThe link expires in 1 hour. If you did not request a password reset, ignore this email.");
        javaMailSender.send(message);
    }

    @Override 
    public void sendPasswordChanged(String email) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("Your password has been changed");
        message.setText("The password for your account has been changed. If you did not perform this action, reset it now with the forgot password option and check your linked accounts.");
        javaMailSender.send(message);
    }

    @Override
    public void sendAccountLinked(String email, AuthProvider provider) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("A sign-in method has been linked to your account");
        message.setText("Your account has been successfully linked with " + provider + ". If you did not perform this action, reset your password immediately and check your linked accounts.");
        javaMailSender.send(message);
    }

    @Override
    public void sendAccountUnlinked(String email, AuthProvider provider) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("A sign-in method has been unlinked from your account");
        message.setText("Your account has been successfully unlinked from " + provider + ". If you did not perform this action, reset your password immediately and check your linked accounts.");
        javaMailSender.send(message);
    }

    @Override
    public void sendAccountDeleted(String email) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("Your account has been deleted");
        message.setText("Your account and its data have been permanently deleted. If you did not perform this action, someone had access to your account.");
        javaMailSender.send(message);
    }

    

}