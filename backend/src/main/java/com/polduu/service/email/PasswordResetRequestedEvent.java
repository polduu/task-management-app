package com.polduu.service.email;

public record PasswordResetRequestedEvent(String email, String token) {}
