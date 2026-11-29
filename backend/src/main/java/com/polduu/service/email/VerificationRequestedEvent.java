package com.polduu.service.email;

public record VerificationRequestedEvent(String email, String token) {}
