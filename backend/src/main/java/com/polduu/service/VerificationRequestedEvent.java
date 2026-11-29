package com.polduu.service;

public record VerificationRequestedEvent(String email, String token) {}
