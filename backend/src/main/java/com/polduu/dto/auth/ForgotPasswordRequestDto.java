package com.polduu.dto.auth;

import java.util.Locale;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

public record ForgotPasswordRequestDto(@NotBlank @Email String email) {
    public ForgotPasswordRequestDto {
        email = email == null ? null : email.trim().toLowerCase(Locale.ROOT);
    }
}