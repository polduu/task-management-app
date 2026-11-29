package com.polduu.dto.auth;

import com.polduu.validation.MaxUtf8Bytes;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ResetPasswordRequestDto(
    @NotBlank @Size(max = 100) String token,
    @NotBlank @Size(min = 6) @MaxUtf8Bytes(value = 72, message = "Password is too long") String newPassword) {}