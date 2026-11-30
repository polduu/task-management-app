package com.polduu.dto.auth;

import com.polduu.validation.MaxUtf8Bytes;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ChangePasswordRequestDto(
    @MaxUtf8Bytes(value = 72, message = "Current password is too long")  String currentPassword, 
    @NotBlank @Size(min = 6) @MaxUtf8Bytes(value = 72, message = "New password is too long")  String newPassword) {
    
}
