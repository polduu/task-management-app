package com.polduu.dto.auth;

import com.polduu.validation.MaxUtf8Bytes;

public record DeleteAccountRequestDto(@MaxUtf8Bytes (value=72, message = "Password is too long")String password) {}
