package com.polduu.dto.auth;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.polduu.dto.user.UserResponseDto;

public record AuthResponseDto(
    String accessToken,
    @JsonInclude(JsonInclude.Include.NON_NULL) String refreshToken,
    Long expiresIn,     // Ex: 900 (segons)
    UserResponseDto user
) {}