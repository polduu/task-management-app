package com.polduu.dto.auth;

import java.util.List;

public record JwksResponseDto(List<JwkDto> keys) {}
