package com.polduu.dto.auth;

public record JwkDto(String kty, String use, String alg, String kid, String n, String e) {}
