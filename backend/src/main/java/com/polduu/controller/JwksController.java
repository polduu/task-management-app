package com.polduu.controller;

import java.time.Duration;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.polduu.dto.auth.JwksResponseDto;
import com.polduu.security.JwtService;

import io.swagger.v3.oas.annotations.security.SecurityRequirements;

@RestController
public class JwksController {

    private final JwtService jwtService;

    public JwksController(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @SecurityRequirements
    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<JwksResponseDto> getPublicKeys() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
                .body(jwtService.publicKeys());
    }
}
