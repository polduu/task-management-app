package com.polduu.controller;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.polduu.config.AppConfig;
import com.polduu.dto.auth.JwkDto;
import com.polduu.dto.auth.JwksResponseDto;
import com.polduu.security.JwtService;
import com.polduu.security.RateLimiter;
import com.polduu.security.SecurityConfig;
import com.polduu.service.auth.RefreshTokenService;

@WebMvcTest(JwksController.class)
@Import({SecurityConfig.class, AppConfig.class, RateLimiter.class})
class JwksControllerTest {

    @Autowired MockMvc mockMvc;

    @MockitoBean JwtService jwtService;
    @MockitoBean RefreshTokenService refreshTokenService;

    @Test
    void getPublicKeys_isPublicAndExposesNoPrivateParts() throws Exception {
        when(jwtService.publicKeys()).thenReturn(
                new JwksResponseDto(List.of(new JwkDto("RSA", "sig", "RS256", "key-id", "modulus", "AQAB"))));

        mockMvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kid").value("key-id"))
                .andExpect(jsonPath("$.keys[0].d").doesNotExist());
    }
}
