package com.polduu;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;
import org.testcontainers.postgresql.PostgreSQLContainer;

import com.polduu.security.TestKeys;

/**
 * Postgres and a signing key for @SpringBootTest classes. Importing it in every class lets them share
 * one cached Spring context and one container.
 */
@TestConfiguration(proxyBeanMethods = false)
public class TestcontainersConfiguration {

    @Bean
    DynamicPropertyRegistrar jwtProperties() {
        String privateKey = TestKeys.writePrivateKey(TestKeys.generate(2048)).toString();
        return registry -> registry.add("jwt.private-key", () -> privateKey);
    }

    @Bean
    @ServiceConnection
    PostgreSQLContainer postgres() {
        return new PostgreSQLContainer("postgres:16");
    }
}
