package com.polduu.model;

import java.time.Instant;
import java.util.UUID;

import org.hibernate.annotations.UuidGenerator;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;


@Entity
@Table (name = "pending_registrations")
@NoArgsConstructor 
@Getter 
@Setter 
public class PendingRegistration {
    
    @Id 
    @GeneratedValue 
    @UuidGenerator 
    @Column (name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column (name = "email", nullable = false, length = 255)
    private String email;

    @NotNull 
    @Column (name = "full_name", nullable = false, length = 100)
    private String fullName;

    @NotNull 
    @Column (name = "password_hash", nullable = false, length = 60)
    private String passwordHash;

    @NotNull 
    @Column (name = "username", nullable = false, length = 50)
    private String username;

    @NotNull
    @Column (name = "token_hash", nullable = false, length = 64)
    private String tokenHash;

    @NotNull
    @Column (name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @NotNull 
    @Column (name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;
}
