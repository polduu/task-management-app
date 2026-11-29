package com.polduu.repository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import org.springframework.data.jpa.repository.Modifying;

import com.polduu.model.PendingRegistration;

@Repository 
public interface PendingRegistrationRepository extends JpaRepository<PendingRegistration, UUID> {
    
    @Modifying(flushAutomatically = true)
    @Query ("DELETE FROM PendingRegistration p WHERE p.expiresAt < :now")
    public void deleteByExpiresAtBefore(Instant now);

    @Modifying(flushAutomatically = true)
    @Query("DELETE FROM PendingRegistration p WHERE p.email = :email")
    public void deleteByEmail(String email);

    Optional<PendingRegistration> findByTokenHash(String tokenHash);
}
