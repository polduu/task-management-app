package com.polduu.repository;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import java.util.Optional;
import com.polduu.model.PasswordResetToken;

@Repository 
public interface PasswordResetTokenRepository extends JpaRepository<PasswordResetToken, UUID> {
    
    @Modifying (flushAutomatically = true)
    @Query ("DELETE FROM PasswordResetToken p WHERE p.expiresAt < :now")
    void deleteByExpiresAtBefore(Instant now);

    @Modifying (flushAutomatically = true)
    @Query ("DELETE FROM PasswordResetToken p WHERE p.user.id = :userId")
    void deleteByUserId(UUID userId);

    Optional<PasswordResetToken> findByTokenHash(String tokenHash);

    @Modifying (flushAutomatically = true)
    @Query ("DELETE FROM PasswordResetToken p WHERE p.id = :id")
    int consume(UUID id);


}
