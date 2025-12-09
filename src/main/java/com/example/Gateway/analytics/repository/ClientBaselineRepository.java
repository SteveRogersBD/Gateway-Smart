package com.example.Gateway.analytics.repository;

import com.example.Gateway.analytics.entity.ClientBaselineEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

/**
 * Repository for client baselines.
 * 
 * Provides methods for storing and retrieving client behavior baselines.
 * 
 * Requirements: 5.1, 5.4
 */
@Repository
public interface ClientBaselineRepository extends JpaRepository<ClientBaselineEntity, String> {

    /**
     * Find baseline for a specific client.
     */
    Optional<ClientBaselineEntity> findByClientId(String clientId);

    /**
     * Check if baseline exists for a client.
     */
    boolean existsByClientId(String clientId);
}
