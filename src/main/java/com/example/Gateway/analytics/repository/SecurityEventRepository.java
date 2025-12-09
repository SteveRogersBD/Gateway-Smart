package com.example.Gateway.analytics.repository;

import com.example.Gateway.analytics.entity.SecurityEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

/**
 * Repository for security events.
 * 
 * Provides methods for querying events by client, time range, and event type.
 * 
 * Requirements: 15.2, 15.3
 */
@Repository
public interface SecurityEventRepository extends JpaRepository<SecurityEventEntity, Long> {

    /**
     * Find all events for a specific client within a time range.
     * Used for anomaly detection and baseline calculation.
     */
    List<SecurityEventEntity> findByClientIdAndTimestampBetween(
            String clientId, Instant startTime, Instant endTime);

    /**
     * Find all events of a specific type within a time range.
     */
    List<SecurityEventEntity> findByEventTypeAndTimestampBetween(
            String eventType, Instant startTime, Instant endTime);

    /**
     * Count events for a specific client within a time range.
     */
    long countByClientIdAndTimestampBetween(
            String clientId, Instant startTime, Instant endTime);

    /**
     * Find events by event ID (for deduplication).
     */
    boolean existsByEventId(String eventId);

    /**
     * Get distinct client IDs that have events in the time range.
     * Used for batch processing of anomaly detection.
     */
    @Query("SELECT DISTINCT e.clientId FROM SecurityEventEntity e WHERE e.timestamp BETWEEN :startTime AND :endTime")
    List<String> findDistinctClientIdsByTimestampBetween(
            @Param("startTime") Instant startTime, 
            @Param("endTime") Instant endTime);
}
