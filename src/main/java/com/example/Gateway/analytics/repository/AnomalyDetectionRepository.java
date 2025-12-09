package com.example.Gateway.analytics.repository;

import com.example.Gateway.analytics.entity.AnomalyDetectionEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

/**
 * Repository for anomaly detections.
 * 
 * Provides methods for storing and querying detected anomalies.
 * 
 * Requirements: 16.2
 */
@Repository
public interface AnomalyDetectionRepository extends JpaRepository<AnomalyDetectionEntity, Long> {

    /**
     * Find all anomalies for a specific client within a time range.
     */
    List<AnomalyDetectionEntity> findByClientIdAndDetectedAtBetween(
            String clientId, Instant startTime, Instant endTime);

    /**
     * Find recent anomalies for a specific client.
     */
    List<AnomalyDetectionEntity> findByClientIdOrderByDetectedAtDesc(String clientId);

    /**
     * Find all anomalies within a time range.
     */
    List<AnomalyDetectionEntity> findByDetectedAtBetween(Instant startTime, Instant endTime);
}
