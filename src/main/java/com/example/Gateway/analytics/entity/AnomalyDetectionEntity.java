package com.example.Gateway.analytics.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * JPA entity for anomaly detections.
 * 
 * Stores detected anomalies with statistical details for analysis and alerting.
 * 
 * Requirements: 16.2
 */
@Entity
@Table(name = "anomaly_detections", indexes = {
    @Index(name = "idx_client_detected", columnList = "client_id, detected_at")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AnomalyDetectionEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "client_id", nullable = false, length = 255)
    private String clientId;

    @Column(name = "detected_at", nullable = false)
    private Instant detectedAt;

    @Column(name = "metric_name", nullable = false, length = 50)
    private String metricName;

    @Column(name = "expected_value", nullable = false)
    private Double expectedValue;

    @Column(name = "actual_value", nullable = false)
    private Double actualValue;

    @Column(name = "z_score", nullable = false)
    private Double zScore;
}
