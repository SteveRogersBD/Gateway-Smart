package com.example.Gateway.analytics.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * JPA entity for client behavior baselines.
 * 
 * Stores statistical baselines for each client to enable anomaly detection.
 * Updated periodically by the BaselineUpdater scheduled job.
 * 
 * Requirements: 5.1, 5.4
 */
@Entity
@Table(name = "client_baselines")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ClientBaselineEntity {

    @Id
    @Column(name = "client_id", nullable = false, length = 255)
    private String clientId;

    @Column(name = "avg_request_rate", nullable = false)
    private Double avgRequestRate;

    @Column(name = "avg_endpoint_diversity", nullable = false)
    private Double avgEndpointDiversity;

    @Column(name = "avg_payload_size", nullable = false)
    private Double avgPayloadSize;

    @Column(name = "avg_error_rate", nullable = false)
    private Double avgErrorRate;

    @Column(name = "last_updated", nullable = false)
    private Instant lastUpdated;
}
