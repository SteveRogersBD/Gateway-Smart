package com.example.Gateway.analytics.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * JPA entity for security events.
 * 
 * Stores all security event metadata in a structured schema with appropriate indexes
 * for efficient querying by client, timestamp, and event type.
 * 
 * Requirements: 15.3
 */
@Entity
@Table(name = "security_events", indexes = {
    @Index(name = "idx_client_timestamp", columnList = "client_id, timestamp"),
    @Index(name = "idx_event_type", columnList = "event_type"),
    @Index(name = "idx_timestamp", columnList = "timestamp")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SecurityEventEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "event_id", unique = true, nullable = false, length = 36)
    private String eventId;

    @Column(name = "event_type", nullable = false, length = 20)
    private String eventType;

    @Column(name = "client_id", nullable = false, length = 255)
    private String clientId;

    @Column(name = "timestamp", nullable = false)
    private Instant timestamp;

    @Column(name = "threat_score", nullable = false)
    private Integer threatScore;

    @Column(name = "request_method", length = 10)
    private String requestMethod;

    @Column(name = "request_path", length = 500)
    private String requestPath;

    @Column(name = "request_ip", length = 45)
    private String requestIp;

    @Column(name = "user_agent", length = 500)
    private String userAgent;

    @Column(name = "detector_results", columnDefinition = "TEXT")
    private String detectorResults; // JSON string

    @Column(name = "decision", length = 20)
    private String decision;
}
