package com.example.Gateway.analytics.service;

import com.example.Gateway.analytics.entity.AnomalyDetectionEntity;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Service for sending notifications about detected anomalies.
 * 
 * Supports configurable notification mechanisms including logs, alerts, and webhooks.
 * This is a basic implementation that logs anomalies. Can be extended to support
 * email, Slack, PagerDuty, or other notification channels.
 * 
 * Requirements: 16.4
 */
@Service
@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
    name = "analytics.consumer.enabled",
    havingValue = "true",
    matchIfMissing = false
)
@Slf4j
public class NotificationService {

    /**
     * Notify about a detected anomaly.
     * 
     * Current implementation logs the anomaly at WARN level.
     * Future enhancements can add email, webhook, or alert system integration.
     * 
     * Requirements: 16.4
     */
    public void notifyAnomaly(AnomalyDetectionEntity anomaly) {
        log.warn("ANOMALY DETECTED - Client: {}, Metric: {}, Expected: {}, Actual: {}, Z-Score: {}",
                anomaly.getClientId(),
                anomaly.getMetricName(),
                String.format("%.2f", anomaly.getExpectedValue()),
                String.format("%.2f", anomaly.getActualValue()),
                String.format("%.2f", anomaly.getZScore()));
        
        // Future: Add webhook notification
        // Future: Add email notification
        // Future: Add Slack notification
        // Future: Add PagerDuty alert
    }
}
