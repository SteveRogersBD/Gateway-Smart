package com.example.Gateway.security.service;

import com.example.Gateway.security.model.Decision;
import com.example.Gateway.security.model.DecisionType;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.ThreatScore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * Structured logging utility for security gateway events.
 * Implements log severity mapping based on event types:
 * - INFO for detections
 * - WARN for blocks
 * - ERROR for system failures
 */
@Component
public class SecurityLogger {

    private static final Logger logger = LoggerFactory.getLogger(SecurityLogger.class);

    /**
     * Log a detection event (INFO level)
     */
    public void logDetection(String clientId, List<DetectionResult> detectionResults, ThreatScore threatScore) {
        if (!logger.isInfoEnabled()) {
            return;
        }

        try {
            MDC.put("clientId", clientId);
            MDC.put("threatScore", String.valueOf(threatScore.getCurrentScore()));
            MDC.put("eventType", "DETECTION");

            StringBuilder message = new StringBuilder("Security detection triggered for client: ")
                    .append(clientId)
                    .append(", threat score: ")
                    .append(threatScore.getCurrentScore());

            // Add triggered detectors
            List<DetectionResult> triggered = detectionResults.stream()
                    .filter(DetectionResult::isTriggered)
                    .toList();

            if (!triggered.isEmpty()) {
                message.append(", triggered detectors: ");
                triggered.forEach(result -> {
                    message.append(result.getDetectorName())
                            .append("(")
                            .append(result.getPenaltyScore())
                            .append(") ");
                });
            }

            logger.info(message.toString());
        } finally {
            MDC.remove("clientId");
            MDC.remove("threatScore");
            MDC.remove("eventType");
        }
    }

    /**
     * Log a block decision (WARN level)
     */
    public void logBlock(String clientId, Decision decision, ThreatScore threatScore, String requestPath) {
        if (!logger.isWarnEnabled()) {
            return;
        }

        try {
            MDC.put("clientId", clientId);
            MDC.put("threatScore", String.valueOf(threatScore.getCurrentScore()));
            MDC.put("eventType", "BLOCK");
            MDC.put("requestPath", requestPath);

            logger.warn("Request BLOCKED for client: {}, threat score: {}, reason: {}, path: {}",
                    clientId,
                    threatScore.getCurrentScore(),
                    decision.getReason(),
                    requestPath);
        } finally {
            MDC.remove("clientId");
            MDC.remove("threatScore");
            MDC.remove("eventType");
            MDC.remove("requestPath");
        }
    }

    /**
     * Log a warning decision (INFO level)
     */
    public void logWarn(String clientId, Decision decision, ThreatScore threatScore, String requestPath) {
        if (!logger.isInfoEnabled()) {
            return;
        }

        try {
            MDC.put("clientId", clientId);
            MDC.put("threatScore", String.valueOf(threatScore.getCurrentScore()));
            MDC.put("eventType", "WARN");
            MDC.put("requestPath", requestPath);

            logger.info("Request WARNING for client: {}, threat score: {}, reason: {}, path: {}",
                    clientId,
                    threatScore.getCurrentScore(),
                    decision.getReason(),
                    requestPath);
        } finally {
            MDC.remove("clientId");
            MDC.remove("threatScore");
            MDC.remove("eventType");
            MDC.remove("requestPath");
        }
    }

    /**
     * Log an allow decision (DEBUG level)
     */
    public void logAllow(String clientId, ThreatScore threatScore, String requestPath) {
        if (!logger.isDebugEnabled()) {
            return;
        }

        try {
            MDC.put("clientId", clientId);
            MDC.put("threatScore", String.valueOf(threatScore.getCurrentScore()));
            MDC.put("eventType", "ALLOW");
            MDC.put("requestPath", requestPath);

            logger.debug("Request ALLOWED for client: {}, threat score: {}, path: {}",
                    clientId,
                    threatScore.getCurrentScore(),
                    requestPath);
        } finally {
            MDC.remove("clientId");
            MDC.remove("threatScore");
            MDC.remove("eventType");
            MDC.remove("requestPath");
        }
    }

    /**
     * Log a Redis error (ERROR level)
     */
    public void logRedisError(String operation, String key, String clientId, Exception e) {
        try {
            MDC.put("operation", operation);
            MDC.put("key", key);
            if (clientId != null) {
                MDC.put("clientId", clientId);
            }
            MDC.put("errorType", "REDIS_ERROR");

            logger.error("Redis operation failed - operation: {}, key: {}, clientId: {}. Failing open - request allowed.",
                    operation, key, clientId, e);
        } finally {
            MDC.remove("operation");
            MDC.remove("key");
            MDC.remove("clientId");
            MDC.remove("errorType");
        }
    }

    /**
     * Log a RabbitMQ error (ERROR level)
     */
    public void logRabbitMqError(String eventType, String clientId, Exception e) {
        try {
            MDC.put("eventType", eventType);
            if (clientId != null) {
                MDC.put("clientId", clientId);
            }
            MDC.put("errorType", "RABBITMQ_ERROR");

            logger.error("RabbitMQ publishing failed - eventType: {}, clientId: {}. Event lost.",
                    eventType, clientId, e);
        } finally {
            MDC.remove("eventType");
            MDC.remove("clientId");
            MDC.remove("errorType");
        }
    }

    /**
     * Log a detector error (ERROR level)
     */
    public void logDetectorError(String detectorName, String clientId, Exception e) {
        try {
            MDC.put("detector", detectorName);
            if (clientId != null) {
                MDC.put("clientId", clientId);
            }
            MDC.put("errorType", "DETECTOR_ERROR");

            logger.error("Detector execution failed - detector: {}, clientId: {}. Skipping detector.",
                    detectorName, clientId, e);
        } finally {
            MDC.remove("detector");
            MDC.remove("clientId");
            MDC.remove("errorType");
        }
    }

    /**
     * Log a filter error (ERROR level)
     */
    public void logFilterError(String clientId, String requestPath, Exception e) {
        try {
            if (clientId != null) {
                MDC.put("clientId", clientId);
            }
            MDC.put("requestPath", requestPath);
            MDC.put("errorType", "FILTER_ERROR");

            logger.error("Security filter execution failed - clientId: {}, path: {}. Failing open - request allowed.",
                    clientId, requestPath, e);
        } finally {
            MDC.remove("clientId");
            MDC.remove("requestPath");
            MDC.remove("errorType");
        }
    }

    /**
     * Log blocklist addition (INFO level)
     */
    public void logBlocklistAddition(String clientId, int threatScore, int ttlSeconds, String reason) {
        try {
            MDC.put("clientId", clientId);
            MDC.put("threatScore", String.valueOf(threatScore));
            MDC.put("eventType", "BLOCKLIST_ADD");

            logger.info("Client added to blocklist - clientId: {}, threatScore: {}, ttl: {}s, reason: {}",
                    clientId, threatScore, ttlSeconds, reason);
        } finally {
            MDC.remove("clientId");
            MDC.remove("threatScore");
            MDC.remove("eventType");
        }
    }

    /**
     * Log blocklist removal (INFO level)
     */
    public void logBlocklistRemoval(String clientId, String reason) {
        try {
            MDC.put("clientId", clientId);
            MDC.put("eventType", "BLOCKLIST_REMOVE");

            logger.info("Client removed from blocklist - clientId: {}, reason: {}",
                    clientId, reason);
        } finally {
            MDC.remove("clientId");
            MDC.remove("eventType");
        }
    }

    /**
     * Log configuration validation error (ERROR level)
     */
    public void logConfigurationError(String property, String issue) {
        try {
            MDC.put("property", property);
            MDC.put("errorType", "CONFIGURATION_ERROR");

            logger.error("Configuration validation failed - property: {}, issue: {}",
                    property, issue);
        } finally {
            MDC.remove("property");
            MDC.remove("errorType");
        }
    }

    /**
     * Log anomaly detection (INFO level)
     */
    public void logAnomaly(String clientId, String metric, double expectedValue, double actualValue, double zScore) {
        try {
            MDC.put("clientId", clientId);
            MDC.put("metric", metric);
            MDC.put("eventType", "ANOMALY");

            logger.info("Anomaly detected - clientId: {}, metric: {}, expected: {}, actual: {}, z-score: {}",
                    clientId, metric, expectedValue, actualValue, zScore);
        } finally {
            MDC.remove("clientId");
            MDC.remove("metric");
            MDC.remove("eventType");
        }
    }
}
