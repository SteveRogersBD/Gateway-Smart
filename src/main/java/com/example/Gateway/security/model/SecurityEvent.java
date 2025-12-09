package com.example.Gateway.security.model;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Security event to be published to RabbitMQ for analytics.
 * Contains all metadata about the security-relevant activity.
 */
public class SecurityEvent {
    private final String eventId;
    private final String eventType;
    private final String clientId;
    private final Instant timestamp;
    private final int threatScore;
    private final String requestMethod;
    private final String requestPath;
    private final String requestIp;
    private final String userAgent;
    private final Map<String, Object> detectorResults;
    private final String decision;

    public SecurityEvent(String eventId, String eventType, String clientId, Instant timestamp,
                        int threatScore, String requestMethod, String requestPath, 
                        String requestIp, String userAgent, Map<String, Object> detectorResults,
                        String decision) {
        this.eventId = eventId;
        this.eventType = eventType;
        this.clientId = clientId;
        this.timestamp = timestamp;
        this.threatScore = threatScore;
        this.requestMethod = requestMethod;
        this.requestPath = requestPath;
        this.requestIp = requestIp;
        this.userAgent = userAgent;
        this.detectorResults = detectorResults != null ? new HashMap<>(detectorResults) : new HashMap<>();
        this.decision = decision;
    }

    public String getEventId() {
        return eventId;
    }

    public String getEventType() {
        return eventType;
    }

    public String getClientId() {
        return clientId;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public int getThreatScore() {
        return threatScore;
    }

    public String getRequestMethod() {
        return requestMethod;
    }

    public String getRequestPath() {
        return requestPath;
    }

    public String getRequestIp() {
        return requestIp;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public Map<String, Object> getDetectorResults() {
        return detectorResults;
    }

    public String getDecision() {
        return decision;
    }
}
