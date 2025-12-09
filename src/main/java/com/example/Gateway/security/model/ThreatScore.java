package com.example.Gateway.security.model;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Represents the calculated threat score for a client.
 * Includes current and previous scores, detector contributions, and timestamps.
 */
public class ThreatScore {
    private final String clientId;
    private final int currentScore;
    private final int previousScore;
    private final Map<String, Integer> detectorContributions;
    private final Instant calculatedAt;
    private final Instant expiresAt;

    public ThreatScore(String clientId, int currentScore, int previousScore, 
                       Map<String, Integer> detectorContributions, 
                       Instant calculatedAt, Instant expiresAt) {
        this.clientId = clientId;
        this.currentScore = currentScore;
        this.previousScore = previousScore;
        this.detectorContributions = detectorContributions != null ? new HashMap<>(detectorContributions) : new HashMap<>();
        this.calculatedAt = calculatedAt;
        this.expiresAt = expiresAt;
    }

    public ThreatScore(String clientId, int currentScore, Map<String, Integer> detectorContributions, 
                       Instant calculatedAt, Instant expiresAt) {
        this(clientId, currentScore, 0, detectorContributions, calculatedAt, expiresAt);
    }

    public String getClientId() {
        return clientId;
    }

    public int getCurrentScore() {
        return currentScore;
    }

    public int getPreviousScore() {
        return previousScore;
    }

    public Map<String, Integer> getDetectorContributions() {
        return detectorContributions;
    }

    public Instant getCalculatedAt() {
        return calculatedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}
