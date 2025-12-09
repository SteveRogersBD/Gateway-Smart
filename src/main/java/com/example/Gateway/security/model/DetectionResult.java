package com.example.Gateway.security.model;

import java.util.HashMap;
import java.util.Map;

/**
 * Result of a detector's analysis of a request.
 * Contains the penalty score and metadata about the detection.
 */
public class DetectionResult {
    private final String detectorName;
    private final int penaltyScore;
    private final boolean triggered;
    private final Map<String, Object> metadata;

    public DetectionResult(String detectorName, int penaltyScore, boolean triggered, Map<String, Object> metadata) {
        this.detectorName = detectorName;
        this.penaltyScore = penaltyScore;
        this.triggered = triggered;
        this.metadata = metadata != null ? new HashMap<>(metadata) : new HashMap<>();
    }

    public DetectionResult(String detectorName, int penaltyScore, boolean triggered) {
        this(detectorName, penaltyScore, triggered, new HashMap<>());
    }

    public String getDetectorName() {
        return detectorName;
    }

    public int getPenaltyScore() {
        return penaltyScore;
    }

    public boolean isTriggered() {
        return triggered;
    }

    public Map<String, Object> getMetadata() {
        return metadata;
    }
}
