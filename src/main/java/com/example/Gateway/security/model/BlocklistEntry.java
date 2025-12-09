package com.example.Gateway.security.model;

import java.time.Instant;

/**
 * Represents an entry in the blocklist.
 * Contains client information, threat score, reason for blocking, and timestamps.
 */
public class BlocklistEntry {
    private final String clientId;
    private final int threatScore;
    private final String reason;
    private final Instant blockedAt;
    private final Instant expiresAt;

    public BlocklistEntry(String clientId, int threatScore, String reason, 
                         Instant blockedAt, Instant expiresAt) {
        this.clientId = clientId;
        this.threatScore = threatScore;
        this.reason = reason;
        this.blockedAt = blockedAt;
        this.expiresAt = expiresAt;
    }

    public String getClientId() {
        return clientId;
    }

    public int getThreatScore() {
        return threatScore;
    }

    public String getReason() {
        return reason;
    }

    public Instant getBlockedAt() {
        return blockedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }
}
