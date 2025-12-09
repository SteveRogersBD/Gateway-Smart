package com.example.Gateway.security.service;

import com.example.Gateway.security.model.BlocklistEntry;

import java.util.List;

/**
 * Service for managing the blocklist of clients with high threat scores.
 * Uses Redis sorted set for storage with automatic expiration based on TTL.
 */
public interface BlocklistService {
    
    /**
     * Check if a client is currently blocked.
     * @param clientId Client identifier
     * @return true if client is in blocklist and not expired, false otherwise
     */
    boolean isBlocked(String clientId);
    
    /**
     * Add a client to the blocklist with a specific TTL.
     * @param clientId Client identifier
     * @param ttlSeconds Time to live in seconds
     * @param reason Reason for blocking (e.g., "high threat score", "honeypot access")
     * @return true if client was added to blocklist, false if operation failed
     */
    boolean blockWithTtl(String clientId, int ttlSeconds, String reason);
    
    /**
     * Add a client to the blocklist with TTL calculated from threat score.
     * @param clientId Client identifier
     * @param threatScore Threat score (0-100)
     * @param reason Reason for blocking
     * @return true if client was added to blocklist, false if operation failed
     */
    boolean blockWithScore(String clientId, int threatScore, String reason);
    
    /**
     * Remove a client from the blocklist.
     * @param clientId Client identifier
     * @return true if client was removed, false if client wasn't in blocklist or operation failed
     */
    boolean unblock(String clientId);
    
    /**
     * Get blocklist entry details for a client.
     * @param clientId Client identifier
     * @return BlocklistEntry if client is blocked, null if not blocked or operation failed
     */
    BlocklistEntry getEntry(String clientId);
    
    /**
     * Remove expired entries from the blocklist.
     * This is called periodically by a scheduled job.
     * @return Number of entries removed
     */
    long cleanupExpiredEntries();
    
    /**
     * Get all current blocklist entries (non-expired).
     * @return List of all active blocklist entries
     */
    List<BlocklistEntry> getAllEntries();
    
    /**
     * Clear all entries from the blocklist.
     * @return Number of entries removed
     */
    long clearAll();
}
