package com.example.Gateway.security.service;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.BlocklistEntry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Implementation of BlocklistService using Redis sorted set.
 * 
 * Redis Structure:
 * - Key: "blocklist"
 * - Type: Sorted Set
 * - Score: expiration timestamp (Unix epoch seconds)
 * - Member: "{clientId}:{reason}:{threatScore}"
 * 
 * This allows efficient range queries to find expired entries and check if a client is blocked.
 */
@Slf4j
@Service
public class BlocklistServiceImpl implements BlocklistService {
    
    private static final String BLOCKLIST_KEY = "blocklist";
    private static final String MEMBER_DELIMITER = ":";
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    private final SecurityLogger securityLogger;
    
    public BlocklistServiceImpl(RedisService redisService, 
                               SecurityGatewayProperties properties,
                               SecurityLogger securityLogger) {
        this.redisService = redisService;
        this.properties = properties;
        this.securityLogger = securityLogger;
    }
    
    @Override
    public boolean isBlocked(String clientId) {
        if (clientId == null || clientId.isEmpty()) {
            log.warn("isBlocked called with null or empty clientId");
            return false;
        }
        
        try {
            long currentTime = Instant.now().getEpochSecond();
            
            // Escape the clientId to match how it's stored in Redis
            String escapedClientId = clientId.replace(MEMBER_DELIMITER, "_");
            
            // Get all entries for this client (there should only be one, but we check all)
            Set<String> allMembers = redisService.zrangeByScore(BLOCKLIST_KEY, 0, Double.MAX_VALUE);
            
            for (String member : allMembers) {
                String memberClientId = extractClientId(member);
                if (escapedClientId.equals(memberClientId)) {
                    // Check if entry is expired
                    Double expirationTime = redisService.zscore(BLOCKLIST_KEY, member);
                    if (expirationTime != null && expirationTime > currentTime) {
                        log.debug("Client {} is blocked until {}", clientId, 
                                Instant.ofEpochSecond(expirationTime.longValue()));
                        return true;
                    } else if (expirationTime != null) {
                        // Entry is expired, remove it
                        log.debug("Removing expired blocklist entry for client {}", clientId);
                        redisService.zrem(BLOCKLIST_KEY, member);
                    }
                }
            }
            
            return false;
        } catch (Exception e) {
            log.error("Error checking if client {} is blocked. Failing open - returning false.", clientId, e);
            return false;
        }
    }
    
    @Override
    public boolean blockWithTtl(String clientId, int ttlSeconds, String reason) {
        if (clientId == null || clientId.isEmpty()) {
            log.warn("block called with null or empty clientId");
            return false;
        }
        
        if (ttlSeconds <= 0) {
            log.warn("block called with invalid TTL: {} seconds for client {}", ttlSeconds, clientId);
            return false;
        }
        
        try {
            Instant now = Instant.now();
            Instant expiresAt = now.plusSeconds(ttlSeconds);
            long expirationScore = expiresAt.getEpochSecond();
            
            // Remove any existing entries for this client first
            removeExistingEntries(clientId);
            
            // Create member string: clientId:reason:threatScore
            // For this overload, we don't have threat score, so use 0
            String member = buildMember(clientId, reason, 0);
            
            boolean added = redisService.zadd(BLOCKLIST_KEY, expirationScore, member);
            
            if (added) {
                securityLogger.logBlocklistAddition(clientId, 0, ttlSeconds, reason);
            } else {
                log.warn("Failed to add client {} to blocklist", clientId);
            }
            
            return added;
        } catch (Exception e) {
            log.error("Error adding client {} to blocklist. Failing open.", clientId, e);
            return false;
        }
    }
    
    @Override
    public boolean blockWithScore(String clientId, int threatScore, String reason) {
        if (clientId == null || clientId.isEmpty()) {
            log.warn("block called with null or empty clientId");
            return false;
        }
        
        // Calculate TTL based on threat score severity
        int ttlSeconds = calculateTtl(threatScore);
        
        try {
            Instant now = Instant.now();
            Instant expiresAt = now.plusSeconds(ttlSeconds);
            long expirationScore = expiresAt.getEpochSecond();
            
            // Remove any existing entries for this client first
            removeExistingEntries(clientId);
            
            // Create member string: clientId:reason:threatScore
            String member = buildMember(clientId, reason, threatScore);
            
            boolean added = redisService.zadd(BLOCKLIST_KEY, expirationScore, member);
            
            if (added) {
                securityLogger.logBlocklistAddition(clientId, threatScore, ttlSeconds, reason);
            } else {
                log.warn("Failed to add client {} to blocklist", clientId);
            }
            
            return added;
        } catch (Exception e) {
            log.error("Error adding client {} to blocklist. Failing open.", clientId, e);
            return false;
        }
    }
    
    @Override
    public boolean unblock(String clientId) {
        if (clientId == null || clientId.isEmpty()) {
            log.warn("unblock called with null or empty clientId");
            return false;
        }
        
        try {
            boolean removed = removeExistingEntries(clientId);
            
            if (removed) {
                securityLogger.logBlocklistRemoval(clientId, "manual unblock");
            } else {
                log.debug("Client {} was not in blocklist", clientId);
            }
            
            return removed;
        } catch (Exception e) {
            log.error("Error removing client {} from blocklist. Failing open.", clientId, e);
            return false;
        }
    }
    
    @Override
    public BlocklistEntry getEntry(String clientId) {
        if (clientId == null || clientId.isEmpty()) {
            log.warn("getEntry called with null or empty clientId");
            return null;
        }
        
        try {
            long currentTime = Instant.now().getEpochSecond();
            
            // Escape the clientId to match how it's stored in Redis
            String escapedClientId = clientId.replace(MEMBER_DELIMITER, "_");
            
            // Get all entries for this client
            Set<String> allMembers = redisService.zrangeByScore(BLOCKLIST_KEY, 0, Double.MAX_VALUE);
            
            for (String member : allMembers) {
                String memberClientId = extractClientId(member);
                if (escapedClientId.equals(memberClientId)) {
                    // Check if entry is expired
                    Double expirationTime = redisService.zscore(BLOCKLIST_KEY, member);
                    if (expirationTime != null && expirationTime > currentTime) {
                        // Entry is valid, parse and return
                        return parseMember(member, expirationTime.longValue());
                    } else if (expirationTime != null) {
                        // Entry is expired, remove it
                        log.debug("Removing expired blocklist entry for client {}", clientId);
                        redisService.zrem(BLOCKLIST_KEY, member);
                    }
                }
            }
            
            return null;
        } catch (Exception e) {
            log.error("Error getting blocklist entry for client {}. Failing open - returning null.", clientId, e);
            return null;
        }
    }
    
    @Override
    @Scheduled(fixedRate = 300000) // Run every 5 minutes
    public long cleanupExpiredEntries() {
        try {
            long currentTime = Instant.now().getEpochSecond();
            
            // Remove all entries with score (expiration time) less than current time
            long removed = redisService.zremRangeByScore(BLOCKLIST_KEY, 0, currentTime);
            
            if (removed > 0) {
                log.info("Cleaned up {} expired blocklist entries", removed);
            } else {
                log.debug("No expired blocklist entries to clean up");
            }
            
            return removed;
        } catch (Exception e) {
            log.error("Error during blocklist cleanup. Will retry on next scheduled run.", e);
            return 0;
        }
    }
    
    @Override
    public List<BlocklistEntry> getAllEntries() {
        List<BlocklistEntry> entries = new ArrayList<>();
        
        try {
            long currentTime = Instant.now().getEpochSecond();
            
            // Get all members from the sorted set
            Set<String> allMembers = redisService.zrangeByScore(BLOCKLIST_KEY, 0, Double.MAX_VALUE);
            
            for (String member : allMembers) {
                // Get expiration time for this member
                Double expirationTime = redisService.zscore(BLOCKLIST_KEY, member);
                
                if (expirationTime != null && expirationTime > currentTime) {
                    // Entry is not expired, add to list
                    BlocklistEntry entry = parseMember(member, expirationTime.longValue());
                    entries.add(entry);
                } else if (expirationTime != null) {
                    // Entry is expired, remove it
                    log.debug("Removing expired blocklist entry: {}", member);
                    redisService.zrem(BLOCKLIST_KEY, member);
                }
            }
            
            log.debug("Retrieved {} active blocklist entries", entries.size());
            return entries;
        } catch (Exception e) {
            log.error("Error retrieving all blocklist entries. Returning empty list.", e);
            return entries;
        }
    }
    
    @Override
    public long clearAll() {
        try {
            // Get count before deleting
            Set<String> allMembers = redisService.zrangeByScore(BLOCKLIST_KEY, 0, Double.MAX_VALUE);
            long count = allMembers.size();
            
            log.info("Starting clearAll - found {} blocklist entries", count);
            
            // Delete the entire blocklist key (faster than removing individual members)
            boolean deleted = redisService.delete(BLOCKLIST_KEY);
            
            if (deleted) {
                log.info("Cleared {} entries from blocklist by deleting key", count);
            } else {
                log.warn("Failed to delete blocklist key, attempting individual removal");
                // Fallback: remove members individually
                for (String member : allMembers) {
                    redisService.zrem(BLOCKLIST_KEY, member);
                }
                log.info("Cleared {} entries from blocklist individually", count);
            }
            
            // Also clear threat scores and rate limit counters to prevent immediate re-blocking
            // Extract unique client IDs and clear their data
            for (String member : allMembers) {
                String clientId = extractClientId(member);
                // Unescape the clientId (convert underscores back to colons)
                String unescapedClientId = clientId.replace("_", MEMBER_DELIMITER);
                
                // Clear threat score
                String scoreKey = "threatscore:" + unescapedClientId;
                boolean scoreDeleted = redisService.delete(scoreKey);
                log.info("Cleared threat score for client: {} - success: {}", unescapedClientId, scoreDeleted);
                
                // Clear rate limit counters (global, read, write, auth)
                String[] rateLimitKeys = {
                    "ratelimit:global:" + unescapedClientId,
                    "ratelimit:read:" + unescapedClientId,
                    "ratelimit:write:" + unescapedClientId,
                    "ratelimit:auth:" + unescapedClientId
                };
                
                for (String key : rateLimitKeys) {
                    redisService.delete(key);
                }
                log.info("Cleared rate limit counters for client: {}", unescapedClientId);
            }
            
            securityLogger.logBlocklistRemoval("ALL", "admin clear all");
            log.info("clearAll completed successfully - removed {} entries", count);
            
            return count;
        } catch (Exception e) {
            log.error("Error clearing blocklist. Failing open.", e);
            return 0;
        }
    }
    
    /**
     * Calculate TTL based on threat score severity.
     * 
     * TTL Calculation:
     * - score >= 95: ttlHigh (24 hours)
     * - score >= 85: ttlMedium (4 hours)
     * - score >= 80: ttlLow (1 hour)
     * - score < 80: ttlMinimal (15 minutes)
     */
    private int calculateTtl(int threatScore) {
        if (threatScore >= 95) {
            return properties.getBlocklist().getTtlHigh();
        } else if (threatScore >= 85) {
            return properties.getBlocklist().getTtlMedium();
        } else if (threatScore >= 80) {
            return properties.getBlocklist().getTtlLow();
        } else {
            return properties.getBlocklist().getTtlMinimal();
        }
    }
    
    /**
     * Build member string from components.
     * Format: clientId:reason:threatScore
     */
    private String buildMember(String clientId, String reason, int threatScore) {
        // Escape delimiter in clientId and reason to prevent parsing issues
        String escapedClientId = clientId.replace(MEMBER_DELIMITER, "_");
        String escapedReason = reason != null ? reason.replace(MEMBER_DELIMITER, "_") : "unknown";
        return escapedClientId + MEMBER_DELIMITER + escapedReason + MEMBER_DELIMITER + threatScore;
    }
    
    /**
     * Extract clientId from member string.
     * Format: clientId:reason:threatScore
     */
    private String extractClientId(String member) {
        if (member == null || member.isEmpty()) {
            return "";
        }
        
        int firstDelimiter = member.indexOf(MEMBER_DELIMITER);
        if (firstDelimiter > 0) {
            return member.substring(0, firstDelimiter);
        }
        
        return member;
    }
    
    /**
     * Parse member string into BlocklistEntry.
     * Format: clientId:reason:threatScore
     */
    private BlocklistEntry parseMember(String member, long expirationEpochSeconds) {
        String[] parts = member.split(MEMBER_DELIMITER);
        
        String clientId = parts.length > 0 ? parts[0] : "unknown";
        String reason = parts.length > 1 ? parts[1] : "unknown";
        int threatScore = 0;
        
        if (parts.length > 2) {
            try {
                threatScore = Integer.parseInt(parts[2]);
            } catch (NumberFormatException e) {
                log.warn("Failed to parse threat score from member: {}", member);
            }
        }
        
        Instant expiresAt = Instant.ofEpochSecond(expirationEpochSeconds);
        // Calculate blockedAt by subtracting TTL from expiresAt
        int ttl = calculateTtl(threatScore);
        Instant blockedAt = expiresAt.minusSeconds(ttl);
        
        return new BlocklistEntry(clientId, threatScore, reason, blockedAt, expiresAt);
    }
    
    /**
     * Remove all existing entries for a client.
     * Returns true if at least one entry was removed.
     */
    private boolean removeExistingEntries(String clientId) {
        Set<String> allMembers = redisService.zrangeByScore(BLOCKLIST_KEY, 0, Double.MAX_VALUE);
        boolean removed = false;
        
        // Escape the clientId to match how it's stored in Redis
        String escapedClientId = clientId.replace(MEMBER_DELIMITER, "_");
        
        for (String member : allMembers) {
            String memberClientId = extractClientId(member);
            if (escapedClientId.equals(memberClientId)) {
                if (redisService.zrem(BLOCKLIST_KEY, member)) {
                    removed = true;
                }
            }
        }
        
        return removed;
    }
}
