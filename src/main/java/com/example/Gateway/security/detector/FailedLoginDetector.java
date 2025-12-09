package com.example.Gateway.security.detector;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import com.example.Gateway.security.service.RedisService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Detector that tracks failed authentication attempts per client.
 * Uses Redis counters to track failed login attempts with sliding window.
 * Supports separate tracking for different authentication endpoints.
 * Counter is reset on successful authentication.
 */
@Component
public class FailedLoginDetector extends BaseDetector {
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    
    // Common authentication endpoint patterns
    private static final String[] AUTH_ENDPOINTS = {"/auth", "/login", "/token", "/oauth", "/api-key", "/refresh"};
    
    public FailedLoginDetector(RedisService redisService, SecurityGatewayProperties properties) {
        this.redisService = redisService;
        this.properties = properties;
    }
    
    @Override
    public String getDetectorName() {
        return "FailedLoginDetector";
    }
    
    @Override
    public boolean isEnabled() {
        return properties.getFailedLogin().isEnabled();
    }
    
    @Override
    protected DetectionResult detectInternal(SecurityContext context) {
        String clientId = context.getClientId();
        HttpServletRequest request = context.getRequest();
        
        // Check if this is an authentication endpoint
        String path = request.getRequestURI();
        String authEndpoint = identifyAuthEndpoint(path);
        
        if (authEndpoint == null) {
            // Not an auth endpoint, nothing to detect
            return createNoTriggerResult();
        }
        
        // Calculate current window start time (aligned to window boundaries)
        long currentTime = Instant.now().getEpochSecond();
        SecurityGatewayProperties.FailedLogin config = properties.getFailedLogin();
        long windowStart = currentTime - (currentTime % config.getWindowSeconds());
        
        // Get current failed login count for this client and endpoint
        String key = buildRedisKey(clientId, authEndpoint, windowStart);
        long failedCount = redisService.get(key);
        
        // Check if threshold is exceeded
        if (failedCount >= config.getThreshold()) {
            Map<String, Object> metadata = new HashMap<>();
            metadata.put("authEndpoint", authEndpoint);
            metadata.put("failedCount", failedCount);
            metadata.put("threshold", config.getThreshold());
            metadata.put("windowStart", windowStart);
            
            logger.warn("Failed login threshold exceeded for clientId: {} on endpoint: {} ({}/{})",
                clientId, authEndpoint, failedCount, config.getThreshold());
            
            // Calculate penalty score based on how much threshold was exceeded
            int penaltyScore = calculatePenaltyScore((int) failedCount, config.getThreshold());
            return createTriggeredResult(penaltyScore, metadata);
        }
        
        return createNoTriggerResult();
    }
    
    /**
     * Increments the failed login counter for a client on an auth endpoint.
     * This method should be called by the ResponseInterceptor when a 401 response is detected.
     * 
     * @param clientId the client identifier
     * @param authEndpoint the authentication endpoint path
     */
    public void incrementFailedLoginCounter(String clientId, String authEndpoint) {
        if (!isEnabled()) {
            return;
        }
        
        // Calculate current window start time
        long currentTime = Instant.now().getEpochSecond();
        SecurityGatewayProperties.FailedLogin config = properties.getFailedLogin();
        long windowStart = currentTime - (currentTime % config.getWindowSeconds());
        
        String key = buildRedisKey(clientId, authEndpoint, windowStart);
        
        // Increment counter
        long current = redisService.increment(key, 1);
        
        // Set TTL on first increment
        if (current == 1) {
            redisService.expire(key, config.getWindowSeconds());
        }
        
        logger.debug("Incremented failed login counter for clientId: {} on endpoint: {} to {}",
            clientId, authEndpoint, current);
    }
    
    /**
     * Resets the failed login counter for a client on an auth endpoint.
     * This method should be called when a client successfully authenticates.
     * 
     * @param clientId the client identifier
     * @param authEndpoint the authentication endpoint path
     */
    public void resetFailedLoginCounter(String clientId, String authEndpoint) {
        if (!isEnabled()) {
            return;
        }
        
        // Calculate current window start time
        long currentTime = Instant.now().getEpochSecond();
        SecurityGatewayProperties.FailedLogin config = properties.getFailedLogin();
        long windowStart = currentTime - (currentTime % config.getWindowSeconds());
        
        String key = buildRedisKey(clientId, authEndpoint, windowStart);
        
        // Delete the counter (reset to 0)
        redisService.delete(key);
        
        logger.debug("Reset failed login counter for clientId: {} on endpoint: {}",
            clientId, authEndpoint);
    }
    
    /**
     * Identifies if the given path is an authentication endpoint.
     * Returns the normalized endpoint name if it matches, null otherwise.
     * 
     * @param path the request path
     * @return normalized auth endpoint name or null
     */
    private String identifyAuthEndpoint(String path) {
        if (path == null) {
            return null;
        }
        
        String lowerPath = path.toLowerCase();
        for (String authPattern : AUTH_ENDPOINTS) {
            if (lowerPath.contains(authPattern)) {
                return authPattern;
            }
        }
        
        return null;
    }
    
    /**
     * Builds the Redis key for tracking failed logins.
     * Format: failedlogin:{clientId}:{endpoint}:{windowStart}
     * 
     * @param clientId the client identifier
     * @param authEndpoint the authentication endpoint
     * @param windowStart the window start timestamp
     * @return Redis key
     */
    private String buildRedisKey(String clientId, String authEndpoint, long windowStart) {
        return String.format("failedlogin:%s:%s:%d", clientId, authEndpoint, windowStart);
    }
    
    /**
     * Calculates penalty score based on how much the threshold was exceeded.
     * Returns a score between 20 and 80.
     * 
     * @param failedCount the number of failed login attempts
     * @param threshold the configured threshold
     * @return penalty score (20-80)
     */
    private int calculatePenaltyScore(int failedCount, int threshold) {
        double excessRatio = (double) (failedCount - threshold) / threshold;
        // Base penalty of 20, increasing up to 80 based on excess
        int penalty = (int) (20 + Math.min(60, excessRatio * 60));
        return Math.min(80, penalty);
    }
}
