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
 * Detector that tracks request rates per client and enforces rate limits.
 * Uses Redis INCR with EXPIRE for sliding window counters.
 * Supports multiple rate limit categories: global, read, write, and auth endpoints.
 */
@Component
public class RateLimitDetector extends BaseDetector {
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    
    // HTTP methods that are considered "read" operations
    private static final String[] READ_METHODS = {"GET", "HEAD", "OPTIONS"};
    
    // HTTP methods that are considered "write" operations
    private static final String[] WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"};
    
    // Common authentication endpoint patterns
    private static final String[] AUTH_ENDPOINTS = {"/auth", "/login", "/token", "/oauth", "/api-key"};
    
    public RateLimitDetector(RedisService redisService, SecurityGatewayProperties properties) {
        this.redisService = redisService;
        this.properties = properties;
    }
    
    @Override
    public String getDetectorName() {
        return "RateLimitDetector";
    }
    
    @Override
    public boolean isEnabled() {
        return properties.getRateLimit().isEnabled();
    }
    
    @Override
    protected DetectionResult detectInternal(SecurityContext context) {
        String clientId = context.getClientId();
        HttpServletRequest request = context.getRequest();
        
        // Calculate current window start time (aligned to window boundaries)
        long currentTime = Instant.now().getEpochSecond();
        SecurityGatewayProperties.RateLimit config = properties.getRateLimit();
        long windowStart = currentTime - (currentTime % config.getGlobalWindowSeconds());
        
        // Determine endpoint category
        String method = request.getMethod();
        String path = request.getRequestURI();
        EndpointCategory category = categorizeEndpoint(method, path);
        
        // Track request in appropriate counters
        Map<String, RateLimitCheck> checks = new HashMap<>();
        
        // Always check global rate limit
        checks.put("global", checkRateLimit(clientId, "global", windowStart, 
            config.getGlobalLimit(), config.getGlobalWindowSeconds()));
        
        // Check category-specific rate limit
        switch (category) {
            case READ:
                checks.put("read", checkRateLimit(clientId, "read", windowStart,
                    config.getReadLimit(), config.getGlobalWindowSeconds()));
                break;
            case WRITE:
                checks.put("write", checkRateLimit(clientId, "write", windowStart,
                    config.getWriteLimit(), config.getGlobalWindowSeconds()));
                break;
            case AUTH:
                checks.put("auth", checkRateLimit(clientId, "auth", windowStart,
                    config.getAuthLimit(), config.getGlobalWindowSeconds()));
                break;
        }
        
        // Add rate limit headers to response
        addRateLimitHeaders(context, checks);
        
        // Check if any rate limit was exceeded
        for (Map.Entry<String, RateLimitCheck> entry : checks.entrySet()) {
            RateLimitCheck check = entry.getValue();
            if (check.exceeded) {
                Map<String, Object> metadata = new HashMap<>();
                metadata.put("category", entry.getKey());
                metadata.put("limit", check.limit);
                metadata.put("current", check.current);
                metadata.put("windowStart", windowStart);
                
                logger.warn("Rate limit exceeded for clientId: {} in category: {} ({}/{})",
                    clientId, entry.getKey(), check.current, check.limit);
                
                // Return penalty score (0-100 scale, proportional to how much limit was exceeded)
                int penaltyScore = calculatePenaltyScore(check.current, check.limit);
                return createTriggeredResult(penaltyScore, metadata);
            }
        }
        
        return createNoTriggerResult();
    }
    
    /**
     * Checks rate limit for a specific category.
     */
    private RateLimitCheck checkRateLimit(String clientId, String category, long windowStart, 
                                          int limit, int windowSeconds) {
        String key = String.format("ratelimit:%s:%s:%d", category, clientId, windowStart);
        
        // Increment counter
        long current = redisService.increment(key, 1);
        
        // Set TTL on first increment (when current == 1)
        if (current == 1) {
            redisService.expire(key, windowSeconds);
        }
        
        boolean exceeded = current > limit;
        int remaining = Math.max(0, limit - (int) current);
        long resetTime = windowStart + windowSeconds;
        
        return new RateLimitCheck(limit, (int) current, remaining, resetTime, exceeded);
    }
    
    /**
     * Categorizes an endpoint based on HTTP method and path.
     */
    private EndpointCategory categorizeEndpoint(String method, String path) {
        // Check if it's an auth endpoint
        for (String authPattern : AUTH_ENDPOINTS) {
            if (path.toLowerCase().contains(authPattern)) {
                return EndpointCategory.AUTH;
            }
        }
        
        // Check if it's a read operation
        for (String readMethod : READ_METHODS) {
            if (readMethod.equalsIgnoreCase(method)) {
                return EndpointCategory.READ;
            }
        }
        
        // Check if it's a write operation
        for (String writeMethod : WRITE_METHODS) {
            if (writeMethod.equalsIgnoreCase(method)) {
                return EndpointCategory.WRITE;
            }
        }
        
        // Default to read
        return EndpointCategory.READ;
    }
    
    /**
     * Adds rate limit headers to the response.
     * Headers are added when the client is within 10% of the limit.
     */
    private void addRateLimitHeaders(SecurityContext context, Map<String, RateLimitCheck> checks) {
        // Use the most restrictive rate limit for headers
        RateLimitCheck mostRestrictive = null;
        
        for (RateLimitCheck check : checks.values()) {
            if (mostRestrictive == null || check.remaining < mostRestrictive.remaining) {
                mostRestrictive = check;
            }
        }
        
        if (mostRestrictive != null) {
            // Add headers if within 10% of limit or exceeded
            double utilizationPercent = (double) mostRestrictive.current / mostRestrictive.limit * 100;
            if (utilizationPercent >= 90.0) {
                context.getResponse().setHeader("X-RateLimit-Limit", String.valueOf(mostRestrictive.limit));
                context.getResponse().setHeader("X-RateLimit-Remaining", String.valueOf(mostRestrictive.remaining));
                context.getResponse().setHeader("X-RateLimit-Reset", String.valueOf(mostRestrictive.resetTime));
            }
        }
    }
    
    /**
     * Calculates penalty score based on how much the limit was exceeded.
     * Returns a score between 10 and 50.
     */
    private int calculatePenaltyScore(int current, int limit) {
        double excessRatio = (double) (current - limit) / limit;
        // Base penalty of 10, increasing up to 50 based on excess
        int penalty = (int) (10 + Math.min(40, excessRatio * 40));
        return Math.min(50, penalty);
    }
    
    /**
     * Enum for endpoint categories.
     */
    private enum EndpointCategory {
        READ,
        WRITE,
        AUTH
    }
    
    /**
     * Internal class to hold rate limit check results.
     */
    private static class RateLimitCheck {
        final int limit;
        final int current;
        final int remaining;
        final long resetTime;
        final boolean exceeded;
        
        RateLimitCheck(int limit, int current, int remaining, long resetTime, boolean exceeded) {
            this.limit = limit;
            this.current = current;
            this.remaining = remaining;
            this.resetTime = resetTime;
            this.exceeded = exceeded;
        }
    }
}
