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
 * Detector that tracks POST and DELETE operations to detect spam behavior.
 * Uses Redis counters to track write operations with sliding window.
 * Supports separate thresholds for POST and DELETE methods.
 * Supports endpoint-specific thresholds for high-traffic endpoints.
 */
@Component
public class SpamDetector extends BaseDetector {
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    
    // HTTP methods that are tracked for spam detection
    private static final String METHOD_POST = "POST";
    private static final String METHOD_DELETE = "DELETE";
    
    public SpamDetector(RedisService redisService, SecurityGatewayProperties properties) {
        this.redisService = redisService;
        this.properties = properties;
    }
    
    @Override
    public String getDetectorName() {
        return "SpamDetector";
    }
    
    @Override
    public boolean isEnabled() {
        return properties.getSpam().isEnabled();
    }
    
    @Override
    protected DetectionResult detectInternal(SecurityContext context) {
        String clientId = context.getClientId();
        HttpServletRequest request = context.getRequest();
        String method = request.getMethod();
        
        // Only track POST and DELETE methods
        if (!METHOD_POST.equalsIgnoreCase(method) && !METHOD_DELETE.equalsIgnoreCase(method)) {
            return createNoTriggerResult();
        }
        
        // Calculate current window start time (aligned to window boundaries)
        long currentTime = Instant.now().getEpochSecond();
        SecurityGatewayProperties.Spam config = properties.getSpam();
        long windowStart = currentTime - (currentTime % config.getWindowSeconds());
        
        // Track the current request
        String methodLower = method.toLowerCase();
        String key = buildRedisKey(clientId, methodLower, windowStart);
        long currentCount = redisService.increment(key, 1);
        
        // Set TTL on first increment
        if (currentCount == 1) {
            redisService.expire(key, config.getWindowSeconds());
        }
        
        // Get counts for both methods to include in metadata
        long postCount = getMethodCount(clientId, "post", windowStart);
        long deleteCount = getMethodCount(clientId, "delete", windowStart);
        
        // Determine threshold for the current method
        int threshold = getThresholdForMethod(method, request.getRequestURI(), config);
        
        // Check if threshold is exceeded
        if (currentCount > threshold) {
            Map<String, Object> metadata = new HashMap<>();
            metadata.put("method", method);
            metadata.put("threshold", threshold);
            metadata.put("currentCount", currentCount);
            metadata.put("windowStart", windowStart);
            
            // Include method distribution statistics
            Map<String, Long> methodDistribution = new HashMap<>();
            methodDistribution.put("POST", postCount);
            methodDistribution.put("DELETE", deleteCount);
            metadata.put("methodDistribution", methodDistribution);
            
            logger.warn("Spam threshold exceeded for clientId: {} using method: {} ({}/{})",
                clientId, method, currentCount, threshold);
            
            // Calculate penalty score based on how much threshold was exceeded
            int penaltyScore = calculatePenaltyScore((int) currentCount, threshold);
            return createTriggeredResult(penaltyScore, metadata);
        }
        
        return createNoTriggerResult();
    }
    
    /**
     * Gets the count for a specific method within the current window.
     * 
     * @param clientId the client identifier
     * @param method the HTTP method (lowercase)
     * @param windowStart the window start timestamp
     * @return the count for the method
     */
    private long getMethodCount(String clientId, String method, long windowStart) {
        String key = buildRedisKey(clientId, method, windowStart);
        return redisService.get(key);
    }
    
    /**
     * Determines the threshold for a given method and endpoint.
     * Supports endpoint-specific thresholds for high-traffic endpoints.
     * 
     * @param method the HTTP method
     * @param path the request path
     * @param config the spam configuration
     * @return the applicable threshold
     */
    private int getThresholdForMethod(String method, String path, SecurityGatewayProperties.Spam config) {
        // TODO: In the future, endpoint-specific thresholds can be configured
        // For now, use the global thresholds based on method
        
        if (METHOD_POST.equalsIgnoreCase(method)) {
            return config.getPostThreshold();
        } else if (METHOD_DELETE.equalsIgnoreCase(method)) {
            return config.getDeleteThreshold();
        }
        
        // Default to POST threshold if method is unknown
        return config.getPostThreshold();
    }
    
    /**
     * Builds the Redis key for tracking spam operations.
     * Format: spam:{method}:{clientId}:{windowStart}
     * 
     * @param clientId the client identifier
     * @param method the HTTP method (lowercase)
     * @param windowStart the window start timestamp
     * @return Redis key
     */
    private String buildRedisKey(String clientId, String method, long windowStart) {
        return String.format("spam:%s:%s:%d", method, clientId, windowStart);
    }
    
    /**
     * Calculates penalty score based on how much the threshold was exceeded.
     * Returns a score between 15 and 60.
     * 
     * @param currentCount the current count of operations
     * @param threshold the configured threshold
     * @return penalty score (15-60)
     */
    private int calculatePenaltyScore(int currentCount, int threshold) {
        double excessRatio = (double) (currentCount - threshold) / threshold;
        // Base penalty of 15, increasing up to 60 based on excess
        int penalty = (int) (15 + Math.min(45, excessRatio * 45));
        return Math.min(60, penalty);
    }
}
