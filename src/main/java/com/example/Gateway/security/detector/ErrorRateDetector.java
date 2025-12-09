package com.example.Gateway.security.detector;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import com.example.Gateway.security.service.RedisService;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Detector that tracks error rates (4xx and 5xx responses) per client.
 * Uses Redis counters to track total requests and error responses with sliding window.
 * Calculates error rate percentage and triggers penalty when threshold is exceeded.
 * Supports different thresholds for different error code ranges.
 */
@Component
public class ErrorRateDetector extends BaseDetector {
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    
    public ErrorRateDetector(RedisService redisService, SecurityGatewayProperties properties) {
        this.redisService = redisService;
        this.properties = properties;
    }
    
    @Override
    public String getDetectorName() {
        return "ErrorRateDetector";
    }
    
    @Override
    public boolean isEnabled() {
        return properties.getErrorRate().isEnabled();
    }
    
    @Override
    protected DetectionResult detectInternal(SecurityContext context) {
        String clientId = context.getClientId();
        HttpServletResponse response = context.getResponse();
        
        // This detector runs during request processing, but the actual error counting
        // happens in the ResponseInterceptor after the response is generated.
        // Here we check the current error rate based on historical data.
        
        // Calculate current window start time (aligned to window boundaries)
        long currentTime = Instant.now().getEpochSecond();
        SecurityGatewayProperties.ErrorRate config = properties.getErrorRate();
        long windowStart = currentTime - (currentTime % config.getWindowSeconds());
        
        // Get counts from Redis
        long totalRequests = getTotalRequests(clientId, windowStart);
        long errors4xx = get4xxErrors(clientId, windowStart);
        long errors5xx = get5xxErrors(clientId, windowStart);
        long totalErrors = errors4xx + errors5xx;
        
        // Need at least some requests to calculate error rate
        if (totalRequests == 0) {
            return createNoTriggerResult();
        }
        
        // Calculate error rate percentages
        double errorRate4xxPercent = (double) errors4xx / totalRequests * 100.0;
        double errorRate5xxPercent = (double) errors5xx / totalRequests * 100.0;
        double totalErrorRatePercent = (double) totalErrors / totalRequests * 100.0;
        
        // Check if any error rate exceeds its respective threshold
        boolean triggered = false;
        int maxPenaltyScore = 0;
        String triggeredBy = null;
        
        // Check 4xx error rate against threshold
        if (errorRate4xxPercent > config.getThresholdPercent()) {
            triggered = true;
            int penalty = calculatePenaltyScore(errorRate4xxPercent, config.getThresholdPercent());
            if (penalty > maxPenaltyScore) {
                maxPenaltyScore = penalty;
                triggeredBy = "4xx";
            }
        }
        
        // Check 5xx error rate against threshold (5xx errors are more serious)
        if (errorRate5xxPercent > config.getThresholdPercent()) {
            triggered = true;
            // 5xx errors get a higher penalty multiplier (1.5x)
            int penalty = (int) (calculatePenaltyScore(errorRate5xxPercent, config.getThresholdPercent()) * 1.5);
            penalty = Math.min(50, penalty); // Cap at 50
            if (penalty > maxPenaltyScore) {
                maxPenaltyScore = penalty;
                triggeredBy = "5xx";
            }
        }
        
        if (triggered) {
            Map<String, Object> metadata = new HashMap<>();
            metadata.put("totalRequests", totalRequests);
            metadata.put("totalErrors", totalErrors);
            metadata.put("errors4xx", errors4xx);
            metadata.put("errors5xx", errors5xx);
            metadata.put("errorRate4xxPercent", errorRate4xxPercent);
            metadata.put("errorRate5xxPercent", errorRate5xxPercent);
            metadata.put("totalErrorRatePercent", totalErrorRatePercent);
            metadata.put("thresholdPercent", config.getThresholdPercent());
            metadata.put("triggeredBy", triggeredBy);
            metadata.put("windowStart", windowStart);
            
            logger.warn("High error rate detected for clientId: {} (4xx: {:.2f}%, 5xx: {:.2f}%, total: {:.2f}% > {:.2f}%, triggered by: {})",
                clientId, errorRate4xxPercent, errorRate5xxPercent, totalErrorRatePercent, 
                config.getThresholdPercent(), triggeredBy);
            
            return createTriggeredResult(maxPenaltyScore, metadata);
        }
        
        return createNoTriggerResult();
    }
    
    /**
     * Gets the total request count for a client within the current window.
     * 
     * @param clientId the client identifier
     * @param windowStart the window start timestamp
     * @return the total request count
     */
    private long getTotalRequests(String clientId, long windowStart) {
        String key = buildRedisKey("total", clientId, windowStart);
        return redisService.get(key);
    }
    
    /**
     * Gets the 4xx error count for a client within the current window.
     * 
     * @param clientId the client identifier
     * @param windowStart the window start timestamp
     * @return the 4xx error count
     */
    private long get4xxErrors(String clientId, long windowStart) {
        String key = buildRedisKey("4xx", clientId, windowStart);
        return redisService.get(key);
    }
    
    /**
     * Gets the 5xx error count for a client within the current window.
     * 
     * @param clientId the client identifier
     * @param windowStart the window start timestamp
     * @return the 5xx error count
     */
    private long get5xxErrors(String clientId, long windowStart) {
        String key = buildRedisKey("5xx", clientId, windowStart);
        return redisService.get(key);
    }
    
    /**
     * Builds the Redis key for tracking error counters.
     * Format: errors:{type}:{clientId}:{windowStart}
     * 
     * @param type the error type (total, 4xx, 5xx)
     * @param clientId the client identifier
     * @param windowStart the window start timestamp
     * @return Redis key
     */
    private String buildRedisKey(String type, String clientId, long windowStart) {
        return String.format("errors:%s:%s:%d", type, clientId, windowStart);
    }
    
    /**
     * Calculates penalty score based on how much the error rate threshold was exceeded.
     * Returns a score between 10 and 50.
     * 
     * @param errorRatePercent the current error rate percentage
     * @param thresholdPercent the configured threshold percentage
     * @return penalty score (10-50)
     */
    private int calculatePenaltyScore(double errorRatePercent, double thresholdPercent) {
        double excessRatio = (errorRatePercent - thresholdPercent) / thresholdPercent;
        // Base penalty of 10, increasing up to 50 based on excess
        int penalty = (int) (10 + Math.min(40, excessRatio * 40));
        return Math.min(50, penalty);
    }
}
