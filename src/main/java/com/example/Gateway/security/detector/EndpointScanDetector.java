package com.example.Gateway.security.detector;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import com.example.Gateway.security.service.RedisService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;

/**
 * Detector that identifies clients performing endpoint reconnaissance.
 * Uses Redis HyperLogLog to count unique endpoints accessed within a sliding window.
 * Applies higher weighting for 404 responses to detect scanning behavior.
 */
@Component
public class EndpointScanDetector extends BaseDetector {
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    
    // Weight multiplier for 404 responses (counts as multiple endpoints)
    private static final int WEIGHT_404 = 3;
    
    // Key to store the list of accessed endpoints for metadata
    private static final String ENDPOINT_LIST_KEY_PREFIX = "scan:endpoints:";
    
    public EndpointScanDetector(RedisService redisService, SecurityGatewayProperties properties) {
        this.redisService = redisService;
        this.properties = properties;
    }
    
    @Override
    public String getDetectorName() {
        return "EndpointScanDetector";
    }
    
    @Override
    public boolean isEnabled() {
        return properties.getScan().isEnabled();
    }
    
    @Override
    protected DetectionResult detectInternal(SecurityContext context) {
        String clientId = context.getClientId();
        HttpServletRequest request = context.getRequest();
        
        // Calculate current window start time (aligned to window boundaries)
        long currentTime = Instant.now().getEpochSecond();
        SecurityGatewayProperties.Scan config = properties.getScan();
        long windowStart = currentTime - (currentTime % config.getWindowSeconds());
        
        // Get request details
        String path = request.getRequestURI();
        String method = request.getMethod();
        String endpoint = method + " " + path;
        
        // Determine if this is a 404 response (will be set by response interceptor)
        // For now, we track the endpoint access
        Integer statusCode = (Integer) context.getAttributes().get("responseStatus");
        boolean is404 = statusCode != null && statusCode == 404;
        
        // Track unique endpoint in HyperLogLog
        String hllKey = String.format("scan:%s:%d", clientId, windowStart);
        
        // Add endpoint to HyperLogLog
        // For 404 responses, add multiple times to increase weight
        if (is404) {
            // Add the endpoint multiple times to weight it higher
            String[] weightedEndpoints = new String[WEIGHT_404];
            for (int i = 0; i < WEIGHT_404; i++) {
                weightedEndpoints[i] = endpoint + ":404:" + i;
            }
            redisService.pfadd(hllKey, weightedEndpoints);
        } else {
            redisService.pfadd(hllKey, endpoint);
        }
        
        // Set TTL on the HyperLogLog key
        redisService.expire(hllKey, config.getWindowSeconds());
        
        // Track endpoint list for metadata (using a separate sorted set)
        String endpointListKey = ENDPOINT_LIST_KEY_PREFIX + clientId + ":" + windowStart;
        double timestamp = currentTime;
        redisService.zadd(endpointListKey, timestamp, endpoint + (is404 ? ":404" : ""));
        redisService.expire(endpointListKey, config.getWindowSeconds());
        
        // Get approximate count of unique endpoints
        long uniqueEndpointCount = redisService.pfcount(hllKey);
        
        // Check if threshold exceeded
        if (uniqueEndpointCount > config.getThreshold()) {
            logger.warn("Endpoint scanning detected for clientId: {} ({} unique endpoints, threshold: {})",
                clientId, uniqueEndpointCount, config.getThreshold());
            
            // Retrieve endpoint list for metadata
            Set<String> accessedEndpoints = redisService.zrangeByScore(endpointListKey, 0, Double.MAX_VALUE);
            List<String> endpointList = new ArrayList<>(accessedEndpoints);
            
            // Create metadata
            Map<String, Object> metadata = new HashMap<>();
            metadata.put("uniqueEndpointCount", uniqueEndpointCount);
            metadata.put("threshold", config.getThreshold());
            metadata.put("windowStart", windowStart);
            metadata.put("windowSeconds", config.getWindowSeconds());
            metadata.put("accessedEndpoints", endpointList);
            metadata.put("currentEndpoint", endpoint);
            metadata.put("is404", is404);
            
            // Calculate penalty score based on how much threshold was exceeded
            int penaltyScore = calculatePenaltyScore(uniqueEndpointCount, config.getThreshold());
            
            return createTriggeredResult(penaltyScore, metadata);
        }
        
        return createNoTriggerResult();
    }
    
    /**
     * Calculates penalty score based on how much the threshold was exceeded.
     * Returns a score between 20 and 70.
     * 
     * @param uniqueCount actual unique endpoint count
     * @param threshold configured threshold
     * @return penalty score (20-70)
     */
    private int calculatePenaltyScore(long uniqueCount, int threshold) {
        double excessRatio = (double) (uniqueCount - threshold) / threshold;
        // Base penalty of 20, increasing up to 70 based on excess
        int penalty = (int) (20 + Math.min(50, excessRatio * 50));
        return Math.min(70, Math.max(20, penalty));
    }
}
