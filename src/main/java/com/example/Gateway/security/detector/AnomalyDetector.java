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
 * Detector that identifies anomalous client behavior by comparing current metrics
 * to historical baselines using statistical analysis (z-scores).
 * 
 * Tracks baselines in Redis hashes and falls back to system-wide averages for new clients.
 */
@Component
public class AnomalyDetector extends BaseDetector {
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    
    // Baseline field names in Redis hash
    private static final String FIELD_AVG_REQUEST_RATE = "avg_request_rate";
    private static final String FIELD_AVG_ENDPOINT_DIVERSITY = "avg_endpoint_diversity";
    private static final String FIELD_AVG_PAYLOAD_SIZE = "avg_payload_size";
    private static final String FIELD_AVG_ERROR_RATE = "avg_error_rate";
    private static final String FIELD_LAST_UPDATED = "last_updated";
    
    // System-wide default baselines (used for new clients)
    private static final double DEFAULT_AVG_REQUEST_RATE = 10.0;  // requests per minute
    private static final double DEFAULT_AVG_ENDPOINT_DIVERSITY = 5.0;  // unique endpoints per hour
    private static final double DEFAULT_AVG_PAYLOAD_SIZE = 1024.0;  // bytes
    private static final double DEFAULT_AVG_ERROR_RATE = 0.05;  // 5% error rate
    
    // Standard deviations for system-wide defaults
    private static final double DEFAULT_STDDEV_REQUEST_RATE = 5.0;
    private static final double DEFAULT_STDDEV_ENDPOINT_DIVERSITY = 3.0;
    private static final double DEFAULT_STDDEV_PAYLOAD_SIZE = 512.0;
    private static final double DEFAULT_STDDEV_ERROR_RATE = 0.03;
    
    public AnomalyDetector(RedisService redisService, SecurityGatewayProperties properties) {
        this.redisService = redisService;
        this.properties = properties;
    }
    
    @Override
    public String getDetectorName() {
        return "AnomalyDetector";
    }
    
    @Override
    public boolean isEnabled() {
        return properties.getAnomaly().isEnabled();
    }
    
    @Override
    protected DetectionResult detectInternal(SecurityContext context) {
        String clientId = context.getClientId();
        HttpServletRequest request = context.getRequest();
        
        // Calculate current behavior metrics
        BehaviorMetrics currentMetrics = calculateCurrentMetrics(context);
        
        // Retrieve baseline from Redis
        ClientBaseline baseline = getBaseline(clientId);
        
        // Calculate z-scores for each metric
        Map<String, Double> zScores = new HashMap<>();
        Map<String, AnomalyDetail> anomalies = new HashMap<>();
        
        double zScoreThreshold = properties.getAnomaly().getZScoreThreshold();
        boolean anomalyDetected = false;
        
        // Check request rate anomaly
        double requestRateZScore = calculateZScore(
            currentMetrics.requestRate,
            baseline.avgRequestRate,
            baseline.stddevRequestRate
        );
        zScores.put("request_rate", requestRateZScore);
        if (Math.abs(requestRateZScore) > zScoreThreshold) {
            anomalies.put("request_rate", new AnomalyDetail(
                currentMetrics.requestRate,
                baseline.avgRequestRate,
                requestRateZScore
            ));
            anomalyDetected = true;
        }
        
        // Check endpoint diversity anomaly
        double endpointDiversityZScore = calculateZScore(
            currentMetrics.endpointDiversity,
            baseline.avgEndpointDiversity,
            baseline.stddevEndpointDiversity
        );
        zScores.put("endpoint_diversity", endpointDiversityZScore);
        if (Math.abs(endpointDiversityZScore) > zScoreThreshold) {
            anomalies.put("endpoint_diversity", new AnomalyDetail(
                currentMetrics.endpointDiversity,
                baseline.avgEndpointDiversity,
                endpointDiversityZScore
            ));
            anomalyDetected = true;
        }
        
        // Check payload size anomaly
        double payloadSizeZScore = calculateZScore(
            currentMetrics.payloadSize,
            baseline.avgPayloadSize,
            baseline.stddevPayloadSize
        );
        zScores.put("payload_size", payloadSizeZScore);
        if (Math.abs(payloadSizeZScore) > zScoreThreshold) {
            anomalies.put("payload_size", new AnomalyDetail(
                currentMetrics.payloadSize,
                baseline.avgPayloadSize,
                payloadSizeZScore
            ));
            anomalyDetected = true;
        }
        
        // Check error rate anomaly
        double errorRateZScore = calculateZScore(
            currentMetrics.errorRate,
            baseline.avgErrorRate,
            baseline.stddevErrorRate
        );
        zScores.put("error_rate", errorRateZScore);
        if (Math.abs(errorRateZScore) > zScoreThreshold) {
            anomalies.put("error_rate", new AnomalyDetail(
                currentMetrics.errorRate,
                baseline.avgErrorRate,
                errorRateZScore
            ));
            anomalyDetected = true;
        }
        
        if (anomalyDetected) {
            Map<String, Object> metadata = new HashMap<>();
            metadata.put("z_scores", zScores);
            metadata.put("anomalies", anomalies);
            metadata.put("current_metrics", currentMetrics.toMap());
            metadata.put("baseline_source", baseline.isSystemWide ? "system_wide" : "client_specific");
            metadata.put("z_score_threshold", zScoreThreshold);
            
            logger.warn("Anomaly detected for clientId: {}. Anomalies: {}", clientId, anomalies.keySet());
            
            // Calculate penalty score based on severity of anomalies
            int penaltyScore = calculateAnomalyPenalty(anomalies, zScoreThreshold);
            return createTriggeredResult(penaltyScore, metadata);
        }
        
        return createNoTriggerResult();
    }
    
    /**
     * Calculates current behavior metrics from the request context.
     */
    private BehaviorMetrics calculateCurrentMetrics(SecurityContext context) {
        String clientId = context.getClientId();
        HttpServletRequest request = context.getRequest();
        
        // Get request rate from recent counter (requests in last minute)
        long currentTime = Instant.now().getEpochSecond();
        long windowStart = currentTime - 60;  // Last minute
        String rateKey = String.format("metrics:rate:%s:%d", clientId, windowStart);
        long requestCount = redisService.get(rateKey);
        double requestRate = requestCount > 0 ? requestCount : 1.0;  // At least 1 (current request)
        
        // Get endpoint diversity from recent scan counter (unique endpoints in last hour)
        long hourWindowStart = currentTime - 3600;
        String diversityKey = String.format("metrics:diversity:%s:%d", clientId, hourWindowStart);
        long endpointDiversity = redisService.pfcount(diversityKey);
        if (endpointDiversity == 0) {
            endpointDiversity = 1;  // At least 1 (current endpoint)
        }
        
        // Get payload size from request
        int contentLength = request.getContentLength();
        double payloadSize = contentLength > 0 ? contentLength : 0.0;
        
        // Get error rate from recent counters
        String totalKey = String.format("errors:total:%s:%d", clientId, windowStart);
        String errorKey = String.format("errors:4xx:%s:%d", clientId, windowStart);
        long totalRequests = redisService.get(totalKey);
        long errorRequests = redisService.get(errorKey);
        double errorRate = totalRequests > 0 ? (double) errorRequests / totalRequests : 0.0;
        
        return new BehaviorMetrics(requestRate, endpointDiversity, payloadSize, errorRate);
    }
    
    /**
     * Retrieves client baseline from Redis, or returns system-wide defaults for new clients.
     */
    private ClientBaseline getBaseline(String clientId) {
        String key = String.format("baseline:%s", clientId);
        Map<String, String> baselineData = redisService.hgetAll(key);
        
        if (baselineData.isEmpty()) {
            // New client - use system-wide defaults
            logger.debug("No baseline found for clientId: {}. Using system-wide defaults.", clientId);
            return new ClientBaseline(
                DEFAULT_AVG_REQUEST_RATE,
                DEFAULT_STDDEV_REQUEST_RATE,
                DEFAULT_AVG_ENDPOINT_DIVERSITY,
                DEFAULT_STDDEV_ENDPOINT_DIVERSITY,
                DEFAULT_AVG_PAYLOAD_SIZE,
                DEFAULT_STDDEV_PAYLOAD_SIZE,
                DEFAULT_AVG_ERROR_RATE,
                DEFAULT_STDDEV_ERROR_RATE,
                true  // isSystemWide
            );
        }
        
        // Parse baseline from Redis
        try {
            double avgRequestRate = Double.parseDouble(baselineData.getOrDefault(FIELD_AVG_REQUEST_RATE, String.valueOf(DEFAULT_AVG_REQUEST_RATE)));
            double avgEndpointDiversity = Double.parseDouble(baselineData.getOrDefault(FIELD_AVG_ENDPOINT_DIVERSITY, String.valueOf(DEFAULT_AVG_ENDPOINT_DIVERSITY)));
            double avgPayloadSize = Double.parseDouble(baselineData.getOrDefault(FIELD_AVG_PAYLOAD_SIZE, String.valueOf(DEFAULT_AVG_PAYLOAD_SIZE)));
            double avgErrorRate = Double.parseDouble(baselineData.getOrDefault(FIELD_AVG_ERROR_RATE, String.valueOf(DEFAULT_AVG_ERROR_RATE)));
            
            // For client-specific baselines, use smaller standard deviations (more sensitive)
            return new ClientBaseline(
                avgRequestRate,
                avgRequestRate * 0.5,  // stddev = 50% of mean
                avgEndpointDiversity,
                avgEndpointDiversity * 0.5,
                avgPayloadSize,
                avgPayloadSize * 0.5,
                avgErrorRate,
                avgErrorRate * 0.5,
                false  // isSystemWide
            );
        } catch (NumberFormatException e) {
            logger.warn("Failed to parse baseline for clientId: {}. Using system-wide defaults.", clientId, e);
            return new ClientBaseline(
                DEFAULT_AVG_REQUEST_RATE,
                DEFAULT_STDDEV_REQUEST_RATE,
                DEFAULT_AVG_ENDPOINT_DIVERSITY,
                DEFAULT_STDDEV_ENDPOINT_DIVERSITY,
                DEFAULT_AVG_PAYLOAD_SIZE,
                DEFAULT_STDDEV_PAYLOAD_SIZE,
                DEFAULT_AVG_ERROR_RATE,
                DEFAULT_STDDEV_ERROR_RATE,
                true
            );
        }
    }
    
    /**
     * Calculates z-score: (x - μ) / σ
     */
    private double calculateZScore(double value, double mean, double stddev) {
        if (stddev == 0) {
            return 0.0;  // Avoid division by zero
        }
        return (value - mean) / stddev;
    }
    
    /**
     * Calculates penalty score based on the severity of detected anomalies.
     * Higher z-scores result in higher penalties.
     */
    private int calculateAnomalyPenalty(Map<String, AnomalyDetail> anomalies, double threshold) {
        // Find the maximum z-score across all anomalies
        double maxZScore = anomalies.values().stream()
            .mapToDouble(detail -> Math.abs(detail.zScore))
            .max()
            .orElse(0.0);
        
        // Calculate penalty: base 20, increasing with z-score severity
        // z-score of threshold (e.g., 3.0) = 20 points
        // z-score of 2x threshold (e.g., 6.0) = 40 points
        // z-score of 3x threshold (e.g., 9.0) = 60 points
        double excessRatio = (maxZScore - threshold) / threshold;
        int penalty = (int) (20 + Math.min(40, excessRatio * 20));
        
        return Math.min(60, Math.max(20, penalty));
    }
    
    /**
     * Internal class to hold current behavior metrics.
     */
    private static class BehaviorMetrics {
        final double requestRate;
        final double endpointDiversity;
        final double payloadSize;
        final double errorRate;
        
        BehaviorMetrics(double requestRate, double endpointDiversity, double payloadSize, double errorRate) {
            this.requestRate = requestRate;
            this.endpointDiversity = endpointDiversity;
            this.payloadSize = payloadSize;
            this.errorRate = errorRate;
        }
        
        Map<String, Object> toMap() {
            Map<String, Object> map = new HashMap<>();
            map.put("request_rate", requestRate);
            map.put("endpoint_diversity", endpointDiversity);
            map.put("payload_size", payloadSize);
            map.put("error_rate", errorRate);
            return map;
        }
    }
    
    /**
     * Internal class to hold client baseline with standard deviations.
     */
    private static class ClientBaseline {
        final double avgRequestRate;
        final double stddevRequestRate;
        final double avgEndpointDiversity;
        final double stddevEndpointDiversity;
        final double avgPayloadSize;
        final double stddevPayloadSize;
        final double avgErrorRate;
        final double stddevErrorRate;
        final boolean isSystemWide;
        
        ClientBaseline(double avgRequestRate, double stddevRequestRate,
                      double avgEndpointDiversity, double stddevEndpointDiversity,
                      double avgPayloadSize, double stddevPayloadSize,
                      double avgErrorRate, double stddevErrorRate,
                      boolean isSystemWide) {
            this.avgRequestRate = avgRequestRate;
            this.stddevRequestRate = stddevRequestRate;
            this.avgEndpointDiversity = avgEndpointDiversity;
            this.stddevEndpointDiversity = stddevEndpointDiversity;
            this.avgPayloadSize = avgPayloadSize;
            this.stddevPayloadSize = stddevPayloadSize;
            this.avgErrorRate = avgErrorRate;
            this.stddevErrorRate = stddevErrorRate;
            this.isSystemWide = isSystemWide;
        }
    }
    
    /**
     * Internal class to hold anomaly details.
     */
    private static class AnomalyDetail {
        final double actualValue;
        final double expectedValue;
        final double zScore;
        
        AnomalyDetail(double actualValue, double expectedValue, double zScore) {
            this.actualValue = actualValue;
            this.expectedValue = expectedValue;
            this.zScore = zScore;
        }
        
        @Override
        public String toString() {
            return String.format("actual=%.2f, expected=%.2f, z-score=%.2f", actualValue, expectedValue, zScore);
        }
    }
}
