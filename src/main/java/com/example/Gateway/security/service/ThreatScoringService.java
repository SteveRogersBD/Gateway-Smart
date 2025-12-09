package com.example.Gateway.security.service;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.ThreatScore;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Service for calculating and managing threat scores for clients.
 * Implements weighted score calculation with time-based decay.
 */
@Service
public class ThreatScoringService {
    
    private static final Logger logger = LoggerFactory.getLogger(ThreatScoringService.class);
    private static final String SCORE_KEY_PREFIX = "threatscore:";
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    private final ObjectMapper objectMapper;
    private final MetricsService metricsService;
    
    public ThreatScoringService(RedisService redisService, 
                               SecurityGatewayProperties properties,
                               ObjectMapper objectMapper,
                               MetricsService metricsService) {
        this.redisService = redisService;
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.metricsService = metricsService;
    }
    
    /**
     * Calculate threat score from detection results, applying decay to previous score.
     * 
     * @param clientId Client identifier
     * @param results List of detection results from all detectors
     * @return Calculated threat score with contributions
     */
    public ThreatScore calculateScore(String clientId, List<DetectionResult> results) {
        long startTime = System.currentTimeMillis();
        try {
            logger.debug("Calculating threat score for client: {}", clientId);
            
            // Retrieve previous score if exists
            ThreatScore previousScore = getCurrentScore(clientId);
        int decayedPreviousScore = 0;
        
        if (previousScore != null) {
            // Apply decay based on time elapsed
            decayedPreviousScore = applyDecay(previousScore);
            logger.debug("Previous score for {}: {}, decayed to: {}", 
                clientId, previousScore.getCurrentScore(), decayedPreviousScore);
        }
        
        // Calculate weighted penalties from current detection results
        Map<String, Integer> detectorContributions = new HashMap<>();
        int weightedPenalties = 0;
        
        for (DetectionResult result : results) {
            if (result.isTriggered() && result.getPenaltyScore() > 0) {
                double weight = getWeightForDetector(result.getDetectorName());
                int weightedPenalty = (int) Math.round(result.getPenaltyScore() * weight);
                detectorContributions.put(result.getDetectorName(), weightedPenalty);
                weightedPenalties += weightedPenalty;
                
                logger.debug("Detector {} contributed: penalty={}, weight={}, weighted={}",
                    result.getDetectorName(), result.getPenaltyScore(), weight, weightedPenalty);
            }
        }
        
        // Calculate new score: decayed previous + weighted penalties, capped at 100
        int newScore = Math.min(100, decayedPreviousScore + weightedPenalties);
        
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(properties.getScoring().getTtlSeconds());
        
        ThreatScore threatScore = new ThreatScore(
            clientId,
            newScore,
            previousScore != null ? previousScore.getCurrentScore() : 0,
            detectorContributions,
            now,
            expiresAt
        );
        
        // Store in Redis
        updateScore(clientId, threatScore);
        
        logger.info("Calculated threat score for {}: {} (previous: {}, decay: {}, new penalties: {})",
            clientId, newScore, 
            previousScore != null ? previousScore.getCurrentScore() : 0,
            decayedPreviousScore, weightedPenalties);
        
        return threatScore;
        } finally {
            long duration = System.currentTimeMillis() - startTime;
            metricsService.recordThreatScoring(duration);
        }
    }
    
    /**
     * Retrieve current threat score for a client from Redis.
     * 
     * @param clientId Client identifier
     * @return Current threat score, or null if not found or expired
     */
    public ThreatScore getCurrentScore(String clientId) {
        String key = SCORE_KEY_PREFIX + clientId;
        Map<String, String> scoreData = redisService.hgetAll(key);
        
        if (scoreData.isEmpty()) {
            logger.debug("No existing threat score found for client: {}", clientId);
            return null;
        }
        
        try {
            int score = Integer.parseInt(scoreData.get("score"));
            Instant calculatedAt = Instant.parse(scoreData.get("calculatedAt"));
            Instant expiresAt = Instant.parse(scoreData.get("expiresAt"));
            
            // Check if score has expired
            if (Instant.now().isAfter(expiresAt)) {
                logger.debug("Threat score for {} has expired", clientId);
                redisService.delete(key);
                return null;
            }
            
            // Parse detector contributions
            Map<String, Integer> contributions = new HashMap<>();
            String contributionsJson = scoreData.get("detectorContributions");
            if (contributionsJson != null && !contributionsJson.isEmpty()) {
                contributions = objectMapper.readValue(contributionsJson, 
                    objectMapper.getTypeFactory().constructMapType(Map.class, String.class, Integer.class));
            }
            
            return new ThreatScore(clientId, score, contributions, calculatedAt, expiresAt);
            
        } catch (Exception e) {
            logger.error("Error parsing threat score for client {}: {}", clientId, e.getMessage());
            return null;
        }
    }
    
    /**
     * Store threat score in Redis with TTL.
     * 
     * @param clientId Client identifier
     * @param score Threat score to store
     */
    public void updateScore(String clientId, ThreatScore score) {
        String key = SCORE_KEY_PREFIX + clientId;
        
        try {
            // Store score data in hash
            redisService.hset(key, "score", String.valueOf(score.getCurrentScore()));
            redisService.hset(key, "calculatedAt", score.getCalculatedAt().toString());
            redisService.hset(key, "expiresAt", score.getExpiresAt().toString());
            
            // Store detector contributions as JSON
            String contributionsJson = objectMapper.writeValueAsString(score.getDetectorContributions());
            redisService.hset(key, "detectorContributions", contributionsJson);
            
            // Set TTL on the key
            int ttl = properties.getScoring().getTtlSeconds();
            redisService.expire(key, ttl);
            
            logger.debug("Stored threat score for {} in Redis with TTL {}s", clientId, ttl);
            
        } catch (JsonProcessingException e) {
            logger.error("Error serializing detector contributions for client {}: {}", 
                clientId, e.getMessage());
        }
    }
    
    /**
     * Apply exponential decay to previous score based on time elapsed.
     * Formula: decayedScore = previousScore * e^(-λt)
     * 
     * @param previousScore Previous threat score
     * @return Decayed score value
     */
    private int applyDecay(ThreatScore previousScore) {
        double lambda = properties.getScoring().getDecayLambda();
        Duration elapsed = Duration.between(previousScore.getCalculatedAt(), Instant.now());
        double elapsedSeconds = elapsed.getSeconds();
        
        // Apply exponential decay: score * e^(-λt)
        double decayFactor = Math.exp(-lambda * elapsedSeconds);
        int decayedScore = (int) Math.round(previousScore.getCurrentScore() * decayFactor);
        
        logger.debug("Applying decay: lambda={}, elapsed={}s, factor={}, original={}, decayed={}",
            lambda, elapsedSeconds, decayFactor, previousScore.getCurrentScore(), decayedScore);
        
        return decayedScore;
    }
    
    /**
     * Get the configured weight for a detector by name.
     * 
     * @param detectorName Name of the detector
     * @return Weight value (0.0 to 1.0)
     */
    private double getWeightForDetector(String detectorName) {
        SecurityGatewayProperties.Weights weights = properties.getWeights();
        
        return switch (detectorName.toLowerCase()) {
            case "honeypot", "honeypotdetector" -> weights.getHoneypot();
            case "failedlogin", "failedlogindetector" -> weights.getFailedLogin();
            case "endpointscan", "endpointscandetector" -> weights.getEndpointScan();
            case "ratelimit", "ratelimitdetector" -> weights.getRateLimit();
            case "spam", "spamdetector" -> weights.getSpam();
            case "errorrate", "errorratedetector" -> weights.getErrorRate();
            case "anomaly", "anomalydetector" -> weights.getAnomaly();
            default -> {
                logger.warn("Unknown detector name: {}, using default weight 0.5", detectorName);
                yield 0.5;
            }
        };
    }
}
