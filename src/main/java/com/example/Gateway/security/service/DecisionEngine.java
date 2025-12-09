package com.example.Gateway.security.service;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.Decision;
import com.example.Gateway.security.model.DecisionType;
import com.example.Gateway.security.model.SecurityContext;
import com.example.Gateway.security.model.ThreatScore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

/**
 * Decision engine that determines request disposition based on threat scores and blocklist status.
 * Implements threshold-based decision logic: ALLOW, WARN, or BLOCK.
 */
@Service
public class DecisionEngine {
    
    private static final Logger logger = LoggerFactory.getLogger(DecisionEngine.class);
    
    private final BlocklistService blocklistService;
    private final SecurityGatewayProperties properties;
    private final MetricsService metricsService;
    
    public DecisionEngine(BlocklistService blocklistService, 
                         SecurityGatewayProperties properties,
                         MetricsService metricsService) {
        this.blocklistService = blocklistService;
        this.properties = properties;
        this.metricsService = metricsService;
    }
    
    /**
     * Make a decision about how to handle a request based on threat score and blocklist status.
     * 
     * Decision Logic:
     * 1. If clientId is in blocklist -> BLOCK
     * 2. If score >= blockThreshold -> BLOCK (and add to blocklist)
     * 3. If score >= warnThreshold -> WARN
     * 4. Otherwise -> ALLOW
     * 
     * @param context Security context containing request information
     * @param threatScore Calculated threat score for the client
     * @return Decision with type, reason, and headers to add to response
     */
    public Decision makeDecision(SecurityContext context, ThreatScore threatScore) {
        long startTime = System.currentTimeMillis();
        try {
            String clientId = context.getClientId();
            int score = threatScore.getCurrentScore();
            
            // Check blocklist first (fastest path for blocked clients)
            if (blocklistService.isBlocked(clientId)) {
            logger.warn("Client {} is blocklisted, returning BLOCK decision", clientId);
            return new Decision(
                DecisionType.BLOCK,
                "Client is blocklisted",
                new HashMap<>()
            );
        }
        
        int blockThreshold = properties.getScoring().getBlockThreshold();
        int warnThreshold = properties.getScoring().getWarnThreshold();
        
        // Check if score exceeds block threshold
        if (score >= blockThreshold) {
            logger.warn("Client {} threat score {} exceeds block threshold {}, blocking and adding to blocklist", 
                       clientId, score, blockThreshold);
            
            // Add to blocklist with TTL based on score severity
            boolean blocked = blocklistService.blockWithScore(clientId, score, "high threat score");
            
            if (!blocked) {
                logger.error("Failed to add client {} to blocklist, but still returning BLOCK decision", clientId);
            }
            
            return new Decision(
                DecisionType.BLOCK,
                String.format("Threat score %d exceeds threshold %d", score, blockThreshold),
                new HashMap<>()
            );
        }
        
        // Check if score is in warning range
        if (score >= warnThreshold) {
            logger.info("Client {} threat score {} in warning range [{}, {}), returning WARN decision", 
                       clientId, score, warnThreshold, blockThreshold);
            
            Map<String, String> headers = new HashMap<>();
            headers.put("X-Security-Score", String.valueOf(score));
            headers.put("X-Security-Status", "warning");
            
            return new Decision(
                DecisionType.WARN,
                String.format("Threat score %d in warning range", score),
                headers
            );
        }
        
        // Score is below warning threshold - allow
        logger.debug("Client {} threat score {} below warning threshold {}, returning ALLOW decision", 
                    clientId, score, warnThreshold);
        
        Map<String, String> headers = new HashMap<>();
        // Add score header even for ALLOW if score > 0 (for observability)
        if (score > 0) {
            headers.put("X-Security-Score", String.valueOf(score));
        }
        
        return new Decision(
            DecisionType.ALLOW,
            String.format("Threat score %d below warning threshold", score),
            headers
        );
        } finally {
            long duration = System.currentTimeMillis() - startTime;
            metricsService.recordDecisionEngine(duration);
        }
    }
}
