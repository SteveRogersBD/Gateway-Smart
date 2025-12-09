package com.example.Gateway.security.filter;

import com.example.Gateway.security.model.*;
import com.example.Gateway.security.service.*;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Security Gateway Filter that performs inline threat detection and mitigation.
 * 
 * This filter executes before JWT validation to:
 * - Extract client identifiers
 * - Check blocklist for known threats
 * - Execute threat detectors
 * - Calculate threat scores
 * - Make and enforce security decisions
 * - Publish security events asynchronously
 * 
 * The filter implements fail-open behavior: if errors occur during processing,
 * the request is allowed to proceed and the error is logged.
 * 
 * Requirements: 11.1, 11.2, 11.3, 11.4, 11.5
 */
@Component
@Order(1) // Execute before JWTFilter
public class SecurityGatewayFilter extends OncePerRequestFilter {
    
    private static final Logger logger = LoggerFactory.getLogger(SecurityGatewayFilter.class);
    
    // Request attribute keys for downstream components
    private static final String ATTR_CLIENT_ID = "security.clientId";
    private static final String ATTR_THREAT_SCORE = "security.threatScore";
    private static final String ATTR_DECISION = "security.decision";
    private static final String ATTR_DETECTION_RESULTS = "security.detectionResults";
    
    @Autowired
    private ClientIdExtractor clientIdExtractor;
    
    @Autowired
    private BlocklistService blocklistService;
    
    @Autowired
    private DetectionOrchestrator detectionOrchestrator;
    
    @Autowired
    private ThreatScoringService threatScoringService;
    
    @Autowired
    private DecisionEngine decisionEngine;
    
    @Autowired
    private EventPublisher eventPublisher;
    
    @Autowired
    private MetricsService metricsService;
    
    @Autowired
    private SecurityLogger securityLogger;

    @Override
    protected void doFilterInternal(HttpServletRequest request, 
                                   HttpServletResponse response, 
                                   FilterChain filterChain) 
            throws ServletException, IOException {
        
        // Bypass security checks for admin endpoints (temporary for testing)
        String requestPath = request.getRequestURI();
        if (requestPath.startsWith("/api/admin/blocklist") || requestPath.startsWith("/api/admin/events")) {
            filterChain.doFilter(request, response);
            return;
        }
        
        long startTime = System.currentTimeMillis();
        String clientId = null;
        
        try {
            // Record request metric
            metricsService.recordRequest();
            // Step 1: Extract clientId
            clientId = clientIdExtractor.extractClientId(request);
            logger.debug("Extracted clientId: {} for request: {} {}", 
                        clientId, request.getMethod(), request.getRequestURI());
            
            // Add clientId to request attributes for downstream components
            request.setAttribute(ATTR_CLIENT_ID, clientId);
            
            // Step 2: Check blocklist (fast path for known threats)
            if (blocklistService.isBlocked(clientId)) {
                logger.warn("Blocked request from blocklisted client: {}", clientId);
                handleBlockedRequest(request, response, clientId, "Client is blocklisted");
                return; // Early return - do not proceed to next filter
            }
            
            // Step 3: Create security context
            SecurityContext context = new SecurityContext(clientId, request, response);
            
            // Step 4: Execute all enabled detectors
            List<DetectionResult> detectionResults = detectionOrchestrator.executeDetectors(context);
            logger.debug("Detection completed for client: {} with {} results", 
                        clientId, detectionResults.size());
            
            // Add detection results to request attributes
            request.setAttribute(ATTR_DETECTION_RESULTS, detectionResults);
            
            // Step 5: Calculate threat score
            ThreatScore threatScore = threatScoringService.calculateScore(clientId, detectionResults);
            logger.debug("Threat score calculated for client: {} - score: {}", 
                        clientId, threatScore.getCurrentScore());
            
            // Add threat score to request attributes
            request.setAttribute(ATTR_THREAT_SCORE, threatScore);
            
            // Step 6: Make decision
            Decision decision = decisionEngine.makeDecision(context, threatScore);
            logger.debug("Decision made for client: {} - type: {}", 
                        clientId, decision.getType());
            
            // Add decision to request attributes
            request.setAttribute(ATTR_DECISION, decision);
            
            // Record decision metric
            metricsService.recordDecision(decision.getType());
            
            // Step 7: Enforce decision
            switch (decision.getType()) {
                case BLOCK:
                    securityLogger.logBlock(clientId, decision, threatScore, request.getRequestURI());
                    handleBlockedRequest(request, response, clientId, decision.getReason());
                    return; // Early return - do not proceed to next filter
                    
                case WARN:
                    securityLogger.logWarn(clientId, decision, threatScore, request.getRequestURI());
                    // Add warning headers to response
                    addSecurityHeaders(response, decision);
                    publishSecurityEvent(clientId, request, threatScore, decision, detectionResults, "DETECTION");
                    break;
                    
                case ALLOW:
                    securityLogger.logAllow(clientId, threatScore, request.getRequestURI());
                    // Add informational headers if score > 0
                    if (threatScore.getCurrentScore() > 0) {
                        addSecurityHeaders(response, decision);
                    }
                    break;
            }
            
            // Log detection if any detectors triggered
            if (detectionResults.stream().anyMatch(DetectionResult::isTriggered)) {
                securityLogger.logDetection(clientId, detectionResults, threatScore);
            }
            
            // Step 8: Continue filter chain
            filterChain.doFilter(request, response);
            
            // Record filter execution time
            long duration = System.currentTimeMillis() - startTime;
            metricsService.recordFilterExecution(duration);
            
        } catch (Exception e) {
            // Fail-open: log error and allow request to proceed
            securityLogger.logFilterError(clientId, request.getRequestURI(), e);
            
            // Continue filter chain despite error
            filterChain.doFilter(request, response);
            
            // Record filter execution time even on error
            long duration = System.currentTimeMillis() - startTime;
            metricsService.recordFilterExecution(duration);
        }
    }
    
    /**
     * Handle blocked requests by returning 403 and publishing event.
     */
    private void handleBlockedRequest(HttpServletRequest request, 
                                      HttpServletResponse response, 
                                      String clientId, 
                                      String reason) throws IOException {
        logger.warn("Blocking request from client: {} - reason: {}", clientId, reason);
        
        // Publish block event before sending response
        ThreatScore threatScore = threatScoringService.getCurrentScore(clientId);
        if (threatScore == null) {
            // Create a default threat score if not available
            threatScore = new ThreatScore(clientId, 100, null, 
                                         java.time.Instant.now(), 
                                         java.time.Instant.now().plusSeconds(3600));
        }
        
        Decision blockDecision = new Decision(DecisionType.BLOCK, reason, null);
        publishSecurityEvent(clientId, request, threatScore, blockDecision, null, "BLOCK");
        
        // Send 403 Forbidden response
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json");
        response.getWriter().write(String.format(
            "{\"error\":\"Forbidden\",\"message\":\"%s\",\"clientId\":\"%s\"}", 
            reason, clientId));
        response.getWriter().flush();
    }
    
    /**
     * Add security headers to response based on decision.
     */
    private void addSecurityHeaders(HttpServletResponse response, Decision decision) {
        if (decision.getHeaders() != null) {
            decision.getHeaders().forEach(response::addHeader);
        }
    }
    
    /**
     * Publish security event asynchronously.
     */
    private void publishSecurityEvent(String clientId, 
                                      HttpServletRequest request, 
                                      ThreatScore threatScore, 
                                      Decision decision,
                                      List<DetectionResult> detectionResults,
                                      String eventType) {
        try {
            SecurityEvent event = new SecurityEvent(
                java.util.UUID.randomUUID().toString(),
                eventType,
                clientId,
                java.time.Instant.now(),
                threatScore.getCurrentScore(),
                request.getMethod(),
                request.getRequestURI(),
                getClientIp(request),
                request.getHeader("User-Agent"),
                convertDetectionResults(detectionResults),
                decision.getType().name()
            );
            
            eventPublisher.publishAsync(event);
        } catch (Exception e) {
            // Don't let event publishing errors affect request processing
            logger.error("Failed to publish security event for client: {}", clientId, e);
        }
    }
    
    /**
     * Convert detection results to map for event publishing.
     */
    private java.util.Map<String, Object> convertDetectionResults(List<DetectionResult> results) {
        if (results == null) {
            return new java.util.HashMap<>();
        }
        
        java.util.Map<String, Object> resultMap = new java.util.HashMap<>();
        for (DetectionResult result : results) {
            if (result.isTriggered()) {
                java.util.Map<String, Object> detectorData = new java.util.HashMap<>();
                detectorData.put("penaltyScore", result.getPenaltyScore());
                detectorData.put("triggered", result.isTriggered());
                detectorData.put("metadata", result.getMetadata());
                resultMap.put(result.getDetectorName(), detectorData);
            }
        }
        return resultMap;
    }
    
    /**
     * Extract client IP address from request, considering X-Forwarded-For header.
     */
    private String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            // Take first IP in the chain
            return xForwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
