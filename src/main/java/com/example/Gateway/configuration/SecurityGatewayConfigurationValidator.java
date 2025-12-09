package com.example.Gateway.configuration;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Validates Security Gateway configuration at startup.
 * Ensures all threshold values are positive and within valid ranges,
 * required properties are present, and honeypot paths don't conflict with routes.
 * Fails fast with clear error messages on invalid configuration.
 */
@Component
public class SecurityGatewayConfigurationValidator implements ApplicationListener<ApplicationReadyEvent> {
    
    private static final Logger logger = LoggerFactory.getLogger(SecurityGatewayConfigurationValidator.class);
    
    private final SecurityGatewayProperties properties;
    private final RequestMappingHandlerMapping requestMappingHandlerMapping;
    
    public SecurityGatewayConfigurationValidator(
            SecurityGatewayProperties properties,
            RequestMappingHandlerMapping requestMappingHandlerMapping) {
        this.properties = properties;
        this.requestMappingHandlerMapping = requestMappingHandlerMapping;
    }
    
    @Override
    public void onApplicationEvent(ApplicationReadyEvent event) {
        logger.info("Validating Security Gateway configuration...");
        
        List<String> errors = new ArrayList<>();
        
        // Validate scoring configuration
        validateScoringConfiguration(errors);
        
        // Validate weights configuration
        validateWeightsConfiguration(errors);
        
        // Validate rate limit configuration
        validateRateLimitConfiguration(errors);
        
        // Validate scan configuration
        validateScanConfiguration(errors);
        
        // Validate failed login configuration
        validateFailedLoginConfiguration(errors);
        
        // Validate spam configuration
        validateSpamConfiguration(errors);
        
        // Validate error rate configuration
        validateErrorRateConfiguration(errors);
        
        // Validate anomaly configuration
        validateAnomalyConfiguration(errors);
        
        // Validate blocklist configuration
        validateBlocklistConfiguration(errors);
        
        // Validate honeypot configuration and check for route conflicts
        validateHoneypotConfiguration(errors);
        
        // If there are any errors, fail fast
        if (!errors.isEmpty()) {
            String errorMessage = buildErrorMessage(errors);
            logger.error("Security Gateway configuration validation failed:\n{}", errorMessage);
            throw new IllegalStateException("Security Gateway configuration validation failed. See logs for details.");
        }
        
        logger.info("Security Gateway configuration validation passed successfully.");
    }
    
    private void validateScoringConfiguration(List<String> errors) {
        SecurityGatewayProperties.Scoring scoring = properties.getScoring();
        
        if (scoring.getBlockThreshold() <= 0 || scoring.getBlockThreshold() > 100) {
            errors.add("security.gateway.scoring.block-threshold must be between 1 and 100, got: " + scoring.getBlockThreshold());
        }
        
        if (scoring.getWarnThreshold() <= 0 || scoring.getWarnThreshold() > 100) {
            errors.add("security.gateway.scoring.warn-threshold must be between 1 and 100, got: " + scoring.getWarnThreshold());
        }
        
        if (scoring.getWarnThreshold() >= scoring.getBlockThreshold()) {
            errors.add("security.gateway.scoring.warn-threshold (" + scoring.getWarnThreshold() + 
                      ") must be less than block-threshold (" + scoring.getBlockThreshold() + ")");
        }
        
        if (scoring.getDecayLambda() < 0) {
            errors.add("security.gateway.scoring.decay-lambda must be non-negative, got: " + scoring.getDecayLambda());
        }
        
        if (scoring.getTtlSeconds() <= 0) {
            errors.add("security.gateway.scoring.ttl-seconds must be positive, got: " + scoring.getTtlSeconds());
        }
    }
    
    private void validateWeightsConfiguration(List<String> errors) {
        SecurityGatewayProperties.Weights weights = properties.getWeights();
        
        validateWeight("honeypot", weights.getHoneypot(), errors);
        validateWeight("failed-login", weights.getFailedLogin(), errors);
        validateWeight("endpoint-scan", weights.getEndpointScan(), errors);
        validateWeight("rate-limit", weights.getRateLimit(), errors);
        validateWeight("spam", weights.getSpam(), errors);
        validateWeight("error-rate", weights.getErrorRate(), errors);
        validateWeight("anomaly", weights.getAnomaly(), errors);
    }
    
    private void validateWeight(String name, double weight, List<String> errors) {
        if (weight < 0 || weight > 1.0) {
            errors.add("security.gateway.weights." + name + " must be between 0 and 1.0, got: " + weight);
        }
    }
    
    private void validateRateLimitConfiguration(List<String> errors) {
        SecurityGatewayProperties.RateLimit rateLimit = properties.getRateLimit();
        
        if (!rateLimit.isEnabled()) {
            return; // Skip validation if disabled
        }
        
        if (rateLimit.getGlobalLimit() <= 0) {
            errors.add("security.gateway.rate-limit.global-limit must be positive, got: " + rateLimit.getGlobalLimit());
        }
        
        if (rateLimit.getGlobalWindowSeconds() <= 0) {
            errors.add("security.gateway.rate-limit.global-window-seconds must be positive, got: " + rateLimit.getGlobalWindowSeconds());
        }
        
        if (rateLimit.getReadLimit() <= 0) {
            errors.add("security.gateway.rate-limit.read-limit must be positive, got: " + rateLimit.getReadLimit());
        }
        
        if (rateLimit.getWriteLimit() <= 0) {
            errors.add("security.gateway.rate-limit.write-limit must be positive, got: " + rateLimit.getWriteLimit());
        }
        
        if (rateLimit.getAuthLimit() <= 0) {
            errors.add("security.gateway.rate-limit.auth-limit must be positive, got: " + rateLimit.getAuthLimit());
        }
    }
    
    private void validateScanConfiguration(List<String> errors) {
        SecurityGatewayProperties.Scan scan = properties.getScan();
        
        if (!scan.isEnabled()) {
            return; // Skip validation if disabled
        }
        
        if (scan.getThreshold() <= 0) {
            errors.add("security.gateway.scan.threshold must be positive, got: " + scan.getThreshold());
        }
        
        if (scan.getWindowSeconds() <= 0) {
            errors.add("security.gateway.scan.window-seconds must be positive, got: " + scan.getWindowSeconds());
        }
    }
    
    private void validateFailedLoginConfiguration(List<String> errors) {
        SecurityGatewayProperties.FailedLogin failedLogin = properties.getFailedLogin();
        
        if (!failedLogin.isEnabled()) {
            return; // Skip validation if disabled
        }
        
        if (failedLogin.getThreshold() <= 0) {
            errors.add("security.gateway.failed-login.threshold must be positive, got: " + failedLogin.getThreshold());
        }
        
        if (failedLogin.getWindowSeconds() <= 0) {
            errors.add("security.gateway.failed-login.window-seconds must be positive, got: " + failedLogin.getWindowSeconds());
        }
    }
    
    private void validateSpamConfiguration(List<String> errors) {
        SecurityGatewayProperties.Spam spam = properties.getSpam();
        
        if (!spam.isEnabled()) {
            return; // Skip validation if disabled
        }
        
        if (spam.getPostThreshold() <= 0) {
            errors.add("security.gateway.spam.post-threshold must be positive, got: " + spam.getPostThreshold());
        }
        
        if (spam.getDeleteThreshold() <= 0) {
            errors.add("security.gateway.spam.delete-threshold must be positive, got: " + spam.getDeleteThreshold());
        }
        
        if (spam.getWindowSeconds() <= 0) {
            errors.add("security.gateway.spam.window-seconds must be positive, got: " + spam.getWindowSeconds());
        }
    }
    
    private void validateErrorRateConfiguration(List<String> errors) {
        SecurityGatewayProperties.ErrorRate errorRate = properties.getErrorRate();
        
        if (!errorRate.isEnabled()) {
            return; // Skip validation if disabled
        }
        
        if (errorRate.getThresholdPercent() <= 0 || errorRate.getThresholdPercent() > 100) {
            errors.add("security.gateway.error-rate.threshold-percent must be between 0 and 100, got: " + errorRate.getThresholdPercent());
        }
        
        if (errorRate.getWindowSeconds() <= 0) {
            errors.add("security.gateway.error-rate.window-seconds must be positive, got: " + errorRate.getWindowSeconds());
        }
        
        // Validate specific error code range thresholds
        if (errorRate.getThreshold400_403Percent() <= 0 || errorRate.getThreshold400_403Percent() > 100) {
            errors.add("security.gateway.error-rate.threshold-400-403-percent must be between 0 and 100, got: " + errorRate.getThreshold400_403Percent());
        }
        
        if (errorRate.getThreshold404Percent() <= 0 || errorRate.getThreshold404Percent() > 100) {
            errors.add("security.gateway.error-rate.threshold-404-percent must be between 0 and 100, got: " + errorRate.getThreshold404Percent());
        }
        
        if (errorRate.getThreshold429Percent() <= 0 || errorRate.getThreshold429Percent() > 100) {
            errors.add("security.gateway.error-rate.threshold-429-percent must be between 0 and 100, got: " + errorRate.getThreshold429Percent());
        }
        
        if (errorRate.getThreshold500_503Percent() <= 0 || errorRate.getThreshold500_503Percent() > 100) {
            errors.add("security.gateway.error-rate.threshold-500-503-percent must be between 0 and 100, got: " + errorRate.getThreshold500_503Percent());
        }
    }
    
    private void validateAnomalyConfiguration(List<String> errors) {
        SecurityGatewayProperties.Anomaly anomaly = properties.getAnomaly();
        
        if (!anomaly.isEnabled()) {
            return; // Skip validation if disabled
        }
        
        if (anomaly.getZScoreThreshold() <= 0) {
            errors.add("security.gateway.anomaly.z-score-threshold must be positive, got: " + anomaly.getZScoreThreshold());
        }
        
        if (anomaly.getBaselineWindowDays() <= 0) {
            errors.add("security.gateway.anomaly.baseline-window-days must be positive, got: " + anomaly.getBaselineWindowDays());
        }
    }
    
    private void validateBlocklistConfiguration(List<String> errors) {
        SecurityGatewayProperties.Blocklist blocklist = properties.getBlocklist();
        
        if (blocklist.getTtlHigh() <= 0) {
            errors.add("security.gateway.blocklist.ttl-high must be positive, got: " + blocklist.getTtlHigh());
        }
        
        if (blocklist.getTtlMedium() <= 0) {
            errors.add("security.gateway.blocklist.ttl-medium must be positive, got: " + blocklist.getTtlMedium());
        }
        
        if (blocklist.getTtlLow() <= 0) {
            errors.add("security.gateway.blocklist.ttl-low must be positive, got: " + blocklist.getTtlLow());
        }
        
        if (blocklist.getTtlMinimal() <= 0) {
            errors.add("security.gateway.blocklist.ttl-minimal must be positive, got: " + blocklist.getTtlMinimal());
        }
        
        // Validate TTL ordering (high > medium > low > minimal)
        if (blocklist.getTtlHigh() <= blocklist.getTtlMedium()) {
            errors.add("security.gateway.blocklist.ttl-high (" + blocklist.getTtlHigh() + 
                      ") must be greater than ttl-medium (" + blocklist.getTtlMedium() + ")");
        }
        
        if (blocklist.getTtlMedium() <= blocklist.getTtlLow()) {
            errors.add("security.gateway.blocklist.ttl-medium (" + blocklist.getTtlMedium() + 
                      ") must be greater than ttl-low (" + blocklist.getTtlLow() + ")");
        }
        
        if (blocklist.getTtlLow() <= blocklist.getTtlMinimal()) {
            errors.add("security.gateway.blocklist.ttl-low (" + blocklist.getTtlLow() + 
                      ") must be greater than ttl-minimal (" + blocklist.getTtlMinimal() + ")");
        }
    }
    
    private void validateHoneypotConfiguration(List<String> errors) {
        SecurityGatewayProperties.Honeypot honeypot = properties.getHoneypot();
        
        if (!honeypot.isEnabled()) {
            return; // Skip validation if disabled
        }
        
        if (honeypot.getPaths() == null || honeypot.getPaths().isEmpty()) {
            errors.add("security.gateway.honeypot.paths must not be empty when honeypot is enabled");
            return;
        }
        
        // Get all registered routes
        Map<RequestMappingInfo, HandlerMethod> handlerMethods = requestMappingHandlerMapping.getHandlerMethods();
        
        // Check each honeypot path for conflicts with registered routes
        for (String honeypotPath : honeypot.getPaths()) {
            if (honeypotPath == null || honeypotPath.trim().isEmpty()) {
                errors.add("security.gateway.honeypot.paths contains empty or null path");
                continue;
            }
            
            // Check if honeypot path conflicts with any registered route
            for (RequestMappingInfo mappingInfo : handlerMethods.keySet()) {
                Set<String> patterns = mappingInfo.getPatternValues();
                
                for (String pattern : patterns) {
                    if (pathsConflict(honeypotPath, pattern)) {
                        errors.add("Honeypot path '" + honeypotPath + "' conflicts with registered route: " + pattern);
                    }
                }
            }
        }
    }
    
    /**
     * Check if a honeypot path conflicts with a registered route pattern.
     * A conflict occurs if the paths are identical or if one is a prefix of the other.
     */
    private boolean pathsConflict(String honeypotPath, String routePattern) {
        // Normalize paths (remove trailing slashes)
        String normalizedHoneypot = honeypotPath.endsWith("/") && honeypotPath.length() > 1 
                ? honeypotPath.substring(0, honeypotPath.length() - 1) 
                : honeypotPath;
        String normalizedRoute = routePattern.endsWith("/") && routePattern.length() > 1 
                ? routePattern.substring(0, routePattern.length() - 1) 
                : routePattern;
        
        // Exact match
        if (normalizedHoneypot.equals(normalizedRoute)) {
            return true;
        }
        
        // Check if honeypot is a prefix of route or vice versa
        // This catches cases like /admin conflicting with /admin/users
        if (normalizedHoneypot.startsWith(normalizedRoute + "/") || 
            normalizedRoute.startsWith(normalizedHoneypot + "/")) {
            return true;
        }
        
        return false;
    }
    
    private String buildErrorMessage(List<String> errors) {
        StringBuilder sb = new StringBuilder();
        sb.append("Configuration validation failed with ").append(errors.size()).append(" error(s):\n");
        for (int i = 0; i < errors.size(); i++) {
            sb.append("  ").append(i + 1).append(". ").append(errors.get(i)).append("\n");
        }
        return sb.toString();
    }
}
