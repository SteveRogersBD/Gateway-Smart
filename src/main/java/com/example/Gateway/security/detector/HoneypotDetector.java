package com.example.Gateway.security.detector;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Detector that identifies requests to honeypot endpoints.
 * Honeypot endpoints are decoy paths designed to trap malicious actors.
 * Legitimate users should never access these endpoints.
 * Returns a high penalty (80-100) when a honeypot path is accessed.
 */
@Component
public class HoneypotDetector extends BaseDetector {
    
    private final SecurityGatewayProperties properties;
    private final RequestMappingHandlerMapping handlerMapping;
    
    // Compiled patterns for efficient matching
    private final Set<Pattern> honeypotPatterns = new HashSet<>();
    
    // High penalty range for honeypot access
    private static final int MIN_PENALTY = 80;
    private static final int MAX_PENALTY = 100;
    
    public HoneypotDetector(SecurityGatewayProperties properties, 
                           @Qualifier("requestMappingHandlerMapping") RequestMappingHandlerMapping handlerMapping) {
        this.properties = properties;
        this.handlerMapping = handlerMapping;
    }
    
    @PostConstruct
    public void init() {
        // Load and compile honeypot path patterns
        List<String> honeypotPaths = properties.getHoneypot().getPaths();
        
        if (honeypotPaths == null || honeypotPaths.isEmpty()) {
            logger.warn("No honeypot paths configured. HoneypotDetector will not trigger.");
            return;
        }
        
        for (String path : honeypotPaths) {
            if (path == null || path.trim().isEmpty()) {
                continue;
            }
            
            // Convert path pattern to regex
            // Support wildcards: /admin/* matches /admin/anything
            String regexPattern = convertToRegex(path.trim());
            honeypotPatterns.add(Pattern.compile(regexPattern));
            logger.info("Registered honeypot pattern: {} (regex: {})", path, regexPattern);
        }
        
        // Validate that honeypot paths don't conflict with registered routes
        validateNoConflicts();
        
        logger.info("HoneypotDetector initialized with {} patterns", honeypotPatterns.size());
    }
    
    @Override
    public String getDetectorName() {
        return "HoneypotDetector";
    }
    
    @Override
    public boolean isEnabled() {
        return properties.getHoneypot().isEnabled();
    }
    
    @Override
    protected DetectionResult detectInternal(SecurityContext context) {
        HttpServletRequest request = context.getRequest();
        String requestPath = request.getRequestURI();
        
        // Check if the request path matches any honeypot pattern
        for (Pattern pattern : honeypotPatterns) {
            if (pattern.matcher(requestPath).matches()) {
                logger.warn("Honeypot access detected! ClientId: {}, Path: {}, Pattern: {}",
                    context.getClientId(), requestPath, pattern.pattern());
                
                // Create metadata for the detection
                Map<String, Object> metadata = new HashMap<>();
                metadata.put("honeypotPath", requestPath);
                metadata.put("matchedPattern", pattern.pattern());
                metadata.put("method", request.getMethod());
                metadata.put("userAgent", request.getHeader("User-Agent"));
                metadata.put("remoteAddr", request.getRemoteAddr());
                
                // Return high penalty (randomized between 80-100 to make detection harder)
                int penalty = MIN_PENALTY + new Random().nextInt(MAX_PENALTY - MIN_PENALTY + 1);
                
                return createTriggeredResult(penalty, metadata);
            }
        }
        
        return createNoTriggerResult();
    }
    
    /**
     * Converts a path pattern to a regex pattern.
     * Supports wildcards: /admin/* matches /admin/anything
     * 
     * @param path the path pattern (e.g., "/admin", "/admin/*", "/.env")
     * @return regex pattern string
     */
    private String convertToRegex(String path) {
        // Escape special regex characters except *
        String escaped = path
            .replace(".", "\\.")
            .replace("?", "\\?")
            .replace("+", "\\+")
            .replace("(", "\\(")
            .replace(")", "\\)")
            .replace("[", "\\[")
            .replace("]", "\\]")
            .replace("{", "\\{")
            .replace("}", "\\}")
            .replace("^", "\\^")
            .replace("$", "\\$")
            .replace("|", "\\|");
        
        // Convert * to regex wildcard
        // /* at the end means match anything after
        if (escaped.endsWith("/*")) {
            escaped = escaped.substring(0, escaped.length() - 2) + "(/.*)?";
        } else if (escaped.contains("*")) {
            // * in the middle matches any characters
            escaped = escaped.replace("*", ".*");
        }
        
        // Ensure exact match (anchor at start and end)
        return "^" + escaped + "$";
    }
    
    /**
     * Validates that honeypot paths don't conflict with registered Spring MVC routes.
     * Logs warnings if conflicts are detected.
     */
    private void validateNoConflicts() {
        if (handlerMapping == null) {
            logger.warn("RequestMappingHandlerMapping not available. Skipping conflict validation.");
            return;
        }
        
        Map<RequestMappingInfo, HandlerMethod> handlerMethods = handlerMapping.getHandlerMethods();
        Set<String> registeredPaths = new HashSet<>();
        
        // Extract all registered paths
        for (RequestMappingInfo info : handlerMethods.keySet()) {
            if (info.getPathPatternsCondition() != null) {
                info.getPathPatternsCondition().getPatterns()
                    .forEach(pattern -> registeredPaths.add(pattern.getPatternString()));
            }
            if (info.getPatternsCondition() != null) {
                registeredPaths.addAll(info.getPatternsCondition().getPatterns());
            }
        }
        
        // Check for conflicts
        List<String> honeypotPaths = properties.getHoneypot().getPaths();
        for (String honeypotPath : honeypotPaths) {
            if (honeypotPath == null || honeypotPath.trim().isEmpty()) {
                continue;
            }
            
            String normalizedHoneypot = honeypotPath.trim();
            
            for (String registeredPath : registeredPaths) {
                // Check for exact match or pattern overlap
                if (pathsConflict(normalizedHoneypot, registeredPath)) {
                    logger.error("CONFLICT DETECTED: Honeypot path '{}' conflicts with registered route '{}'",
                        normalizedHoneypot, registeredPath);
                    throw new IllegalStateException(
                        String.format("Honeypot path '%s' conflicts with registered route '%s'. " +
                            "Honeypot paths must not overlap with legitimate API routes.",
                            normalizedHoneypot, registeredPath));
                }
            }
        }
        
        logger.info("Honeypot path validation complete. No conflicts detected with {} registered routes.",
            registeredPaths.size());
    }
    
    /**
     * Checks if two paths conflict (exact match or pattern overlap).
     * 
     * @param honeypotPath the honeypot path pattern
     * @param registeredPath the registered Spring MVC path pattern
     * @return true if the paths conflict, false otherwise
     */
    private boolean pathsConflict(String honeypotPath, String registeredPath) {
        // Remove trailing wildcards for comparison
        String honeypotBase = honeypotPath.replaceAll("/\\*+$", "");
        String registeredBase = registeredPath.replaceAll("/\\*+$", "").replaceAll("/\\{[^}]+\\}$", "");
        
        // Exact match
        if (honeypotBase.equals(registeredBase)) {
            return true;
        }
        
        // Check if honeypot is a prefix of registered path
        if (registeredBase.startsWith(honeypotBase + "/")) {
            return true;
        }
        
        // Check if registered is a prefix of honeypot
        if (honeypotBase.startsWith(registeredBase + "/")) {
            return true;
        }
        
        return false;
    }
}
