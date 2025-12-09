package com.example.Gateway.jwtFIles;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.service.RedisService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;


/**
 * Enhanced JWT and API Key validation filter.
 * 
 * This filter validates both JWT tokens and API keys, increments failed authentication
 * counters in Redis, and returns appropriate status codes:
 * - 401 Unauthorized for failed JWT validation
 * - 403 Forbidden for failed API key validation
 * 
 * Supports dual credential validation where both JWT and API key are present.
 * In dual credential scenarios, the JWT subject is used as the primary clientId.
 * 
 * Requirements: 10.1, 10.2, 10.3, 10.4, 10.5
 */
@Component
public class JWTFilter extends OncePerRequestFilter {
    
    private static final Logger logger = LoggerFactory.getLogger(JWTFilter.class);
    
    @Autowired
    private JWTUtil jwtUtil;
    
    @Autowired
    private ApiKeyValidator apiKeyValidator;
    
    @Autowired
    private MyUserDetailsService userDetailsService;
    
    @Autowired
    private RedisService redisService;
    
    @Autowired
    private SecurityGatewayProperties properties;
    
    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException
    {
        String jwt = jwtUtil.getTokenFromRequest(request);
        String apiKey = apiKeyValidator.getApiKeyFromRequest(request);
        
        boolean hasJwt = jwt != null;
        boolean hasApiKey = apiKey != null;
        
        // Dual credential validation (both JWT and API key present)
        if (hasJwt && hasApiKey) {
            handleDualCredentials(request, response, filterChain, jwt, apiKey);
            return;
        }
        
        // JWT-only validation
        if (hasJwt) {
            handleJwtValidation(request, response, filterChain, jwt);
            return;
        }
        
        // API key-only validation
        if (hasApiKey) {
            handleApiKeyValidation(request, response, filterChain, apiKey);
            return;
        }
        
        // No credentials present - continue to next filter
        filterChain.doFilter(request, response);
    }
    
    /**
     * Handles dual credential validation (both JWT and API key present).
     * Both credentials must be valid. JWT subject is used as primary clientId.
     * Requirement 10.5
     */
    private void handleDualCredentials(HttpServletRequest request,
                                      HttpServletResponse response,
                                      FilterChain filterChain,
                                      String jwt,
                                      String apiKey) throws ServletException, IOException {
        
        // Validate JWT first
        JWTUtil.ValidationResult jwtResult = jwtUtil.validateTokenWithDetails(jwt);
        if (!jwtResult.isValid()) {
            logger.warn("Dual credential validation failed: Invalid JWT - {}", jwtResult.getMessage());
            incrementFailedAuthCounter(request, "jwt");
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Unauthorized: " + jwtResult.getMessage());
            return;
        }
        
        // Validate API key
        ApiKeyValidator.ValidationResult apiKeyResult = apiKeyValidator.validateApiKeyWithDetails(apiKey);
        if (!apiKeyResult.isValid()) {
            logger.warn("Dual credential validation failed: Invalid API key - {}", apiKeyResult.getMessage());
            incrementFailedAuthCounter(request, "apikey");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.getWriter().write("Forbidden: " + apiKeyResult.getMessage());
            return;
        }
        
        // Both valid - authenticate using JWT subject as primary identity
        try {
            String username = jwtUtil.getUsernameFromJWT(jwt);
            MyUserDetails userDetails = (MyUserDetails) userDetailsService.loadUserByUsername(username);
            UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
            authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(authToken);
            
            logger.debug("Dual credential validation successful for user: {}", username);
        } catch (Exception e) {
            logger.error("Error loading user details during dual credential validation", e);
        }
        
        filterChain.doFilter(request, response);
    }
    
    /**
     * Handles JWT-only validation.
     * Returns 401 Unauthorized on validation failure.
     * Requirement 10.1, 10.3
     */
    private void handleJwtValidation(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain,
                                    String jwt) throws ServletException, IOException {
        
        JWTUtil.ValidationResult result = jwtUtil.validateTokenWithDetails(jwt);
        
        if (result.isValid()) {
            try {
                String username = jwtUtil.getUsernameFromJWT(jwt);
                MyUserDetails userDetails = (MyUserDetails) userDetailsService.loadUserByUsername(username);
                UsernamePasswordAuthenticationToken authToken =
                        new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authToken);
                
                logger.debug("JWT validation successful for user: {}", username);
            } catch (Exception e) {
                logger.error("Error loading user details after JWT validation", e);
            }
            
            filterChain.doFilter(request, response);
        } else {
            // JWT validation failed - return 401 and increment counter
            logger.warn("JWT validation failed: {}", result.getMessage());
            incrementFailedAuthCounter(request, "jwt");
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Unauthorized: " + result.getMessage());
        }
    }
    
    /**
     * Handles API key-only validation.
     * Returns 403 Forbidden on validation failure.
     * Requirement 10.2, 10.4
     */
    private void handleApiKeyValidation(HttpServletRequest request,
                                       HttpServletResponse response,
                                       FilterChain filterChain,
                                       String apiKey) throws ServletException, IOException {
        
        ApiKeyValidator.ValidationResult result = apiKeyValidator.validateApiKeyWithDetails(apiKey);
        
        if (result.isValid()) {
            // API key is valid - continue processing
            // Note: We don't set Spring Security authentication for API keys
            // The clientId will be extracted by ClientIdExtractor as "apikey:{key}"
            logger.debug("API key validation successful");
            filterChain.doFilter(request, response);
        } else {
            // API key validation failed - return 403 and increment counter
            logger.warn("API key validation failed: {}", result.getMessage());
            incrementFailedAuthCounter(request, "apikey");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.getWriter().write("Forbidden: " + result.getMessage());
        }
    }
    
    /**
     * Increments the failed authentication counter in Redis.
     * Uses the same key pattern as FailedLoginDetector for consistency.
     * 
     * @param request HTTP request
     * @param authType Type of authentication that failed ("jwt" or "apikey")
     */
    private void incrementFailedAuthCounter(HttpServletRequest request, String authType) {
        try {
            // Extract clientId from request attributes (set by SecurityGatewayFilter)
            String clientId = (String) request.getAttribute("clientId");
            
            // If clientId not in attributes, try to extract it
            if (clientId == null) {
                clientId = extractClientIdForFailedAuth(request, authType);
            }
            
            if (clientId != null) {
                // Calculate window start time (aligned to window boundary)
                int windowSeconds = properties.getFailedLogin().getWindowSeconds();
                long currentTime = System.currentTimeMillis() / 1000;
                long windowStart = (currentTime / windowSeconds) * windowSeconds;
                
                // Increment counter with same key pattern as FailedLoginDetector
                String key = String.format("failedlogin:%s:%d", clientId, windowStart);
                redisService.increment(key, 1);
                redisService.expire(key, windowSeconds);
                
                logger.debug("Incremented failed auth counter for clientId: {}, authType: {}", clientId, authType);
            }
        } catch (Exception e) {
            logger.error("Error incrementing failed auth counter", e);
            // Don't throw - fail open
        }
    }
    
    /**
     * Extracts clientId for failed authentication scenarios.
     * Uses IP address as fallback since credentials are invalid.
     */
    private String extractClientIdForFailedAuth(HttpServletRequest request, String authType) {
        // For failed auth, we can't trust the credentials, so use IP
        String forwardedFor = request.getHeader("X-Forwarded-For");
        if (forwardedFor != null && !forwardedFor.trim().isEmpty()) {
            return "ip:" + forwardedFor.split(",")[0].trim();
        }
        
        String remoteAddr = request.getRemoteAddr();
        if (remoteAddr != null && !remoteAddr.trim().isEmpty()) {
            return "ip:" + remoteAddr;
        }
        
        return "unknown";
    }
}
