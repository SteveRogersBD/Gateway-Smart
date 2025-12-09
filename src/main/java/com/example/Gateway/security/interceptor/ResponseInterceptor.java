package com.example.Gateway.security.interceptor;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.service.RedisService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Response interceptor that tracks error rates and failed login attempts.
 * Executes after request processing to update Redis counters based on response status.
 * 
 * Implements non-blocking error handling - failures are logged but don't affect the response.
 */
@Component
public class ResponseInterceptor implements HandlerInterceptor {
    
    private static final Logger logger = LoggerFactory.getLogger(ResponseInterceptor.class);
    
    private static final String CLIENT_ID_ATTRIBUTE = "security.clientId";
    
    private final RedisService redisService;
    private final SecurityGatewayProperties properties;
    
    public ResponseInterceptor(RedisService redisService, SecurityGatewayProperties properties) {
        this.redisService = redisService;
        this.properties = properties;
    }
    
    @Override
    public void afterCompletion(HttpServletRequest request, 
                               HttpServletResponse response, 
                               Object handler, 
                               @Nullable Exception ex) {
        try {
            // Extract clientId from request attributes (set by SecurityGatewayFilter)
            String clientId = (String) request.getAttribute(CLIENT_ID_ATTRIBUTE);
            
            if (clientId == null) {
                // No clientId available, skip tracking
                logger.debug("No clientId found in request attributes, skipping response tracking");
                return;
            }
            
            int statusCode = response.getStatus();
            long currentWindow = getCurrentWindow();
            
            // Track total requests
            updateTotalRequestCounter(clientId, currentWindow);
            
            // Track error responses
            if (statusCode >= 400 && statusCode < 500) {
                update4xxErrorCounter(clientId, currentWindow);
            } else if (statusCode >= 500 && statusCode < 600) {
                update5xxErrorCounter(clientId, currentWindow);
            }
            
            // Track failed login attempts (401 responses from auth endpoints)
            if (statusCode == 401 && isAuthEndpoint(request)) {
                updateFailedLoginCounter(clientId, currentWindow);
            }
            
        } catch (Exception e) {
            // Non-blocking error handling: log and continue
            logger.error("Error in ResponseInterceptor, continuing without tracking", e);
        }
    }
    
    /**
     * Get the current time window for sliding window counters.
     * Uses error rate window as the base window for tracking.
     */
    private long getCurrentWindow() {
        int windowSeconds = properties.getErrorRate().getWindowSeconds();
        return System.currentTimeMillis() / 1000 / windowSeconds;
    }
    
    /**
     * Update total request counter for error rate calculation.
     */
    private void updateTotalRequestCounter(String clientId, long window) {
        try {
            String key = String.format("errors:total:%s:%d", clientId, window);
            redisService.increment(key, 1);
            redisService.expire(key, properties.getErrorRate().getWindowSeconds());
        } catch (Exception e) {
            logger.error("Failed to update total request counter for clientId: {}", clientId, e);
        }
    }
    
    /**
     * Update 4xx error counter.
     */
    private void update4xxErrorCounter(String clientId, long window) {
        try {
            String key = String.format("errors:4xx:%s:%d", clientId, window);
            redisService.increment(key, 1);
            redisService.expire(key, properties.getErrorRate().getWindowSeconds());
        } catch (Exception e) {
            logger.error("Failed to update 4xx error counter for clientId: {}", clientId, e);
        }
    }
    
    /**
     * Update 5xx error counter.
     */
    private void update5xxErrorCounter(String clientId, long window) {
        try {
            String key = String.format("errors:5xx:%s:%d", clientId, window);
            redisService.increment(key, 1);
            redisService.expire(key, properties.getErrorRate().getWindowSeconds());
        } catch (Exception e) {
            logger.error("Failed to update 5xx error counter for clientId: {}", clientId, e);
        }
    }
    
    /**
     * Update failed login counter for 401 responses from auth endpoints.
     */
    private void updateFailedLoginCounter(String clientId, long window) {
        try {
            // Use failed login window for this counter
            long failedLoginWindow = System.currentTimeMillis() / 1000 / properties.getFailedLogin().getWindowSeconds();
            String key = String.format("failedlogin:%s:%d", clientId, failedLoginWindow);
            redisService.increment(key, 1);
            redisService.expire(key, properties.getFailedLogin().getWindowSeconds());
        } catch (Exception e) {
            logger.error("Failed to update failed login counter for clientId: {}", clientId, e);
        }
    }
    
    /**
     * Check if the request is to an authentication endpoint.
     * Auth endpoints include: /login, /auth, /token, /api/auth
     */
    private boolean isAuthEndpoint(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.contains("/login") || 
               path.contains("/auth") || 
               path.contains("/token") ||
               path.matches(".*/api/auth.*");
    }
}
