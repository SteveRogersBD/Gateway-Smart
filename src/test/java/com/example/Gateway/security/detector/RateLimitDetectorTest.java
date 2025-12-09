package com.example.Gateway.security.detector;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import com.example.Gateway.security.service.RedisService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RateLimitDetectorTest {
    
    @Mock(lenient = true)
    private RedisService redisService;
    
    @Mock(lenient = true)
    private HttpServletRequest request;
    
    @Mock(lenient = true)
    private HttpServletResponse response;
    
    private SecurityGatewayProperties properties;
    private RateLimitDetector detector;
    
    @BeforeEach
    void setUp() {
        properties = new SecurityGatewayProperties();
        properties.getRateLimit().setEnabled(true);
        properties.getRateLimit().setGlobalLimit(100);
        properties.getRateLimit().setGlobalWindowSeconds(60);
        properties.getRateLimit().setReadLimit(200);
        properties.getRateLimit().setWriteLimit(50);
        properties.getRateLimit().setAuthLimit(10);
        
        detector = new RateLimitDetector(redisService, properties);
    }
    
    @Test
    void testGetDetectorName() {
        assertEquals("RateLimitDetector", detector.getDetectorName());
    }
    
    @Test
    void testIsEnabled() {
        assertTrue(detector.isEnabled());
        
        properties.getRateLimit().setEnabled(false);
        assertFalse(detector.isEnabled());
    }
    
    @Test
    void testDetectWithinLimit() {
        // Setup
        String clientId = "test-client";
        when(request.getMethod()).thenReturn("GET");
        when(request.getRequestURI()).thenReturn("/api/users");
        when(redisService.increment(anyString(), eq(1L))).thenReturn(50L);
        when(redisService.expire(anyString(), anyInt())).thenReturn(true);
        
        SecurityContext context = new SecurityContext(clientId, request, response);
        
        // Execute
        DetectionResult result = detector.detect(context);
        
        // Verify
        assertNotNull(result);
        assertEquals("RateLimitDetector", result.getDetectorName());
        assertFalse(result.isTriggered());
        assertEquals(0, result.getPenaltyScore());
        
        // Verify Redis was called
        verify(redisService, atLeastOnce()).increment(anyString(), eq(1L));
    }
    
    @Test
    void testDetectExceedsGlobalLimit() {
        // Setup
        String clientId = "test-client";
        when(request.getMethod()).thenReturn("GET");
        when(request.getRequestURI()).thenReturn("/api/users");
        when(redisService.increment(anyString(), eq(1L))).thenReturn(101L); // Exceeds limit of 100
        when(redisService.expire(anyString(), anyInt())).thenReturn(true);
        
        SecurityContext context = new SecurityContext(clientId, request, response);
        
        // Execute
        DetectionResult result = detector.detect(context);
        
        // Verify
        assertNotNull(result);
        assertEquals("RateLimitDetector", result.getDetectorName());
        assertTrue(result.isTriggered());
        assertTrue(result.getPenaltyScore() > 0);
        assertTrue(result.getMetadata().containsKey("category"));
        assertEquals("global", result.getMetadata().get("category"));
    }
    
    @Test
    void testDetectExceedsWriteLimit() {
        // Setup
        String clientId = "test-client";
        when(request.getMethod()).thenReturn("POST");
        when(request.getRequestURI()).thenReturn("/api/users");
        
        // Global limit not exceeded
        when(redisService.increment(contains(":global:"), eq(1L))).thenReturn(50L);
        // Write limit exceeded
        when(redisService.increment(contains(":write:"), eq(1L))).thenReturn(51L); // Exceeds limit of 50
        when(redisService.expire(anyString(), anyInt())).thenReturn(true);
        
        SecurityContext context = new SecurityContext(clientId, request, response);
        
        // Execute
        DetectionResult result = detector.detect(context);
        
        // Verify
        assertNotNull(result);
        assertTrue(result.isTriggered());
        assertTrue(result.getPenaltyScore() > 0);
        assertEquals("write", result.getMetadata().get("category"));
    }
    
    @Test
    void testDetectAuthEndpoint() {
        // Setup
        String clientId = "test-client";
        when(request.getMethod()).thenReturn("POST");
        when(request.getRequestURI()).thenReturn("/auth/login");
        
        // Global limit not exceeded
        when(redisService.increment(contains(":global:"), eq(1L))).thenReturn(50L);
        // Auth limit exceeded
        when(redisService.increment(contains(":auth:"), eq(1L))).thenReturn(11L); // Exceeds limit of 10
        when(redisService.expire(anyString(), anyInt())).thenReturn(true);
        
        SecurityContext context = new SecurityContext(clientId, request, response);
        
        // Execute
        DetectionResult result = detector.detect(context);
        
        // Verify
        assertNotNull(result);
        assertTrue(result.isTriggered());
        assertTrue(result.getPenaltyScore() > 0);
        assertEquals("auth", result.getMetadata().get("category"));
    }
    
    @Test
    void testRateLimitHeadersAdded() {
        // Setup
        String clientId = "test-client";
        when(request.getMethod()).thenReturn("GET");
        when(request.getRequestURI()).thenReturn("/api/users");
        when(redisService.increment(anyString(), eq(1L))).thenReturn(95L); // 95% of limit
        when(redisService.expire(anyString(), anyInt())).thenReturn(true);
        
        SecurityContext context = new SecurityContext(clientId, request, response);
        
        // Execute
        detector.detect(context);
        
        // Verify headers were set
        verify(response).setHeader(eq("X-RateLimit-Limit"), anyString());
        verify(response).setHeader(eq("X-RateLimit-Remaining"), anyString());
        verify(response).setHeader(eq("X-RateLimit-Reset"), anyString());
    }
    
    @Test
    void testDetectorDisabled() {
        // Setup
        properties.getRateLimit().setEnabled(false);
        String clientId = "test-client";
        when(request.getMethod()).thenReturn("GET");
        when(request.getRequestURI()).thenReturn("/api/users");
        
        SecurityContext context = new SecurityContext(clientId, request, response);
        
        // Execute
        DetectionResult result = detector.detect(context);
        
        // Verify
        assertNotNull(result);
        assertFalse(result.isTriggered());
        assertEquals(0, result.getPenaltyScore());
        
        // Verify Redis was NOT called
        verify(redisService, never()).increment(anyString(), anyLong());
    }
    
    @Test
    void testRedisFailureFailsOpen() {
        // Setup
        String clientId = "test-client";
        when(request.getMethod()).thenReturn("GET");
        when(request.getRequestURI()).thenReturn("/api/users");
        when(redisService.increment(anyString(), eq(1L))).thenThrow(new RuntimeException("Redis connection failed"));
        
        SecurityContext context = new SecurityContext(clientId, request, response);
        
        // Execute
        DetectionResult result = detector.detect(context);
        
        // Verify - should fail open with no penalty
        assertNotNull(result);
        assertFalse(result.isTriggered());
        assertEquals(0, result.getPenaltyScore());
    }
}
