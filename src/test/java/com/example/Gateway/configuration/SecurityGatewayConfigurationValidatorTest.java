package com.example.Gateway.configuration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class SecurityGatewayConfigurationValidatorTest {
    
    private SecurityGatewayProperties properties;
    private RequestMappingHandlerMapping requestMappingHandlerMapping;
    private SecurityGatewayConfigurationValidator validator;
    
    @BeforeEach
    void setUp() {
        properties = new SecurityGatewayProperties();
        requestMappingHandlerMapping = mock(RequestMappingHandlerMapping.class);
        
        // Mock empty handler methods by default
        when(requestMappingHandlerMapping.getHandlerMethods()).thenReturn(new HashMap<>());
        
        validator = new SecurityGatewayConfigurationValidator(properties, requestMappingHandlerMapping);
    }
    
    @Test
    void testValidConfiguration() {
        // Default configuration should be valid
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        assertDoesNotThrow(() -> validator.onApplicationEvent(event));
    }
    
    @Test
    void testInvalidBlockThreshold() {
        properties.getScoring().setBlockThreshold(0);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidBlockThresholdTooHigh() {
        properties.getScoring().setBlockThreshold(101);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testWarnThresholdGreaterThanBlockThreshold() {
        properties.getScoring().setWarnThreshold(90);
        properties.getScoring().setBlockThreshold(80);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testNegativeDecayLambda() {
        properties.getScoring().setDecayLambda(-0.1);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidWeight() {
        properties.getWeights().setHoneypot(1.5);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testNegativeWeight() {
        properties.getWeights().setAnomaly(-0.5);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidRateLimitConfiguration() {
        properties.getRateLimit().setGlobalLimit(-10);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidErrorRateThreshold() {
        properties.getErrorRate().setThresholdPercent(150.0);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidBlocklistTTLOrdering() {
        properties.getBlocklist().setTtlHigh(100);
        properties.getBlocklist().setTtlMedium(200);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testEmptyHoneypotPaths() {
        properties.getHoneypot().setPaths(List.of());
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testHoneypotPathConflictWithRegisteredRoute() {
        // Set up a honeypot path
        properties.getHoneypot().setPaths(List.of("/admin"));
        
        // Mock a registered route that conflicts
        RequestMappingInfo mappingInfo = mock(RequestMappingInfo.class);
        when(mappingInfo.getPatternValues()).thenReturn(Set.of("/admin"));
        
        HandlerMethod handlerMethod = mock(HandlerMethod.class);
        Map<RequestMappingInfo, HandlerMethod> handlerMethods = new HashMap<>();
        handlerMethods.put(mappingInfo, handlerMethod);
        
        when(requestMappingHandlerMapping.getHandlerMethods()).thenReturn(handlerMethods);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testHoneypotPathNoConflictWithDifferentRoute() {
        // Set up a honeypot path
        properties.getHoneypot().setPaths(List.of("/honeypot"));
        
        // Mock a registered route that doesn't conflict
        RequestMappingInfo mappingInfo = mock(RequestMappingInfo.class);
        when(mappingInfo.getPatternValues()).thenReturn(Set.of("/api/users"));
        
        HandlerMethod handlerMethod = mock(HandlerMethod.class);
        Map<RequestMappingInfo, HandlerMethod> handlerMethods = new HashMap<>();
        handlerMethods.put(mappingInfo, handlerMethod);
        
        when(requestMappingHandlerMapping.getHandlerMethods()).thenReturn(handlerMethods);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        assertDoesNotThrow(() -> validator.onApplicationEvent(event));
    }
    
    @Test
    void testDisabledDetectorsSkipValidation() {
        // Disable rate limit and set invalid values
        properties.getRateLimit().setEnabled(false);
        properties.getRateLimit().setGlobalLimit(-100);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        // Should not throw because rate limit is disabled
        assertDoesNotThrow(() -> validator.onApplicationEvent(event));
    }
    
    @Test
    void testMultipleValidationErrors() {
        // Set multiple invalid values
        properties.getScoring().setBlockThreshold(0);
        properties.getWeights().setHoneypot(2.0);
        properties.getRateLimit().setGlobalLimit(-10);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        String message = exception.getMessage();
        assertTrue(message.contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidScanConfiguration() {
        properties.getScan().setThreshold(0);
        properties.getScan().setWindowSeconds(-100);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidFailedLoginConfiguration() {
        properties.getFailedLogin().setThreshold(-5);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidSpamConfiguration() {
        properties.getSpam().setPostThreshold(0);
        properties.getSpam().setDeleteThreshold(-10);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
    
    @Test
    void testInvalidAnomalyConfiguration() {
        properties.getAnomaly().setZScoreThreshold(-1.0);
        properties.getAnomaly().setBaselineWindowDays(0);
        
        ApplicationReadyEvent event = mock(ApplicationReadyEvent.class);
        
        IllegalStateException exception = assertThrows(IllegalStateException.class, 
            () -> validator.onApplicationEvent(event));
        
        assertTrue(exception.getMessage().contains("configuration validation failed"));
    }
}
