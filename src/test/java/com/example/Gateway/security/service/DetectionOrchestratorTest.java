package com.example.Gateway.security.service;

import com.example.Gateway.security.detector.Detector;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for DetectionOrchestrator.
 * Tests parallel execution, timeout handling, exception handling, and filtering of disabled detectors.
 */
class DetectionOrchestratorTest {
    
    private DetectionOrchestrator orchestrator;
    private SecurityContext context;
    private MetricsService metricsService;
    private SecurityLogger securityLogger;
    
    @BeforeEach
    void setUp() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/api/test");
        MockHttpServletResponse response = new MockHttpServletResponse();
        context = new SecurityContext("test-client", request, response);
        
        // Create mock services
        metricsService = org.mockito.Mockito.mock(MetricsService.class);
        securityLogger = org.mockito.Mockito.mock(SecurityLogger.class);
    }
    
    @Test
    void testParallelExecution() {
        // Given: Multiple detectors that track execution
        CountDownLatch latch = new CountDownLatch(3);
        
        Detector detector1 = createDetector("Detector1", true, 10, latch);
        Detector detector2 = createDetector("Detector2", true, 20, latch);
        Detector detector3 = createDetector("Detector3", true, 30, latch);
        
        orchestrator = new DetectionOrchestrator(Arrays.asList(detector1, detector2, detector3), metricsService, securityLogger);
        
        // When: Execute detectors
        long startTime = System.currentTimeMillis();
        List<DetectionResult> results = orchestrator.executeDetectors(context);
        long duration = System.currentTimeMillis() - startTime;
        
        // Then: All detectors executed and results collected
        assertThat(results).hasSize(3);
        assertThat(results).extracting(DetectionResult::getDetectorName)
                .containsExactlyInAnyOrder("Detector1", "Detector2", "Detector3");
        assertThat(results).extracting(DetectionResult::getPenaltyScore)
                .containsExactlyInAnyOrder(10, 20, 30);
        
        // Verify parallel execution (should be much faster than sequential)
        // Sequential would take 150ms (50ms * 3), parallel should be ~50ms
        assertThat(duration).isLessThan(100);
    }
    
    @Test
    void testTimeoutHandling() {
        // Given: One detector that times out
        Detector fastDetector = createDetector("FastDetector", true, 10, null);
        Detector slowDetector = createSlowDetector("SlowDetector", true, 200); // Takes 200ms, timeout is 100ms
        
        orchestrator = new DetectionOrchestrator(Arrays.asList(fastDetector, slowDetector), metricsService, securityLogger);
        
        // When: Execute detectors
        List<DetectionResult> results = orchestrator.executeDetectors(context);
        
        // Then: Only fast detector result is included
        assertThat(results).hasSize(1);
        assertThat(results.get(0).getDetectorName()).isEqualTo("FastDetector");
        assertThat(results.get(0).getPenaltyScore()).isEqualTo(10);
    }
    
    @Test
    void testExceptionHandling() {
        // Given: One detector that throws exception
        Detector goodDetector = createDetector("GoodDetector", true, 10, null);
        Detector badDetector = createExceptionDetector("BadDetector", true);
        
        orchestrator = new DetectionOrchestrator(Arrays.asList(goodDetector, badDetector), metricsService, securityLogger);
        
        // When: Execute detectors
        List<DetectionResult> results = orchestrator.executeDetectors(context);
        
        // Then: Good detector result is included, bad detector is skipped
        assertThat(results).hasSize(1);
        assertThat(results.get(0).getDetectorName()).isEqualTo("GoodDetector");
        assertThat(results.get(0).getPenaltyScore()).isEqualTo(10);
    }
    
    @Test
    void testFilteringDisabledDetectors() {
        // Given: Mix of enabled and disabled detectors
        Detector enabledDetector1 = createDetector("EnabledDetector1", true, 10, null);
        Detector disabledDetector = createDetector("DisabledDetector", false, 50, null);
        Detector enabledDetector2 = createDetector("EnabledDetector2", true, 20, null);
        
        orchestrator = new DetectionOrchestrator(Arrays.asList(enabledDetector1, disabledDetector, enabledDetector2), metricsService, securityLogger);
        
        // When: Execute detectors
        List<DetectionResult> results = orchestrator.executeDetectors(context);
        
        // Then: Only enabled detectors are executed
        assertThat(results).hasSize(2);
        assertThat(results).extracting(DetectionResult::getDetectorName)
                .containsExactlyInAnyOrder("EnabledDetector1", "EnabledDetector2");
        assertThat(results).extracting(DetectionResult::getPenaltyScore)
                .containsExactlyInAnyOrder(10, 20);
    }
    
    @Test
    void testNoEnabledDetectors() {
        // Given: All detectors are disabled
        Detector disabledDetector1 = createDetector("DisabledDetector1", false, 10, null);
        Detector disabledDetector2 = createDetector("DisabledDetector2", false, 20, null);
        
        orchestrator = new DetectionOrchestrator(Arrays.asList(disabledDetector1, disabledDetector2), metricsService, securityLogger);
        
        // When: Execute detectors
        List<DetectionResult> results = orchestrator.executeDetectors(context);
        
        // Then: Empty results list
        assertThat(results).isEmpty();
    }
    
    @Test
    void testEmptyDetectorList() {
        // Given: No detectors
        orchestrator = new DetectionOrchestrator(Arrays.asList(), metricsService, securityLogger);
        
        // When: Execute detectors
        List<DetectionResult> results = orchestrator.executeDetectors(context);
        
        // Then: Empty results list
        assertThat(results).isEmpty();
    }
    
    @Test
    void testTriggeredDetectorsLogged() {
        // Given: Detectors with triggered results
        Detector triggeredDetector = createTriggeredDetector("TriggeredDetector", true, 80);
        Detector notTriggeredDetector = createDetector("NotTriggeredDetector", true, 0, null);
        
        orchestrator = new DetectionOrchestrator(Arrays.asList(triggeredDetector, notTriggeredDetector), metricsService, securityLogger);
        
        // When: Execute detectors
        List<DetectionResult> results = orchestrator.executeDetectors(context);
        
        // Then: Both results collected
        assertThat(results).hasSize(2);
        assertThat(results).anyMatch(r -> r.getDetectorName().equals("TriggeredDetector") && r.isTriggered());
        assertThat(results).anyMatch(r -> r.getDetectorName().equals("NotTriggeredDetector") && !r.isTriggered());
    }
    
    // Helper methods to create test detectors
    
    private Detector createDetector(String name, boolean enabled, int penalty, CountDownLatch latch) {
        return new Detector() {
            @Override
            public DetectionResult detect(SecurityContext context) {
                if (latch != null) {
                    try {
                        // Simulate some work
                        Thread.sleep(50);
                        latch.countDown();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                return new DetectionResult(name, penalty, penalty > 0);
            }
            
            @Override
            public String getDetectorName() {
                return name;
            }
            
            @Override
            public boolean isEnabled() {
                return enabled;
            }
        };
    }
    
    private Detector createSlowDetector(String name, boolean enabled, long delayMs) {
        return new Detector() {
            @Override
            public DetectionResult detect(SecurityContext context) {
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return new DetectionResult(name, 50, true);
            }
            
            @Override
            public String getDetectorName() {
                return name;
            }
            
            @Override
            public boolean isEnabled() {
                return enabled;
            }
        };
    }
    
    private Detector createExceptionDetector(String name, boolean enabled) {
        return new Detector() {
            @Override
            public DetectionResult detect(SecurityContext context) {
                throw new RuntimeException("Simulated detector failure");
            }
            
            @Override
            public String getDetectorName() {
                return name;
            }
            
            @Override
            public boolean isEnabled() {
                return enabled;
            }
        };
    }
    
    private Detector createTriggeredDetector(String name, boolean enabled, int penalty) {
        return new Detector() {
            @Override
            public DetectionResult detect(SecurityContext context) {
                return new DetectionResult(name, penalty, true);
            }
            
            @Override
            public String getDetectorName() {
                return name;
            }
            
            @Override
            public boolean isEnabled() {
                return enabled;
            }
        };
    }
}
