package com.example.Gateway.security.service;

import com.example.Gateway.security.detector.Detector;
import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;

/**
 * Orchestrates the execution of all enabled threat detectors in parallel.
 * Handles timeouts and exceptions to ensure one detector's failure doesn't affect others.
 */
@Service
public class DetectionOrchestrator {
    
    private static final Logger logger = LoggerFactory.getLogger(DetectionOrchestrator.class);
    private static final long DETECTOR_TIMEOUT_MS = 100;
    
    private final List<Detector> detectors;
    private final MetricsService metricsService;
    private final SecurityLogger securityLogger;
    
    /**
     * Constructor that receives all detector beans from Spring context.
     * 
     * @param detectors list of all detector beans
     */
    public DetectionOrchestrator(List<Detector> detectors,
                                MetricsService metricsService,
                                SecurityLogger securityLogger) {
        this.detectors = detectors;
        this.metricsService = metricsService;
        this.securityLogger = securityLogger;
        logger.info("DetectionOrchestrator initialized with {} detectors", detectors.size());
    }
    
    /**
     * Executes all enabled detectors in parallel and collects their results.
     * Detectors that timeout or throw exceptions are logged and skipped.
     * 
     * @param context the security context containing request information
     * @return list of detection results from all successful detectors
     */
    public List<DetectionResult> executeDetectors(SecurityContext context) {
        logger.debug("Executing detectors for clientId: {}", context.getClientId());
        
        // Filter to enabled detectors only
        List<Detector> enabledDetectors = detectors.stream()
                .filter(Detector::isEnabled)
                .collect(Collectors.toList());
        
        if (enabledDetectors.isEmpty()) {
            logger.debug("No enabled detectors found");
            return new ArrayList<>();
        }
        
        logger.debug("Executing {} enabled detectors", enabledDetectors.size());
        
        // Execute detectors in parallel using CompletableFuture
        List<CompletableFuture<DetectionResult>> futures = enabledDetectors.stream()
                .map(detector -> CompletableFuture.supplyAsync(() -> {
                    long startTime = System.currentTimeMillis();
                    try {
                        DetectionResult result = detector.detect(context);
                        long duration = System.currentTimeMillis() - startTime;
                        metricsService.recordDetectorExecution(detector.getDetectorName(), duration);
                        return result;
                    } catch (Exception e) {
                        long duration = System.currentTimeMillis() - startTime;
                        metricsService.recordDetectorExecution(detector.getDetectorName(), duration);
                        throw e;
                    }
                }))
                .collect(Collectors.toList());
        
        // Collect results with timeout handling
        List<DetectionResult> results = new ArrayList<>();
        for (int i = 0; i < futures.size(); i++) {
            CompletableFuture<DetectionResult> future = futures.get(i);
            Detector detector = enabledDetectors.get(i);
            
            try {
                DetectionResult result = future.get(DETECTOR_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                results.add(result);
                
                if (result.isTriggered()) {
                    logger.info("Detector {} triggered for clientId: {} with penalty: {}", 
                            detector.getDetectorName(), context.getClientId(), result.getPenaltyScore());
                }
            } catch (TimeoutException e) {
                metricsService.recordDetectorError(detector.getDetectorName());
                logger.error("Detector {} timed out after {}ms for clientId: {}. Skipping detector.", 
                        detector.getDetectorName(), DETECTOR_TIMEOUT_MS, context.getClientId());
                // Cancel the future to free resources
                future.cancel(true);
            } catch (InterruptedException e) {
                metricsService.recordDetectorError(detector.getDetectorName());
                logger.error("Detector {} was interrupted for clientId: {}. Skipping detector.", 
                        detector.getDetectorName(), context.getClientId());
                Thread.currentThread().interrupt(); // Restore interrupt status
            } catch (ExecutionException e) {
                metricsService.recordDetectorError(detector.getDetectorName());
                securityLogger.logDetectorError(detector.getDetectorName(), context.getClientId(), 
                        (Exception) e.getCause());
            }
        }
        
        logger.debug("Collected {} detection results for clientId: {}", results.size(), context.getClientId());
        return results;
    }
}
