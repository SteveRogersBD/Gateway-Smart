package com.example.Gateway.security.detector;

import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;

/**
 * Interface for threat detection components.
 * Each detector analyzes a request and returns a detection result with a penalty score.
 * Detectors can be enabled or disabled via configuration.
 */
public interface Detector {
    
    /**
     * Analyzes the security context and returns a detection result.
     * 
     * @param context the security context containing request information
     * @return detection result with penalty score and metadata
     */
    DetectionResult detect(SecurityContext context);
    
    /**
     * Returns the unique name of this detector.
     * 
     * @return detector name (e.g., "RateLimitDetector", "HoneypotDetector")
     */
    String getDetectorName();
    
    /**
     * Checks if this detector is enabled in the configuration.
     * 
     * @return true if the detector should execute, false otherwise
     */
    boolean isEnabled();
}
