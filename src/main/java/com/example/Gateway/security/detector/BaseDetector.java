package com.example.Gateway.security.detector;

import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.Map;

/**
 * Abstract base class for detectors providing common functionality.
 * Subclasses should implement the detectInternal method for their specific detection logic.
 */
public abstract class BaseDetector implements Detector {
    
    protected final Logger logger = LoggerFactory.getLogger(getClass());
    
    /**
     * Template method that handles common detection logic and error handling.
     * Calls detectInternal for the actual detection logic.
     */
    @Override
    public DetectionResult detect(SecurityContext context) {
        if (!isEnabled()) {
            logger.debug("{} is disabled, skipping detection", getDetectorName());
            return createNoTriggerResult();
        }
        
        try {
            logger.debug("{} executing for clientId: {}", getDetectorName(), context.getClientId());
            DetectionResult result = detectInternal(context);
            
            if (result.isTriggered()) {
                logger.info("{} triggered for clientId: {} with penalty: {}", 
                    getDetectorName(), context.getClientId(), result.getPenaltyScore());
            }
            
            return result;
        } catch (Exception e) {
            logger.error("{} failed for clientId: {}. Failing open with no penalty.", 
                getDetectorName(), context.getClientId(), e);
            return createNoTriggerResult();
        }
    }
    
    /**
     * Subclasses implement this method to provide their specific detection logic.
     * 
     * @param context the security context containing request information
     * @return detection result with penalty score and metadata
     */
    protected abstract DetectionResult detectInternal(SecurityContext context);
    
    /**
     * Creates a detection result indicating no threat was detected.
     * 
     * @return detection result with zero penalty and not triggered
     */
    protected DetectionResult createNoTriggerResult() {
        return new DetectionResult(getDetectorName(), 0, false, new HashMap<>());
    }
    
    /**
     * Creates a detection result indicating a threat was detected.
     * 
     * @param penaltyScore the penalty score (0-100)
     * @param metadata additional metadata about the detection
     * @return detection result with the specified penalty and triggered flag
     */
    protected DetectionResult createTriggeredResult(int penaltyScore, Map<String, Object> metadata) {
        return new DetectionResult(getDetectorName(), penaltyScore, true, metadata);
    }
    
    /**
     * Creates a detection result indicating a threat was detected.
     * 
     * @param penaltyScore the penalty score (0-100)
     * @return detection result with the specified penalty and triggered flag
     */
    protected DetectionResult createTriggeredResult(int penaltyScore) {
        return createTriggeredResult(penaltyScore, new HashMap<>());
    }
}
