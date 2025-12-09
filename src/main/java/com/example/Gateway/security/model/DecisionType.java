package com.example.Gateway.security.model;

/**
 * Type of decision made by the decision engine.
 */
public enum DecisionType {
    /**
     * Request is allowed to proceed
     */
    ALLOW,
    
    /**
     * Request is allowed but with warning headers
     */
    WARN,
    
    /**
     * Request is blocked (403 Forbidden)
     */
    BLOCK
}
