package com.example.Gateway.jwtFIles;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Validates API keys from HTTP requests.
 * API keys are expected in the X-API-Key header.
 */
@Component
public class ApiKeyValidator {
    
    private static final Logger logger = LoggerFactory.getLogger(ApiKeyValidator.class);
    private static final String API_KEY_HEADER = "X-API-Key";
    
    @Autowired
    private SecurityGatewayProperties properties;
    
    /**
     * Extracts API key from request header.
     * @param request HTTP request
     * @return API key value, or null if not present
     */
    public String getApiKeyFromRequest(HttpServletRequest request) {
        String apiKey = request.getHeader(API_KEY_HEADER);
        if (apiKey != null && !apiKey.trim().isEmpty()) {
            return apiKey.trim();
        }
        return null;
    }
    
    /**
     * Validates an API key against the configured list of valid keys.
     * @param apiKey API key to validate
     * @return true if valid, false otherwise
     */
    public boolean validateApiKey(String apiKey) {
        if (apiKey == null || apiKey.trim().isEmpty()) {
            return false;
        }
        
        if (!properties.getApiKey().isEnabled()) {
            logger.debug("API key validation is disabled");
            return true;  // If validation is disabled, consider all keys valid
        }
        
        boolean isValid = properties.getApiKey().getValidKeys().contains(apiKey);
        
        if (!isValid) {
            logger.debug("Invalid API key: {}", maskApiKey(apiKey));
        }
        
        return isValid;
    }
    
    /**
     * Validates API key and returns validation result with details.
     * @param apiKey API key to validate
     * @return ValidationResult with status and message
     */
    public ValidationResult validateApiKeyWithDetails(String apiKey) {
        if (apiKey == null || apiKey.trim().isEmpty()) {
            return new ValidationResult(false, "API key is empty");
        }
        
        if (!properties.getApiKey().isEnabled()) {
            return new ValidationResult(true, "API key validation disabled");
        }
        
        boolean isValid = properties.getApiKey().getValidKeys().contains(apiKey);
        
        if (isValid) {
            return new ValidationResult(true, "Valid API key");
        } else {
            return new ValidationResult(false, "Invalid API key");
        }
    }
    
    /**
     * Masks an API key for logging purposes (shows only first 4 characters).
     * @param apiKey API key to mask
     * @return Masked API key
     */
    private String maskApiKey(String apiKey) {
        if (apiKey == null || apiKey.length() <= 4) {
            return "****";
        }
        return apiKey.substring(0, 4) + "****";
    }
    
    /**
     * Result of API key validation with details about failure reason.
     */
    public static class ValidationResult {
        private final boolean valid;
        private final String message;
        
        public ValidationResult(boolean valid, String message) {
            this.valid = valid;
            this.message = message;
        }
        
        public boolean isValid() {
            return valid;
        }
        
        public String getMessage() {
            return message;
        }
    }
}
