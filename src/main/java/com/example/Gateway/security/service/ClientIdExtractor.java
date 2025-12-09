package com.example.Gateway.security.service;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Interface for extracting unique client identifiers from HTTP requests.
 * 
 * The clientId is used to track and score client behavior across requests.
 * Extraction follows a priority order:
 * 1. JWT subject (if valid JWT present)
 * 2. API key header (if present)
 * 3. X-Forwarded-For header (if present)
 * 4. Remote address
 * 5. Hash of IP + User-Agent for anonymous requests
 */
public interface ClientIdExtractor {
    
    /**
     * Extracts a unique client identifier from the HTTP request.
     * 
     * @param request the HTTP request
     * @return a non-null clientId string
     */
    String extractClientId(HttpServletRequest request);
}
