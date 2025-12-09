package com.example.Gateway.security.service;

import com.example.Gateway.jwtFIles.JWTUtil;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Implementation of ClientIdExtractor that extracts client identifiers
 * from HTTP requests following a priority order:
 * 1. JWT subject (if valid JWT present)
 * 2. API key header (if present)
 * 3. X-Forwarded-For header (if present)
 * 4. Remote address
 * 5. Hash of IP + User-Agent for anonymous requests
 */
@Service
public class ClientIdExtractorImpl implements ClientIdExtractor {
    
    private static final Logger logger = LoggerFactory.getLogger(ClientIdExtractorImpl.class);
    private static final String API_KEY_HEADER = "X-API-Key";
    private static final String FORWARDED_FOR_HEADER = "X-Forwarded-For";
    private static final String USER_AGENT_HEADER = "User-Agent";
    
    @Autowired
    private JWTUtil jwtUtil;
    
    @Override
    public String extractClientId(HttpServletRequest request) {
        // 1. Try to extract from JWT subject
        String clientId = extractFromJWT(request);
        if (clientId != null) {
            logger.debug("Extracted clientId from JWT: {}", clientId);
            return clientId;
        }
        
        // 2. Try to extract from API key header
        clientId = extractFromApiKey(request);
        if (clientId != null) {
            logger.debug("Extracted clientId from API key: {}", clientId);
            return clientId;
        }
        
        // 3. Try to extract from X-Forwarded-For header
        clientId = extractFromForwardedFor(request);
        if (clientId != null) {
            logger.debug("Extracted clientId from X-Forwarded-For: {}", clientId);
            return clientId;
        }
        
        // 4. Use remote address
        clientId = extractFromRemoteAddress(request);
        if (clientId != null) {
            logger.debug("Extracted clientId from remote address: {}", clientId);
            return clientId;
        }
        
        // 5. Generate hash for anonymous requests (IP + User-Agent)
        clientId = generateAnonymousHash(request);
        logger.debug("Generated anonymous clientId hash: {}", clientId);
        return clientId;
    }
    
    /**
     * Extracts clientId from JWT subject claim.
     * Returns null if JWT is not present or invalid.
     */
    private String extractFromJWT(HttpServletRequest request) {
        try {
            String token = jwtUtil.getTokenFromRequest(request);
            if (token != null && jwtUtil.validateToken(token)) {
                String subject = jwtUtil.getUsernameFromJWT(token);
                if (subject != null && !subject.trim().isEmpty()) {
                    return subject;
                }
            }
        } catch (Exception e) {
            logger.debug("Failed to extract clientId from JWT: {}", e.getMessage());
        }
        return null;
    }
    
    /**
     * Extracts clientId from X-API-Key header.
     * Returns null if header is not present.
     */
    private String extractFromApiKey(HttpServletRequest request) {
        String apiKey = request.getHeader(API_KEY_HEADER);
        if (apiKey != null && !apiKey.trim().isEmpty()) {
            return "apikey:" + apiKey;
        }
        return null;
    }
    
    /**
     * Extracts clientId from X-Forwarded-For header.
     * Uses the first IP address in the chain.
     * Returns null if header is not present.
     */
    private String extractFromForwardedFor(HttpServletRequest request) {
        String forwardedFor = request.getHeader(FORWARDED_FOR_HEADER);
        if (forwardedFor != null && !forwardedFor.trim().isEmpty()) {
            // X-Forwarded-For can contain multiple IPs: "client, proxy1, proxy2"
            // We use the first one (the original client IP)
            String firstIp = forwardedFor.split(",")[0].trim();
            if (!firstIp.isEmpty()) {
                return "ip:" + firstIp;
            }
        }
        return null;
    }
    
    /**
     * Extracts clientId from remote address.
     * Returns null if remote address is not available.
     */
    private String extractFromRemoteAddress(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        if (remoteAddr != null && !remoteAddr.trim().isEmpty()) {
            return "ip:" + remoteAddr;
        }
        return null;
    }
    
    /**
     * Generates a hash-based clientId for anonymous requests.
     * Combines IP address and User-Agent to create a stable identifier.
     * This provides some level of client tracking even without credentials.
     */
    private String generateAnonymousHash(HttpServletRequest request) {
        String ip = request.getRemoteAddr();
        String userAgent = request.getHeader(USER_AGENT_HEADER);
        
        // Build a string to hash
        StringBuilder sb = new StringBuilder();
        sb.append(ip != null ? ip : "unknown");
        sb.append("|");
        sb.append(userAgent != null ? userAgent : "unknown");
        
        // Generate SHA-256 hash
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(sb.toString().getBytes(StandardCharsets.UTF_8));
            
            // Convert to hex string
            StringBuilder hexString = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    hexString.append('0');
                }
                hexString.append(hex);
            }
            
            // Return first 16 characters of hash with prefix
            return "anon:" + hexString.substring(0, 16);
        } catch (NoSuchAlgorithmException e) {
            logger.error("SHA-256 algorithm not available", e);
            // Fallback to simple concatenation if hashing fails
            return "anon:" + (ip != null ? ip : "unknown");
        }
    }
}
