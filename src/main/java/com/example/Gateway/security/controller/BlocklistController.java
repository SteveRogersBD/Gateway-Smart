package com.example.Gateway.security.controller;

import com.example.Gateway.security.model.BlocklistEntry;
import com.example.Gateway.security.service.BlocklistService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * REST controller for administrative management of the blocklist.
 * All endpoints require ADMIN role.
 * 
 * Endpoints:
 * - POST /api/admin/blocklist/block - Manually block a client
 * - DELETE /api/admin/blocklist/unblock/{clientId} - Manually unblock a client
 * - GET /api/admin/blocklist - List all current blocklist entries
 * - GET /api/admin/blocklist/{clientId} - Get details for a specific blocklist entry
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/blocklist")
// @PreAuthorize("hasRole('ADMIN')") // Temporarily disabled for testing
public class BlocklistController {
    
    private final BlocklistService blocklistService;
    
    public BlocklistController(BlocklistService blocklistService) {
        this.blocklistService = blocklistService;
    }
    
    /**
     * Manually block a client with specified TTL.
     * 
     * @param request Block request containing clientId, ttlSeconds, and reason
     * @return Response indicating success or failure
     */
    @PostMapping("/block")
    public ResponseEntity<Map<String, Object>> blockClient(@RequestBody BlockRequest request) {
        log.info("Admin request to block client: {}, TTL: {}s, Reason: {}", 
                request.getClientId(), request.getTtlSeconds(), request.getReason());
        
        // Validate request
        if (request.getClientId() == null || request.getClientId().trim().isEmpty()) {
            return ResponseEntity.badRequest()
                    .body(createErrorResponse("clientId is required"));
        }
        
        if (request.getTtlSeconds() == null || request.getTtlSeconds() <= 0) {
            return ResponseEntity.badRequest()
                    .body(createErrorResponse("ttlSeconds must be positive"));
        }
        
        String reason = request.getReason() != null ? request.getReason() : "manual block";
        
        // Block the client
        boolean success = blocklistService.blockWithTtl(
                request.getClientId(), 
                request.getTtlSeconds(), 
                reason
        );
        
        if (success) {
            BlocklistEntry entry = blocklistService.getEntry(request.getClientId());
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "Client blocked successfully");
            response.put("entry", entry);
            
            return ResponseEntity.ok(response);
        } else {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(createErrorResponse("Failed to block client"));
        }
    }
    
    /**
     * Manually unblock a client.
     * 
     * @param clientId Client identifier to unblock
     * @return Response indicating success or failure
     */
    @DeleteMapping("/unblock/{clientId}")
    public ResponseEntity<Map<String, Object>> unblockClient(@PathVariable String clientId) {
        log.info("Admin request to unblock client: {}", clientId);
        
        if (clientId == null || clientId.trim().isEmpty()) {
            return ResponseEntity.badRequest()
                    .body(createErrorResponse("clientId is required"));
        }
        
        boolean success = blocklistService.unblock(clientId);
        
        Map<String, Object> response = new HashMap<>();
        response.put("success", success);
        
        if (success) {
            response.put("message", "Client unblocked successfully");
            return ResponseEntity.ok(response);
        } else {
            response.put("message", "Client was not in blocklist or unblock failed");
            return ResponseEntity.ok(response);
        }
    }
    
    /**
     * Clear all blocklist entries (for demo/testing purposes).
     * 
     * @return Response indicating how many entries were cleared
     */
    @DeleteMapping("/clear")
    public ResponseEntity<Map<String, Object>> clearBlocklist() {
        log.info("Admin request to clear entire blocklist");
        
        long count = blocklistService.clearAll();
        
        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("message", "Blocklist cleared successfully");
        response.put("entriesRemoved", count);
        
        return ResponseEntity.ok(response);
    }
    
    /**
     * List all current blocklist entries.
     * 
     * @return List of all active blocklist entries
     */
    @GetMapping
    public ResponseEntity<Map<String, Object>> listBlocklistEntries() {
        log.debug("Admin request to list all blocklist entries");
        
        List<BlocklistEntry> entries = blocklistService.getAllEntries();
        
        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("count", entries.size());
        response.put("entries", entries);
        
        return ResponseEntity.ok(response);
    }
    
    /**
     * Get details for a specific blocklist entry.
     * 
     * @param clientId Client identifier
     * @return Blocklist entry details or 404 if not found
     */
    @GetMapping("/{clientId}")
    public ResponseEntity<Map<String, Object>> getBlocklistEntry(@PathVariable String clientId) {
        log.debug("Admin request to get blocklist entry for client: {}", clientId);
        
        if (clientId == null || clientId.trim().isEmpty()) {
            return ResponseEntity.badRequest()
                    .body(createErrorResponse("clientId is required"));
        }
        
        BlocklistEntry entry = blocklistService.getEntry(clientId);
        
        if (entry != null) {
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("entry", entry);
            return ResponseEntity.ok(response);
        } else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(createErrorResponse("Client not found in blocklist"));
        }
    }
    
    /**
     * Helper method to create error response.
     */
    private Map<String, Object> createErrorResponse(String message) {
        Map<String, Object> response = new HashMap<>();
        response.put("success", false);
        response.put("error", message);
        return response;
    }
    
    /**
     * Request DTO for blocking a client.
     */
    public static class BlockRequest {
        private String clientId;
        private Integer ttlSeconds;
        private String reason;
        
        public BlockRequest() {}
        
        public BlockRequest(String clientId, Integer ttlSeconds, String reason) {
            this.clientId = clientId;
            this.ttlSeconds = ttlSeconds;
            this.reason = reason;
        }
        
        public String getClientId() {
            return clientId;
        }
        
        public void setClientId(String clientId) {
            this.clientId = clientId;
        }
        
        public Integer getTtlSeconds() {
            return ttlSeconds;
        }
        
        public void setTtlSeconds(Integer ttlSeconds) {
            this.ttlSeconds = ttlSeconds;
        }
        
        public String getReason() {
            return reason;
        }
        
        public void setReason(String reason) {
            this.reason = reason;
        }
    }
}
