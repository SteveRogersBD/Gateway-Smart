package com.example.Gateway.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

/**
 * REST API for querying security events from the database.
 * Provides endpoints for retrieving, filtering, and analyzing security logs.
 * Uses JdbcTemplate to query directly without JPA repository dependency.
 */
@RestController
@RequestMapping("/api/security/events")
public class SecurityEventsController {

    @Autowired(required = false)
    private JdbcTemplate jdbcTemplate;

    // Check if security_events table exists
    private boolean isTableAvailable() {
        if (jdbcTemplate == null) {
            return false;
        }
        try {
            jdbcTemplate.queryForObject("SELECT COUNT(*) FROM security_events LIMIT 1", Integer.class);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Get all security events with pagination.
     * 
     * @param page Page number (default: 0)
     * @param size Page size (default: 20)
     * @return Paginated list of security events
     */
    @GetMapping
    public ResponseEntity<?> getAllEvents(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        
        if (!isTableAvailable()) {
            return ResponseEntity.ok(Map.of("message", "Security events table not available", "events", List.of()));
        }
        
        int offset = page * size;
        String sql = "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ? OFFSET ?";
        List<Map<String, Object>> events = jdbcTemplate.queryForList(sql, size, offset);
        
        String countSql = "SELECT COUNT(*) FROM security_events";
        Integer totalItems = jdbcTemplate.queryForObject(countSql, Integer.class);
        
        Map<String, Object> response = new HashMap<>();
        response.put("events", events);
        response.put("currentPage", page);
        response.put("totalItems", totalItems);
        response.put("totalPages", (int) Math.ceil((double) totalItems / size));
        
        return ResponseEntity.ok(response);
    }

    /**
     * Get security events for a specific client.
     * 
     * @param clientId Client identifier
     * @param hours Number of hours to look back (default: 24)
     * @return List of security events for the client
     */
    @GetMapping("/client/{clientId}")
    public ResponseEntity<?> getEventsByClient(
            @PathVariable String clientId,
            @RequestParam(defaultValue = "24") int hours) {
        
        if (!isTableAvailable()) {
            return ResponseEntity.ok(Map.of("message", "Security events table not available", "events", List.of()));
        }
        
        Instant endTime = Instant.now();
        Instant startTime = endTime.minus(hours, ChronoUnit.HOURS);
        
        String sql = "SELECT * FROM security_events WHERE client_id = ? AND timestamp BETWEEN ? AND ? ORDER BY timestamp DESC";
        List<Map<String, Object>> events = jdbcTemplate.queryForList(sql, clientId, startTime, endTime);
        
        return ResponseEntity.ok(events);
    }

    /**
     * Get security events by type (BLOCK, DETECTION, etc.).
     * 
     * @param eventType Event type filter
     * @param hours Number of hours to look back (default: 24)
     * @return List of security events of the specified type
     */
    @GetMapping("/type/{eventType}")
    public ResponseEntity<?> getEventsByType(
            @PathVariable String eventType,
            @RequestParam(defaultValue = "24") int hours) {
        
        if (!isTableAvailable()) {
            return ResponseEntity.ok(Map.of("message", "Security events table not available", "events", List.of()));
        }
        
        Instant endTime = Instant.now();
        Instant startTime = endTime.minus(hours, ChronoUnit.HOURS);
        
        String sql = "SELECT * FROM security_events WHERE event_type = ? AND timestamp BETWEEN ? AND ? ORDER BY timestamp DESC";
        List<Map<String, Object>> events = jdbcTemplate.queryForList(sql, eventType, startTime, endTime);
        
        return ResponseEntity.ok(events);
    }

    /**
     * Get security events within a custom time range.
     * 
     * @param startTime Start time (ISO-8601 format)
     * @param endTime End time (ISO-8601 format)
     * @return List of security events in the time range
     */
    @GetMapping("/range")
    public ResponseEntity<?> getEventsByTimeRange(
            @RequestParam String startTime,
            @RequestParam String endTime) {
        
        if (!isTableAvailable()) {
            return ResponseEntity.ok(Map.of("message", "Security events table not available", "events", List.of()));
        }
        
        Instant start = Instant.parse(startTime);
        Instant end = Instant.parse(endTime);
        
        String sql = "SELECT * FROM security_events WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp DESC";
        List<Map<String, Object>> events = jdbcTemplate.queryForList(sql, start, end);
        
        return ResponseEntity.ok(events);
    }

    /**
     * Get statistics about security events.
     * 
     * @param hours Number of hours to analyze (default: 24)
     * @return Statistics including total events, blocks, warnings, etc.
     */
    @GetMapping("/stats")
    public ResponseEntity<?> getEventStats(
            @RequestParam(defaultValue = "24") int hours) {
        
        if (!isTableAvailable()) {
            return ResponseEntity.ok(Map.of("message", "Security events table not available"));
        }
        
        Instant endTime = Instant.now();
        Instant startTime = endTime.minus(hours, ChronoUnit.HOURS);
        
        String totalSql = "SELECT COUNT(*) FROM security_events WHERE timestamp BETWEEN ? AND ?";
        Integer totalEvents = jdbcTemplate.queryForObject(totalSql, Integer.class, startTime, endTime);
        
        String blockSql = "SELECT COUNT(*) FROM security_events WHERE event_type = 'BLOCK' AND timestamp BETWEEN ? AND ?";
        Integer blockEvents = jdbcTemplate.queryForObject(blockSql, Integer.class, startTime, endTime);
        
        String detectionSql = "SELECT COUNT(*) FROM security_events WHERE event_type = 'DETECTION' AND timestamp BETWEEN ? AND ?";
        Integer detectionEvents = jdbcTemplate.queryForObject(detectionSql, Integer.class, startTime, endTime);
        
        String clientsSql = "SELECT COUNT(DISTINCT client_id) FROM security_events WHERE timestamp BETWEEN ? AND ?";
        Integer uniqueClients = jdbcTemplate.queryForObject(clientsSql, Integer.class, startTime, endTime);
        
        Map<String, Object> stats = new HashMap<>();
        stats.put("totalEvents", totalEvents);
        stats.put("blockEvents", blockEvents);
        stats.put("detectionEvents", detectionEvents);
        stats.put("uniqueClients", uniqueClients);
        stats.put("timeRangeHours", hours);
        stats.put("startTime", startTime.toString());
        stats.put("endTime", endTime.toString());
        
        return ResponseEntity.ok(stats);
    }

    /**
     * Get the most recent security events.
     * 
     * @param limit Number of events to retrieve (default: 50)
     * @return List of most recent security events
     */
    @GetMapping("/recent")
    public ResponseEntity<?> getRecentEvents(
            @RequestParam(defaultValue = "50") int limit) {
        
        if (!isTableAvailable()) {
            return ResponseEntity.ok(Map.of("message", "Security events table not available", "events", List.of()));
        }
        
        String sql = "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?";
        List<Map<String, Object>> events = jdbcTemplate.queryForList(sql, limit);
        
        return ResponseEntity.ok(events);
    }
}
