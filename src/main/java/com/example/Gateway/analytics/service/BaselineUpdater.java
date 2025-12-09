package com.example.Gateway.analytics.service;

import com.example.Gateway.analytics.entity.ClientBaselineEntity;
import com.example.Gateway.analytics.entity.SecurityEventEntity;
import com.example.Gateway.analytics.repository.ClientBaselineRepository;
import com.example.Gateway.analytics.repository.SecurityEventRepository;
import com.example.Gateway.security.service.RedisService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Scheduled job that updates client behavior baselines.
 * 
 * Calculates current behavior metrics per client from recent events,
 * updates Redis baselines with exponential moving average,
 * persists baselines to database for durability,
 * and handles new clients without historical data.
 * 
 * Requirements: 5.1, 5.4
 */
@Service
@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
    name = "analytics.consumer.enabled",
    havingValue = "true",
    matchIfMissing = false
)
@Slf4j
public class BaselineUpdater {

    private final SecurityEventRepository securityEventRepository;
    private final ClientBaselineRepository clientBaselineRepository;
    private final RedisService redisService;

    @Value("${analytics.baseline.update-window-hours:24}")
    private int updateWindowHours;

    @Value("${analytics.baseline.exponential-moving-average-alpha:0.3}")
    private double emaAlpha;

    public BaselineUpdater(SecurityEventRepository securityEventRepository,
                          ClientBaselineRepository clientBaselineRepository,
                          RedisService redisService) {
        this.securityEventRepository = securityEventRepository;
        this.clientBaselineRepository = clientBaselineRepository;
        this.redisService = redisService;
    }

    /**
     * Scheduled job that updates baselines for all active clients.
     * Default: every hour (configured via analytics.baseline.schedule-cron)
     * 
     * Requirements: 5.1, 5.4
     */
    @Scheduled(cron = "${analytics.baseline.schedule-cron:0 0 * * * *}")
    @Transactional
    public void updateBaselines() {
        log.info("Starting baseline update job");
        
        try {
            Instant endTime = Instant.now();
            Instant startTime = endTime.minus(updateWindowHours, ChronoUnit.HOURS);
            
            // Get all clients with events in the update window
            List<String> clientIds = securityEventRepository
                    .findDistinctClientIdsByTimestampBetween(startTime, endTime);
            
            log.info("Updating baselines for {} clients in window of {} hours", 
                    clientIds.size(), updateWindowHours);
            
            int baselinesUpdated = 0;
            int baselinesCreated = 0;
            
            for (String clientId : clientIds) {
                try {
                    boolean isNew = updateClientBaseline(clientId, startTime, endTime);
                    if (isNew) {
                        baselinesCreated++;
                    } else {
                        baselinesUpdated++;
                    }
                } catch (Exception e) {
                    log.error("Error updating baseline for client {}: {}", clientId, e.getMessage(), e);
                    // Continue with next client
                }
            }
            
            log.info("Baseline update completed. Created {} new baselines, updated {} existing baselines", 
                    baselinesCreated, baselinesUpdated);
            
        } catch (Exception e) {
            log.error("Error during baseline update job: {}", e.getMessage(), e);
        }
    }

    /**
     * Update baseline for a specific client.
     * 
     * Requirements: 5.1, 5.4
     * 
     * @return true if a new baseline was created, false if existing baseline was updated
     */
    private boolean updateClientBaseline(String clientId, Instant startTime, Instant endTime) {
        // Query events for this client in the update window
        List<SecurityEventEntity> events = securityEventRepository
                .findByClientIdAndTimestampBetween(clientId, startTime, endTime);
        
        // Requirement 5.4: Handle new clients without historical data
        if (events.isEmpty()) {
            log.debug("No events found for client {} in update window, skipping", clientId);
            return false;
        }
        
        // Calculate current behavior metrics
        ClientMetrics currentMetrics = calculateMetrics(events, startTime, endTime);
        
        // Check if baseline exists for this client
        Optional<ClientBaselineEntity> baselineOpt = clientBaselineRepository.findByClientId(clientId);
        
        boolean isNewBaseline = false;
        ClientBaselineEntity baseline;
        
        if (baselineOpt.isEmpty()) {
            // Requirement 5.4: Create initial baseline for new clients
            baseline = createInitialBaseline(clientId, currentMetrics);
            isNewBaseline = true;
            log.debug("Created initial baseline for new client {}", clientId);
        } else {
            // Update existing baseline with exponential moving average
            baseline = baselineOpt.get();
            updateBaselineWithEMA(baseline, currentMetrics);
            log.debug("Updated baseline for existing client {}", clientId);
        }
        
        // Requirement 5.1: Persist baseline to database for durability
        clientBaselineRepository.save(baseline);
        
        // Requirement 5.1: Update Redis baseline for real-time anomaly detection
        updateRedisBaseline(clientId, baseline);
        
        return isNewBaseline;
    }

    /**
     * Calculate current behavior metrics from events.
     * 
     * Requirements: 5.1
     */
    private ClientMetrics calculateMetrics(List<SecurityEventEntity> events, 
                                          Instant startTime, Instant endTime) {
        if (events.isEmpty()) {
            return new ClientMetrics(0.0, 0.0, 0.0, 0.0);
        }
        
        // Calculate request rate (requests per hour)
        long windowHours = ChronoUnit.HOURS.between(startTime, endTime);
        if (windowHours == 0) windowHours = 1; // Avoid division by zero
        double requestRate = (double) events.size() / windowHours;
        
        // Calculate endpoint diversity (unique endpoints accessed)
        Set<String> uniqueEndpoints = events.stream()
                .map(SecurityEventEntity::getRequestPath)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
        double endpointDiversity = uniqueEndpoints.size();
        
        // Calculate average payload size (using request path length as proxy)
        double avgPayloadSize = events.stream()
                .map(SecurityEventEntity::getRequestPath)
                .filter(Objects::nonNull)
                .mapToInt(String::length)
                .average()
                .orElse(0.0);
        
        // Calculate error rate (percentage of events with high threat scores)
        long errorCount = events.stream()
                .filter(e -> e.getThreatScore() != null && e.getThreatScore() > 50)
                .count();
        double errorRate = events.isEmpty() ? 0.0 : (double) errorCount / events.size();
        
        return new ClientMetrics(requestRate, endpointDiversity, avgPayloadSize, errorRate);
    }

    /**
     * Create initial baseline for a new client.
     * 
     * Requirements: 5.4
     */
    private ClientBaselineEntity createInitialBaseline(String clientId, ClientMetrics metrics) {
        return ClientBaselineEntity.builder()
                .clientId(clientId)
                .avgRequestRate(metrics.requestRate)
                .avgEndpointDiversity(metrics.endpointDiversity)
                .avgPayloadSize(metrics.avgPayloadSize)
                .avgErrorRate(metrics.errorRate)
                .lastUpdated(Instant.now())
                .build();
    }

    /**
     * Update baseline using exponential moving average.
     * EMA formula: new_value = alpha * current + (1 - alpha) * old_value
     * 
     * Requirements: 5.1
     */
    private void updateBaselineWithEMA(ClientBaselineEntity baseline, ClientMetrics current) {
        baseline.setAvgRequestRate(
                emaAlpha * current.requestRate + (1 - emaAlpha) * baseline.getAvgRequestRate());
        baseline.setAvgEndpointDiversity(
                emaAlpha * current.endpointDiversity + (1 - emaAlpha) * baseline.getAvgEndpointDiversity());
        baseline.setAvgPayloadSize(
                emaAlpha * current.avgPayloadSize + (1 - emaAlpha) * baseline.getAvgPayloadSize());
        baseline.setAvgErrorRate(
                emaAlpha * current.errorRate + (1 - emaAlpha) * baseline.getAvgErrorRate());
        baseline.setLastUpdated(Instant.now());
    }

    /**
     * Update Redis baseline for real-time anomaly detection.
     * 
     * Requirements: 5.1
     */
    private void updateRedisBaseline(String clientId, ClientBaselineEntity baseline) {
        String redisKey = "baseline:" + clientId;
        
        try {
            // Store baseline in Redis hash
            redisService.hset(redisKey, "avg_request_rate", String.valueOf(baseline.getAvgRequestRate()));
            redisService.hset(redisKey, "avg_endpoint_diversity", String.valueOf(baseline.getAvgEndpointDiversity()));
            redisService.hset(redisKey, "avg_payload_size", String.valueOf(baseline.getAvgPayloadSize()));
            redisService.hset(redisKey, "avg_error_rate", String.valueOf(baseline.getAvgErrorRate()));
            redisService.hset(redisKey, "last_updated", baseline.getLastUpdated().toString());
            
            // Set TTL to 7 days (baselines are refreshed periodically)
            redisService.expire(redisKey, 604800);
            
            log.debug("Updated Redis baseline for client {}", clientId);
        } catch (Exception e) {
            log.error("Error updating Redis baseline for client {}: {}", clientId, e.getMessage(), e);
            // Continue - database baseline is still persisted
        }
    }

    /**
     * Internal class to hold calculated metrics.
     */
    private static class ClientMetrics {
        final double requestRate;
        final double endpointDiversity;
        final double avgPayloadSize;
        final double errorRate;

        ClientMetrics(double requestRate, double endpointDiversity, 
                     double avgPayloadSize, double errorRate) {
            this.requestRate = requestRate;
            this.endpointDiversity = endpointDiversity;
            this.avgPayloadSize = avgPayloadSize;
            this.errorRate = errorRate;
        }
    }
}
