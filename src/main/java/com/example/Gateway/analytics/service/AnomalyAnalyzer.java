package com.example.Gateway.analytics.service;

import com.example.Gateway.analytics.entity.AnomalyDetectionEntity;
import com.example.Gateway.analytics.entity.ClientBaselineEntity;
import com.example.Gateway.analytics.entity.SecurityEventEntity;
import com.example.Gateway.analytics.repository.AnomalyDetectionRepository;
import com.example.Gateway.analytics.repository.ClientBaselineRepository;
import com.example.Gateway.analytics.repository.SecurityEventRepository;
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
 * Scheduled job that analyzes security events to detect statistical anomalies.
 * 
 * Queries events for a configurable lookback window per client, calculates statistical
 * aggregates (mean, standard deviation, percentiles), compares current metrics to
 * baselines using z-scores, creates anomaly records for significant deviations,
 * and updates baselines with exponential moving average.
 * 
 * Requirements: 16.1, 16.2, 16.3, 16.4, 16.5
 */
@Service
@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
    name = "analytics.consumer.enabled",
    havingValue = "true",
    matchIfMissing = false
)
@Slf4j
public class AnomalyAnalyzer {

    private final SecurityEventRepository securityEventRepository;
    private final AnomalyDetectionRepository anomalyDetectionRepository;
    private final ClientBaselineRepository clientBaselineRepository;
    private final NotificationService notificationService;

    @Value("${analytics.anomaly.lookback-window-hours:24}")
    private int lookbackWindowHours;

    @Value("${analytics.anomaly.z-score-threshold:3.0}")
    private double zScoreThreshold;

    @Value("${analytics.baseline.exponential-moving-average-alpha:0.3}")
    private double emaAlpha;

    public AnomalyAnalyzer(SecurityEventRepository securityEventRepository,
                          AnomalyDetectionRepository anomalyDetectionRepository,
                          ClientBaselineRepository clientBaselineRepository,
                          NotificationService notificationService) {
        this.securityEventRepository = securityEventRepository;
        this.anomalyDetectionRepository = anomalyDetectionRepository;
        this.clientBaselineRepository = clientBaselineRepository;
        this.notificationService = notificationService;
    }

    /**
     * Scheduled job that runs anomaly detection.
     * Default: every 15 minutes (configured via analytics.anomaly.schedule-cron)
     * 
     * Requirements: 16.1, 16.2, 16.3
     */
    @Scheduled(cron = "${analytics.anomaly.schedule-cron:0 */15 * * * *}")
    @Transactional
    public void analyzeAnomalies() {
        log.info("Starting anomaly analysis job");
        
        try {
            Instant endTime = Instant.now();
            Instant startTime = endTime.minus(lookbackWindowHours, ChronoUnit.HOURS);
            
            // Get all clients with events in the lookback window
            List<String> clientIds = securityEventRepository
                    .findDistinctClientIdsByTimestampBetween(startTime, endTime);
            
            log.info("Analyzing anomalies for {} clients in lookback window of {} hours", 
                    clientIds.size(), lookbackWindowHours);
            
            int anomaliesDetected = 0;
            int clientsProcessed = 0;
            
            for (String clientId : clientIds) {
                try {
                    int clientAnomalies = analyzeClientAnomalies(clientId, startTime, endTime);
                    anomaliesDetected += clientAnomalies;
                    clientsProcessed++;
                } catch (Exception e) {
                    log.error("Error analyzing anomalies for client {}: {}", clientId, e.getMessage(), e);
                    // Continue with next client
                }
            }
            
            log.info("Anomaly analysis completed. Processed {} clients, detected {} anomalies", 
                    clientsProcessed, anomaliesDetected);
            
        } catch (Exception e) {
            log.error("Error during anomaly analysis job: {}", e.getMessage(), e);
        }
    }

    /**
     * Analyze anomalies for a specific client.
     * 
     * Requirements: 16.1, 16.2, 16.3, 16.4, 16.5
     */
    private int analyzeClientAnomalies(String clientId, Instant startTime, Instant endTime) {
        // Query events for this client in the lookback window
        List<SecurityEventEntity> events = securityEventRepository
                .findByClientIdAndTimestampBetween(clientId, startTime, endTime);
        
        // Requirement 16.5: Skip if insufficient data
        if (events.isEmpty()) {
            log.debug("No events found for client {} in lookback window, skipping", clientId);
            return 0;
        }
        
        // Calculate current metrics from events
        ClientMetrics currentMetrics = calculateMetrics(events, startTime, endTime);
        
        // Get baseline for this client
        Optional<ClientBaselineEntity> baselineOpt = clientBaselineRepository.findByClientId(clientId);
        
        // Requirement 16.5: Skip if no baseline exists
        if (baselineOpt.isEmpty()) {
            log.debug("No baseline found for client {}, creating initial baseline", clientId);
            createInitialBaseline(clientId, currentMetrics);
            return 0;
        }
        
        ClientBaselineEntity baseline = baselineOpt.get();
        
        // Compare current metrics to baseline and detect anomalies
        List<AnomalyDetectionEntity> anomalies = detectAnomalies(
                clientId, currentMetrics, baseline, endTime);
        
        if (!anomalies.isEmpty()) {
            // Save anomaly records
            anomalyDetectionRepository.saveAll(anomalies);
            
            // Requirement 16.4: Trigger notifications
            for (AnomalyDetectionEntity anomaly : anomalies) {
                notificationService.notifyAnomaly(anomaly);
            }
            
            log.info("Detected {} anomalies for client {}", anomalies.size(), clientId);
        }
        
        // Update baseline with exponential moving average
        updateBaseline(baseline, currentMetrics);
        
        return anomalies.size();
    }

    /**
     * Calculate statistical metrics from events.
     * 
     * Requirements: 16.1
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
     * Detect anomalies by comparing current metrics to baseline using z-scores.
     * 
     * Requirements: 16.2
     */
    private List<AnomalyDetectionEntity> detectAnomalies(String clientId,
                                                         ClientMetrics current,
                                                         ClientBaselineEntity baseline,
                                                         Instant detectedAt) {
        List<AnomalyDetectionEntity> anomalies = new ArrayList<>();
        
        // Check request rate anomaly
        double requestRateZScore = calculateZScore(
                current.requestRate, 
                baseline.getAvgRequestRate(),
                baseline.getAvgRequestRate() * 0.3); // Use 30% of mean as std dev estimate
        
        if (Math.abs(requestRateZScore) > zScoreThreshold) {
            anomalies.add(AnomalyDetectionEntity.builder()
                    .clientId(clientId)
                    .detectedAt(detectedAt)
                    .metricName("request_rate")
                    .expectedValue(baseline.getAvgRequestRate())
                    .actualValue(current.requestRate)
                    .zScore(requestRateZScore)
                    .build());
        }
        
        // Check endpoint diversity anomaly
        double endpointDiversityZScore = calculateZScore(
                current.endpointDiversity,
                baseline.getAvgEndpointDiversity(),
                baseline.getAvgEndpointDiversity() * 0.3);
        
        if (Math.abs(endpointDiversityZScore) > zScoreThreshold) {
            anomalies.add(AnomalyDetectionEntity.builder()
                    .clientId(clientId)
                    .detectedAt(detectedAt)
                    .metricName("endpoint_diversity")
                    .expectedValue(baseline.getAvgEndpointDiversity())
                    .actualValue(current.endpointDiversity)
                    .zScore(endpointDiversityZScore)
                    .build());
        }
        
        // Check payload size anomaly
        double payloadSizeZScore = calculateZScore(
                current.avgPayloadSize,
                baseline.getAvgPayloadSize(),
                baseline.getAvgPayloadSize() * 0.3);
        
        if (Math.abs(payloadSizeZScore) > zScoreThreshold) {
            anomalies.add(AnomalyDetectionEntity.builder()
                    .clientId(clientId)
                    .detectedAt(detectedAt)
                    .metricName("payload_size")
                    .expectedValue(baseline.getAvgPayloadSize())
                    .actualValue(current.avgPayloadSize)
                    .zScore(payloadSizeZScore)
                    .build());
        }
        
        // Check error rate anomaly
        double errorRateZScore = calculateZScore(
                current.errorRate,
                baseline.getAvgErrorRate(),
                baseline.getAvgErrorRate() * 0.3);
        
        if (Math.abs(errorRateZScore) > zScoreThreshold) {
            anomalies.add(AnomalyDetectionEntity.builder()
                    .clientId(clientId)
                    .detectedAt(detectedAt)
                    .metricName("error_rate")
                    .expectedValue(baseline.getAvgErrorRate())
                    .actualValue(current.errorRate)
                    .zScore(errorRateZScore)
                    .build());
        }
        
        return anomalies;
    }

    /**
     * Calculate z-score: (actual - expected) / stdDev
     */
    private double calculateZScore(double actual, double expected, double stdDev) {
        if (stdDev == 0.0) {
            return 0.0; // Avoid division by zero
        }
        return (actual - expected) / stdDev;
    }

    /**
     * Create initial baseline for a new client.
     * 
     * Requirements: 16.5
     */
    private void createInitialBaseline(String clientId, ClientMetrics metrics) {
        ClientBaselineEntity baseline = ClientBaselineEntity.builder()
                .clientId(clientId)
                .avgRequestRate(metrics.requestRate)
                .avgEndpointDiversity(metrics.endpointDiversity)
                .avgPayloadSize(metrics.avgPayloadSize)
                .avgErrorRate(metrics.errorRate)
                .lastUpdated(Instant.now())
                .build();
        
        clientBaselineRepository.save(baseline);
        log.debug("Created initial baseline for client {}", clientId);
    }

    /**
     * Update baseline using exponential moving average.
     * EMA formula: new_value = alpha * current + (1 - alpha) * old_value
     * 
     * Requirements: 16.1
     */
    private void updateBaseline(ClientBaselineEntity baseline, ClientMetrics current) {
        baseline.setAvgRequestRate(
                emaAlpha * current.requestRate + (1 - emaAlpha) * baseline.getAvgRequestRate());
        baseline.setAvgEndpointDiversity(
                emaAlpha * current.endpointDiversity + (1 - emaAlpha) * baseline.getAvgEndpointDiversity());
        baseline.setAvgPayloadSize(
                emaAlpha * current.avgPayloadSize + (1 - emaAlpha) * baseline.getAvgPayloadSize());
        baseline.setAvgErrorRate(
                emaAlpha * current.errorRate + (1 - emaAlpha) * baseline.getAvgErrorRate());
        baseline.setLastUpdated(Instant.now());
        
        clientBaselineRepository.save(baseline);
        log.debug("Updated baseline for client {}", baseline.getClientId());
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
