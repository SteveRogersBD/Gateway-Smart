package com.example.Gateway.analytics.service;

import com.example.Gateway.analytics.entity.AnomalyDetectionEntity;
import com.example.Gateway.analytics.entity.ClientBaselineEntity;
import com.example.Gateway.analytics.entity.SecurityEventEntity;
import com.example.Gateway.analytics.repository.AnomalyDetectionRepository;
import com.example.Gateway.analytics.repository.ClientBaselineRepository;
import com.example.Gateway.analytics.repository.SecurityEventRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * Unit tests for AnomalyAnalyzer.
 * 
 * Tests anomaly detection logic, baseline creation and updates,
 * and notification triggering.
 * 
 * Requirements: 16.1, 16.2, 16.3, 16.4, 16.5
 */
@ExtendWith(MockitoExtension.class)
class AnomalyAnalyzerTest {

    @Mock
    private SecurityEventRepository securityEventRepository;

    @Mock
    private AnomalyDetectionRepository anomalyDetectionRepository;

    @Mock
    private ClientBaselineRepository clientBaselineRepository;

    @Mock
    private NotificationService notificationService;

    @Captor
    private ArgumentCaptor<List<AnomalyDetectionEntity>> anomalyListCaptor;

    @Captor
    private ArgumentCaptor<ClientBaselineEntity> baselineCaptor;

    private AnomalyAnalyzer anomalyAnalyzer;

    @BeforeEach
    void setUp() {
        anomalyAnalyzer = new AnomalyAnalyzer(
                securityEventRepository,
                anomalyDetectionRepository,
                clientBaselineRepository,
                notificationService
        );

        // Set configuration values
        ReflectionTestUtils.setField(anomalyAnalyzer, "lookbackWindowHours", 24);
        ReflectionTestUtils.setField(anomalyAnalyzer, "zScoreThreshold", 3.0);
        ReflectionTestUtils.setField(anomalyAnalyzer, "emaAlpha", 0.3);
    }

    @Test
    void analyzeAnomalies_withNoClients_completesSuccessfully() {
        // Given: no clients with events
        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of());

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: no anomalies detected
        verify(anomalyDetectionRepository, never()).saveAll(any());
        verify(notificationService, never()).notifyAnomaly(any());
    }

    @Test
    void analyzeAnomalies_withNoEventsForClient_skipsClient() {
        // Given: client exists but has no events
        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of("client1"));
        when(securityEventRepository.findByClientIdAndTimestampBetween(anyString(), any(), any()))
                .thenReturn(List.of());

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: no anomalies detected
        verify(anomalyDetectionRepository, never()).saveAll(any());
        verify(notificationService, never()).notifyAnomaly(any());
    }

    @Test
    void analyzeAnomalies_withNoBaseline_createsInitialBaseline() {
        // Given: client has events but no baseline
        String clientId = "client1";
        List<SecurityEventEntity> events = createTestEvents(clientId, 10);

        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of(clientId));
        when(securityEventRepository.findByClientIdAndTimestampBetween(anyString(), any(), any()))
                .thenReturn(events);
        when(clientBaselineRepository.findByClientId(clientId))
                .thenReturn(Optional.empty());

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: initial baseline created
        verify(clientBaselineRepository).save(baselineCaptor.capture());
        ClientBaselineEntity baseline = baselineCaptor.getValue();
        assertThat(baseline.getClientId()).isEqualTo(clientId);
        assertThat(baseline.getAvgRequestRate()).isGreaterThan(0);

        // No anomalies detected for new client
        verify(anomalyDetectionRepository, never()).saveAll(any());
    }

    @Test
    void analyzeAnomalies_withNormalBehavior_noAnomaliesDetected() {
        // Given: client has events within normal baseline range
        String clientId = "client1";
        List<SecurityEventEntity> events = createTestEvents(clientId, 10);

        // Set baseline close to current metrics to avoid anomaly detection
        ClientBaselineEntity baseline = ClientBaselineEntity.builder()
                .clientId(clientId)
                .avgRequestRate(0.42) // Close to actual: 10 events / 24 hours = 0.42
                .avgEndpointDiversity(5.0)
                .avgPayloadSize(20.0)
                .avgErrorRate(0.0) // No high threat scores in test events
                .lastUpdated(Instant.now().minus(1, ChronoUnit.HOURS))
                .build();

        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of(clientId));
        when(securityEventRepository.findByClientIdAndTimestampBetween(anyString(), any(), any()))
                .thenReturn(events);
        when(clientBaselineRepository.findByClientId(clientId))
                .thenReturn(Optional.of(baseline));

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: no anomalies detected (behavior is normal)
        verify(anomalyDetectionRepository, never()).saveAll(any());
        verify(notificationService, never()).notifyAnomaly(any());

        // Baseline updated once
        verify(clientBaselineRepository).save(any(ClientBaselineEntity.class));
    }

    @Test
    void analyzeAnomalies_withAnomalousBehavior_detectsAndNotifies() {
        // Given: client has significantly different behavior from baseline
        String clientId = "client1";
        List<SecurityEventEntity> events = createTestEvents(clientId, 100); // Much higher than baseline

        ClientBaselineEntity baseline = ClientBaselineEntity.builder()
                .clientId(clientId)
                .avgRequestRate(10.0) // Baseline is 10 requests/hour
                .avgEndpointDiversity(5.0)
                .avgPayloadSize(20.0)
                .avgErrorRate(0.1)
                .lastUpdated(Instant.now().minus(1, ChronoUnit.HOURS))
                .build();

        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of(clientId));
        when(securityEventRepository.findByClientIdAndTimestampBetween(anyString(), any(), any()))
                .thenReturn(events);
        when(clientBaselineRepository.findByClientId(clientId))
                .thenReturn(Optional.of(baseline));

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: anomalies detected
        verify(anomalyDetectionRepository).saveAll(anomalyListCaptor.capture());
        List<AnomalyDetectionEntity> anomalies = anomalyListCaptor.getValue();
        assertThat(anomalies).isNotEmpty();

        // Verify anomaly has correct structure
        AnomalyDetectionEntity anomaly = anomalies.get(0);
        assertThat(anomaly.getClientId()).isEqualTo(clientId);
        assertThat(anomaly.getMetricName()).isNotNull();
        assertThat(anomaly.getExpectedValue()).isNotNull();
        assertThat(anomaly.getActualValue()).isNotNull();
        assertThat(Math.abs(anomaly.getZScore())).isGreaterThan(3.0);

        // Notifications sent
        verify(notificationService, atLeastOnce()).notifyAnomaly(any());

        // Baseline updated once
        verify(clientBaselineRepository).save(any(ClientBaselineEntity.class));
    }

    @Test
    void analyzeAnomalies_withMultipleClients_processesAll() {
        // Given: multiple clients with events
        String client1 = "client1";
        String client2 = "client2";

        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of(client1, client2));
        when(securityEventRepository.findByClientIdAndTimestampBetween(eq(client1), any(), any()))
                .thenReturn(createTestEvents(client1, 10));
        when(securityEventRepository.findByClientIdAndTimestampBetween(eq(client2), any(), any()))
                .thenReturn(createTestEvents(client2, 10));
        when(clientBaselineRepository.findByClientId(anyString()))
                .thenReturn(Optional.empty());

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: both clients processed (initial baselines created)
        verify(clientBaselineRepository, times(2)).save(any(ClientBaselineEntity.class));
    }

    @Test
    void analyzeAnomalies_withClientError_continuesWithOtherClients() {
        // Given: one client throws error, another is normal
        String client1 = "client1";
        String client2 = "client2";

        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of(client1, client2));
        when(securityEventRepository.findByClientIdAndTimestampBetween(eq(client1), any(), any()))
                .thenThrow(new RuntimeException("Database error"));
        when(securityEventRepository.findByClientIdAndTimestampBetween(eq(client2), any(), any()))
                .thenReturn(createTestEvents(client2, 10));
        when(clientBaselineRepository.findByClientId(client2))
                .thenReturn(Optional.empty());

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: client2 still processed despite client1 error
        verify(clientBaselineRepository).save(any(ClientBaselineEntity.class));
    }

    @Test
    void analyzeAnomalies_updatesBaselineWithExponentialMovingAverage() {
        // Given: client has events and existing baseline with significantly different values
        String clientId = "client1";
        List<SecurityEventEntity> events = createTestEvents(clientId, 50); // More events for different rate

        ClientBaselineEntity baseline = ClientBaselineEntity.builder()
                .clientId(clientId)
                .avgRequestRate(1.0) // Much lower than actual rate
                .avgEndpointDiversity(2.0)
                .avgPayloadSize(10.0)
                .avgErrorRate(0.5)
                .lastUpdated(Instant.now().minus(1, ChronoUnit.HOURS))
                .build();

        when(securityEventRepository.findDistinctClientIdsByTimestampBetween(any(), any()))
                .thenReturn(List.of(clientId));
        when(securityEventRepository.findByClientIdAndTimestampBetween(anyString(), any(), any()))
                .thenReturn(events);
        when(clientBaselineRepository.findByClientId(clientId))
                .thenReturn(Optional.of(baseline));

        // When: analyze anomalies
        anomalyAnalyzer.analyzeAnomalies();

        // Then: baseline updated with EMA
        verify(clientBaselineRepository).save(baselineCaptor.capture());
        ClientBaselineEntity updatedBaseline = baselineCaptor.getValue();

        // Verify EMA calculation: new = alpha * current + (1 - alpha) * old
        // With alpha = 0.3, new value should be between old and current
        // Current rate: 50 events / 24 hours = 2.08, old = 1.0
        // Expected: 0.3 * 2.08 + 0.7 * 1.0 = 1.324
        assertThat(updatedBaseline.getAvgRequestRate()).isBetween(1.0, 3.0);
        assertThat(updatedBaseline.getLastUpdated()).isNotNull();
    }

    /**
     * Helper method to create test events.
     */
    private List<SecurityEventEntity> createTestEvents(String clientId, int count) {
        List<SecurityEventEntity> events = new ArrayList<>();
        Instant now = Instant.now();

        for (int i = 0; i < count; i++) {
            events.add(SecurityEventEntity.builder()
                    .eventId("event-" + i)
                    .eventType("DETECTION")
                    .clientId(clientId)
                    .timestamp(now.minus(i, ChronoUnit.MINUTES))
                    .threatScore(30)
                    .requestMethod("GET")
                    .requestPath("/api/endpoint" + (i % 5))
                    .requestIp("192.168.1." + (i % 255))
                    .userAgent("TestAgent")
                    .detectorResults("{}")
                    .decision("ALLOW")
                    .build());
        }

        return events;
    }
}
