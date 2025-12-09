package com.example.Gateway.analytics.listener;

import com.example.Gateway.analytics.entity.SecurityEventEntity;
import com.example.Gateway.analytics.repository.SecurityEventRepository;
import com.example.Gateway.security.model.SecurityEvent;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessException;

import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * Unit tests for EventListener.
 * 
 * Tests event parsing, persistence, error handling, and batch processing.
 * 
 * Requirements: 15.1, 15.2, 15.3, 15.4, 15.5
 */
@ExtendWith(MockitoExtension.class)
class EventListenerTest {

    @Mock
    private SecurityEventRepository securityEventRepository;

    private ObjectMapper objectMapper;
    private EventListener eventListener;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        objectMapper.registerModule(new JavaTimeModule());
        eventListener = new EventListener(securityEventRepository, objectMapper);
    }

    @Test
    void handleSecurityEvent_shouldPersistEvent() {
        // Given: a security event
        Map<String, Object> detectorResults = new HashMap<>();
        detectorResults.put("rateLimit", Map.of("triggered", true, "penalty", 20));
        
        SecurityEvent event = new SecurityEvent(
                "event-123",
                "DETECTION",
                "client-456",
                Instant.now(),
                45,
                "GET",
                "/api/users",
                "192.168.1.1",
                "Mozilla/5.0",
                detectorResults,
                "WARN"
        );

        when(securityEventRepository.existsByEventId("event-123")).thenReturn(false);
        when(securityEventRepository.save(any(SecurityEventEntity.class))).thenAnswer(i -> i.getArgument(0));

        // When: event is handled
        eventListener.handleSecurityEvent(event);

        // Then: event is persisted
        ArgumentCaptor<SecurityEventEntity> captor = ArgumentCaptor.forClass(SecurityEventEntity.class);
        verify(securityEventRepository).save(captor.capture());

        SecurityEventEntity savedEntity = captor.getValue();
        assertThat(savedEntity.getEventId()).isEqualTo("event-123");
        assertThat(savedEntity.getEventType()).isEqualTo("DETECTION");
        assertThat(savedEntity.getClientId()).isEqualTo("client-456");
        assertThat(savedEntity.getThreatScore()).isEqualTo(45);
        assertThat(savedEntity.getRequestMethod()).isEqualTo("GET");
        assertThat(savedEntity.getRequestPath()).isEqualTo("/api/users");
        assertThat(savedEntity.getRequestIp()).isEqualTo("192.168.1.1");
        assertThat(savedEntity.getUserAgent()).isEqualTo("Mozilla/5.0");
        assertThat(savedEntity.getDecision()).isEqualTo("WARN");
        assertThat(savedEntity.getDetectorResults()).contains("rateLimit");
    }

    @Test
    void handleSecurityEvent_shouldSkipDuplicateEvents() {
        // Given: an event that already exists
        SecurityEvent event = new SecurityEvent(
                "event-123",
                "DETECTION",
                "client-456",
                Instant.now(),
                45,
                "GET",
                "/api/users",
                "192.168.1.1",
                "Mozilla/5.0",
                new HashMap<>(),
                "WARN"
        );

        when(securityEventRepository.existsByEventId("event-123")).thenReturn(true);

        // When: event is handled
        eventListener.handleSecurityEvent(event);

        // Then: event is not saved (idempotency)
        verify(securityEventRepository, never()).save(any());
    }

    @Test
    void handleSecurityEvent_shouldPropagateDataAccessException() {
        // Given: database failure
        SecurityEvent event = new SecurityEvent(
                "event-123",
                "DETECTION",
                "client-456",
                Instant.now(),
                45,
                "GET",
                "/api/users",
                "192.168.1.1",
                "Mozilla/5.0",
                new HashMap<>(),
                "WARN"
        );

        when(securityEventRepository.existsByEventId("event-123")).thenReturn(false);
        when(securityEventRepository.save(any())).thenThrow(new TestDataAccessException("Database error"));

        // When/Then: exception is propagated for retry
        assertThatThrownBy(() -> eventListener.handleSecurityEvent(event))
                .isInstanceOf(DataAccessException.class)
                .hasMessageContaining("Database error");
    }

    @Test
    void handleSecurityEventBatch_shouldPersistMultipleEvents() {
        // Given: a batch of events
        List<SecurityEvent> events = Arrays.asList(
                createTestEvent("event-1", "client-1", 30),
                createTestEvent("event-2", "client-2", 50),
                createTestEvent("event-3", "client-3", 70)
        );

        when(securityEventRepository.existsByEventId(anyString())).thenReturn(false);
        when(securityEventRepository.saveAll(anyList())).thenAnswer(i -> i.getArgument(0));

        // When: batch is handled
        eventListener.handleSecurityEventBatch(events);

        // Then: all events are persisted in batch
        ArgumentCaptor<List<SecurityEventEntity>> captor = ArgumentCaptor.forClass(List.class);
        verify(securityEventRepository).saveAll(captor.capture());

        List<SecurityEventEntity> savedEntities = captor.getValue();
        assertThat(savedEntities).hasSize(3);
        assertThat(savedEntities.get(0).getEventId()).isEqualTo("event-1");
        assertThat(savedEntities.get(1).getEventId()).isEqualTo("event-2");
        assertThat(savedEntities.get(2).getEventId()).isEqualTo("event-3");
    }

    @Test
    void handleSecurityEventBatch_shouldSkipDuplicatesInBatch() {
        // Given: a batch with some duplicates
        List<SecurityEvent> events = Arrays.asList(
                createTestEvent("event-1", "client-1", 30),
                createTestEvent("event-2", "client-2", 50),
                createTestEvent("event-3", "client-3", 70)
        );

        when(securityEventRepository.existsByEventId("event-1")).thenReturn(false);
        when(securityEventRepository.existsByEventId("event-2")).thenReturn(true); // duplicate
        when(securityEventRepository.existsByEventId("event-3")).thenReturn(false);
        when(securityEventRepository.saveAll(anyList())).thenAnswer(i -> i.getArgument(0));

        // When: batch is handled
        eventListener.handleSecurityEventBatch(events);

        // Then: only non-duplicate events are persisted
        ArgumentCaptor<List<SecurityEventEntity>> captor = ArgumentCaptor.forClass(List.class);
        verify(securityEventRepository).saveAll(captor.capture());

        List<SecurityEventEntity> savedEntities = captor.getValue();
        assertThat(savedEntities).hasSize(2);
        assertThat(savedEntities.get(0).getEventId()).isEqualTo("event-1");
        assertThat(savedEntities.get(1).getEventId()).isEqualTo("event-3");
    }

    @Test
    void handleSecurityEventBatch_shouldHandleEmptyBatch() {
        // Given: empty batch
        List<SecurityEvent> events = Collections.emptyList();

        // When: batch is handled
        eventListener.handleSecurityEventBatch(events);

        // Then: no database operations
        verify(securityEventRepository, never()).saveAll(any());
    }

    @Test
    void handleSecurityEventBatch_shouldPropagateDataAccessException() {
        // Given: database failure during batch save
        List<SecurityEvent> events = Arrays.asList(
                createTestEvent("event-1", "client-1", 30)
        );

        when(securityEventRepository.existsByEventId(anyString())).thenReturn(false);
        when(securityEventRepository.saveAll(anyList())).thenThrow(new TestDataAccessException("Batch save failed"));

        // When/Then: exception is propagated for retry
        assertThatThrownBy(() -> eventListener.handleSecurityEventBatch(events))
                .isInstanceOf(DataAccessException.class)
                .hasMessageContaining("Batch save failed");
    }

    @Test
    void handleSecurityEvent_shouldHandleNullDetectorResults() {
        // Given: event with null detector results
        SecurityEvent event = new SecurityEvent(
                "event-123",
                "DETECTION",
                "client-456",
                Instant.now(),
                0,
                "GET",
                "/api/users",
                "192.168.1.1",
                "Mozilla/5.0",
                null,
                "ALLOW"
        );

        when(securityEventRepository.existsByEventId("event-123")).thenReturn(false);
        when(securityEventRepository.save(any(SecurityEventEntity.class))).thenAnswer(i -> i.getArgument(0));

        // When: event is handled
        eventListener.handleSecurityEvent(event);

        // Then: event is persisted with empty JSON object
        ArgumentCaptor<SecurityEventEntity> captor = ArgumentCaptor.forClass(SecurityEventEntity.class);
        verify(securityEventRepository).save(captor.capture());

        SecurityEventEntity savedEntity = captor.getValue();
        assertThat(savedEntity.getDetectorResults()).isEqualTo("{}");
    }

    private SecurityEvent createTestEvent(String eventId, String clientId, int threatScore) {
        return new SecurityEvent(
                eventId,
                "DETECTION",
                clientId,
                Instant.now(),
                threatScore,
                "GET",
                "/api/test",
                "192.168.1.1",
                "TestAgent",
                new HashMap<>(),
                "ALLOW"
        );
    }

    /**
     * Test implementation of DataAccessException for testing error handling.
     */
    private static class TestDataAccessException extends DataAccessException {
        public TestDataAccessException(String msg) {
            super(msg);
        }
    }
}
