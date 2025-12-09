package com.example.Gateway.analytics.listener;

import com.example.Gateway.analytics.entity.SecurityEventEntity;
import com.example.Gateway.analytics.repository.SecurityEventRepository;
import com.example.Gateway.security.model.SecurityEvent;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;

/**
 * RabbitMQ listener for security events.
 * 
 * Consumes security events from the gateway, parses them, and persists to database.
 * Implements message acknowledgment on successful persistence and handles database
 * failures with retry and dead letter queue.
 * 
 * Requirements: 15.1, 15.2, 15.3, 15.4, 15.5
 */
@Component
@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
    name = "analytics.consumer.enabled",
    havingValue = "true",
    matchIfMissing = false
)
public class EventListener {

    private static final Logger logger = LoggerFactory.getLogger(EventListener.class);
    private static final int BATCH_SIZE = 20;

    private final SecurityEventRepository securityEventRepository;
    private final ObjectMapper objectMapper;
    private final List<SecurityEvent> eventBatch;

    public EventListener(SecurityEventRepository securityEventRepository, ObjectMapper objectMapper) {
        this.securityEventRepository = securityEventRepository;
        this.objectMapper = objectMapper;
        this.eventBatch = new ArrayList<>();
    }

    /**
     * Listens to security events from RabbitMQ and persists them to database.
     * 
     * Uses AUTO acknowledgment mode configured in application properties.
     * If database operation fails, the exception propagates and RabbitMQ will:
     * 1. Not acknowledge the message
     * 2. Retry based on retry configuration
     * 3. Move to dead letter queue after max retries
     * 
     * Requirements: 15.1, 15.2, 15.3, 15.4
     */
    @RabbitListener(queues = "security.events.queue")
    @Transactional
    public void handleSecurityEvent(SecurityEvent event) {
        try {
            logger.debug("Received security event: eventId={}, eventType={}, clientId={}", 
                    event.getEventId(), event.getEventType(), event.getClientId());

            // Check for duplicate events (idempotency)
            if (securityEventRepository.existsByEventId(event.getEventId())) {
                logger.info("Duplicate event detected, skipping: eventId={}", event.getEventId());
                return;
            }

            // Parse and persist event
            SecurityEventEntity entity = parseEvent(event);
            securityEventRepository.save(entity);

            logger.info("Successfully persisted security event: eventId={}, eventType={}, clientId={}, threatScore={}", 
                    event.getEventId(), event.getEventType(), event.getClientId(), event.getThreatScore());

        } catch (DataAccessException e) {
            // Database failure - log and rethrow to trigger retry/DLQ
            logger.error("Database error while persisting event: eventId={}, error={}", 
                    event.getEventId(), e.getMessage(), e);
            throw e; // Propagate to trigger retry mechanism
        } catch (Exception e) {
            // Unexpected error - log and rethrow
            logger.error("Unexpected error while processing event: eventId={}, error={}", 
                    event.getEventId(), e.getMessage(), e);
            throw new RuntimeException("Failed to process security event", e);
        }
    }

    /**
     * Batch listener for improved performance.
     * 
     * Processes multiple events in a single transaction, reducing database overhead.
     * 
     * Requirements: 15.5
     */
    @RabbitListener(queues = "security.events.queue", containerFactory = "batchListenerContainerFactory")
    @Transactional
    public void handleSecurityEventBatch(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return;
        }

        logger.debug("Received batch of {} security events", events.size());

        try {
            List<SecurityEventEntity> entities = new ArrayList<>();

            for (SecurityEvent event : events) {
                // Check for duplicates
                if (securityEventRepository.existsByEventId(event.getEventId())) {
                    logger.debug("Duplicate event in batch, skipping: eventId={}", event.getEventId());
                    continue;
                }

                // Parse event
                SecurityEventEntity entity = parseEvent(event);
                entities.add(entity);
            }

            // Batch save for performance
            if (!entities.isEmpty()) {
                securityEventRepository.saveAll(entities);
                logger.info("Successfully persisted batch of {} security events", entities.size());
            }

        } catch (DataAccessException e) {
            // Database failure - log and rethrow to trigger retry/DLQ
            logger.error("Database error while persisting event batch: size={}, error={}", 
                    events.size(), e.getMessage(), e);
            throw e; // Propagate to trigger retry mechanism
        } catch (Exception e) {
            // Unexpected error - log and rethrow
            logger.error("Unexpected error while processing event batch: size={}, error={}", 
                    events.size(), e.getMessage(), e);
            throw new RuntimeException("Failed to process security event batch", e);
        }
    }

    /**
     * Parses SecurityEvent to SecurityEventEntity.
     * 
     * Converts detector results map to JSON string for storage.
     * 
     * Requirements: 15.2, 15.3
     */
    private SecurityEventEntity parseEvent(SecurityEvent event) {
        try {
            // Convert detector results map to JSON string
            String detectorResultsJson = objectMapper.writeValueAsString(event.getDetectorResults());

            return SecurityEventEntity.builder()
                    .eventId(event.getEventId())
                    .eventType(event.getEventType())
                    .clientId(event.getClientId())
                    .timestamp(event.getTimestamp())
                    .threatScore(event.getThreatScore())
                    .requestMethod(event.getRequestMethod())
                    .requestPath(event.getRequestPath())
                    .requestIp(event.getRequestIp())
                    .userAgent(event.getUserAgent())
                    .detectorResults(detectorResultsJson)
                    .decision(event.getDecision())
                    .build();

        } catch (JsonProcessingException e) {
            logger.error("Failed to serialize detector results for event: eventId={}", 
                    event.getEventId(), e);
            // Store empty JSON object if serialization fails
            return SecurityEventEntity.builder()
                    .eventId(event.getEventId())
                    .eventType(event.getEventType())
                    .clientId(event.getClientId())
                    .timestamp(event.getTimestamp())
                    .threatScore(event.getThreatScore())
                    .requestMethod(event.getRequestMethod())
                    .requestPath(event.getRequestPath())
                    .requestIp(event.getRequestIp())
                    .userAgent(event.getUserAgent())
                    .detectorResults("{}")
                    .decision(event.getDecision())
                    .build();
        }
    }
}
