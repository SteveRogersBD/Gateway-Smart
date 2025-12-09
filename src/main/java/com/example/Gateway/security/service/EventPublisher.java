package com.example.Gateway.security.service;

import com.example.Gateway.configuration.RabbitMQConfig;
import com.example.Gateway.security.model.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.CompletableFuture;

/**
 * Service for publishing security events to RabbitMQ asynchronously.
 * Implements fail-open behavior with optional fallback to local file logging.
 */
@Service
public class EventPublisher {
    
    private static final Logger logger = LoggerFactory.getLogger(EventPublisher.class);
    private static final String FALLBACK_LOG_FILE = "security-events-fallback.log";
    private static final DateTimeFormatter TIMESTAMP_FORMATTER = DateTimeFormatter.ISO_INSTANT;
    
    private final RabbitTemplate rabbitTemplate;
    private final MetricsService metricsService;
    private final SecurityLogger securityLogger;
    private final boolean fallbackToFileEnabled;
    
    public EventPublisher(RabbitTemplate rabbitTemplate,
                         MetricsService metricsService,
                         SecurityLogger securityLogger) {
        this.rabbitTemplate = rabbitTemplate;
        this.metricsService = metricsService;
        this.securityLogger = securityLogger;
        // Fallback to file logging is enabled by default
        this.fallbackToFileEnabled = true;
    }
    
    /**
     * Publishes a security event to RabbitMQ asynchronously.
     * This method returns immediately without blocking the request processing thread.
     * 
     * @param event the security event to publish
     * @return CompletableFuture that completes when publishing is done
     */
    @Async
    public CompletableFuture<Void> publishAsync(SecurityEvent event) {
        return CompletableFuture.runAsync(() -> {
            try {
                String routingKey = determineRoutingKey(event.getEventType());
                
                rabbitTemplate.convertAndSend(
                    RabbitMQConfig.EXCHANGE_NAME,
                    routingKey,
                    event
                );
                
                logger.debug("Published security event: eventId={}, type={}, clientId={}, score={}", 
                    event.getEventId(), event.getEventType(), event.getClientId(), event.getThreatScore());
                
            } catch (Exception e) {
                // Fail-open: log error and optionally write to fallback file
                metricsService.recordRabbitMqError();
                securityLogger.logRabbitMqError(event.getEventType(), event.getClientId(), e);
                
                // Attempt fallback to local file logging
                if (fallbackToFileEnabled) {
                    writeFallbackLog(event, e);
                }
            }
        });
    }
    
    /**
     * Determines the appropriate routing key based on event type.
     * 
     * @param eventType the type of security event
     * @return the routing key for RabbitMQ
     */
    private String determineRoutingKey(String eventType) {
        if (eventType == null) {
            return RabbitMQConfig.ROUTING_KEY_DETECTION;
        }
        
        return switch (eventType.toUpperCase()) {
            case "BLOCK" -> RabbitMQConfig.ROUTING_KEY_BLOCK;
            case "ANOMALY" -> RabbitMQConfig.ROUTING_KEY_ANOMALY;
            case "DETECTION" -> RabbitMQConfig.ROUTING_KEY_DETECTION;
            default -> RabbitMQConfig.ROUTING_KEY_DETECTION;
        };
    }
    
    /**
     * Writes event to local fallback log file when RabbitMQ is unavailable.
     * This ensures events are not completely lost during RabbitMQ outages.
     * 
     * @param event the security event to log
     * @param error the exception that caused the fallback
     */
    private void writeFallbackLog(SecurityEvent event, Exception error) {
        try {
            Path logPath = Paths.get(FALLBACK_LOG_FILE);
            
            // Create file if it doesn't exist
            if (!Files.exists(logPath)) {
                Files.createFile(logPath);
            }
            
            String logEntry = formatEventForFallbackLog(event, error);
            
            Files.writeString(
                logPath, 
                logEntry + System.lineSeparator(), 
                StandardOpenOption.APPEND
            );
            
            logger.info("Security event written to fallback log: eventId={}", event.getEventId());
            
        } catch (IOException ioException) {
            // If even file logging fails, just log the error
            logger.error("Failed to write to fallback log file: {}", ioException.getMessage());
        }
    }
    
    /**
     * Formats a security event as a log entry for the fallback file.
     * 
     * @param event the security event
     * @param error the error that triggered the fallback
     * @return formatted log entry
     */
    private String formatEventForFallbackLog(SecurityEvent event, Exception error) {
        return String.format(
            "[%s] eventId=%s, type=%s, clientId=%s, score=%d, method=%s, path=%s, ip=%s, decision=%s, error=%s",
            TIMESTAMP_FORMATTER.format(event.getTimestamp()),
            event.getEventId(),
            event.getEventType(),
            event.getClientId(),
            event.getThreatScore(),
            event.getRequestMethod(),
            event.getRequestPath(),
            event.getRequestIp(),
            event.getDecision(),
            error.getMessage()
        );
    }
}
