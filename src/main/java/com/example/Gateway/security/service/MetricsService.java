package com.example.Gateway.security.service;

import com.example.Gateway.security.model.DecisionType;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Service for emitting metrics related to security gateway operations.
 * Integrates with Micrometer for metrics collection and export.
 */
@Service
public class MetricsService {

    private final MeterRegistry meterRegistry;

    // Counters
    private final Counter requestCounter;
    private final Counter blockCounter;
    private final Counter warnCounter;
    private final Counter allowCounter;
    private final Counter redisErrorCounter;
    private final Counter rabbitMqErrorCounter;
    private final Counter detectorErrorCounter;

    // Timers
    private final Timer filterExecutionTimer;
    private final Timer detectorExecutionTimer;
    private final Timer redisOperationTimer;
    private final Timer threatScoringTimer;
    private final Timer decisionEngineTimer;

    public MetricsService(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;

        // Initialize counters
        this.requestCounter = Counter.builder("security.gateway.requests.total")
                .description("Total number of requests processed by security gateway")
                .register(meterRegistry);

        this.blockCounter = Counter.builder("security.gateway.decisions.block")
                .description("Number of requests blocked")
                .register(meterRegistry);

        this.warnCounter = Counter.builder("security.gateway.decisions.warn")
                .description("Number of requests with warning")
                .register(meterRegistry);

        this.allowCounter = Counter.builder("security.gateway.decisions.allow")
                .description("Number of requests allowed")
                .register(meterRegistry);

        this.redisErrorCounter = Counter.builder("security.gateway.redis.errors")
                .description("Number of Redis operation errors")
                .register(meterRegistry);

        this.rabbitMqErrorCounter = Counter.builder("security.gateway.rabbitmq.errors")
                .description("Number of RabbitMQ publishing errors")
                .register(meterRegistry);

        this.detectorErrorCounter = Counter.builder("security.gateway.detector.errors")
                .description("Number of detector execution errors")
                .register(meterRegistry);

        // Initialize timers
        this.filterExecutionTimer = Timer.builder("security.gateway.filter.execution")
                .description("Time taken to execute security gateway filter")
                .register(meterRegistry);

        this.detectorExecutionTimer = Timer.builder("security.gateway.detector.execution")
                .description("Time taken to execute detectors")
                .register(meterRegistry);

        this.redisOperationTimer = Timer.builder("security.gateway.redis.operation")
                .description("Time taken for Redis operations")
                .register(meterRegistry);

        this.threatScoringTimer = Timer.builder("security.gateway.threat.scoring")
                .description("Time taken to calculate threat score")
                .register(meterRegistry);

        this.decisionEngineTimer = Timer.builder("security.gateway.decision.engine")
                .description("Time taken by decision engine")
                .register(meterRegistry);
    }

    /**
     * Record a processed request
     */
    public void recordRequest() {
        requestCounter.increment();
    }

    /**
     * Record a decision made by the decision engine
     */
    public void recordDecision(DecisionType decisionType) {
        switch (decisionType) {
            case BLOCK -> blockCounter.increment();
            case WARN -> warnCounter.increment();
            case ALLOW -> allowCounter.increment();
        }
    }

    /**
     * Record a Redis error
     */
    public void recordRedisError() {
        redisErrorCounter.increment();
    }

    /**
     * Record a RabbitMQ error
     */
    public void recordRabbitMqError() {
        rabbitMqErrorCounter.increment();
    }

    /**
     * Record a detector error
     */
    public void recordDetectorError(String detectorName) {
        Counter.builder("security.gateway.detector.errors")
                .tag("detector", detectorName)
                .description("Number of errors for specific detector")
                .register(meterRegistry)
                .increment();
    }

    /**
     * Record filter execution time
     */
    public void recordFilterExecution(long durationMillis) {
        filterExecutionTimer.record(durationMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Record detector execution time
     */
    public void recordDetectorExecution(String detectorName, long durationMillis) {
        Timer.builder("security.gateway.detector.execution")
                .tag("detector", detectorName)
                .description("Time taken by specific detector")
                .register(meterRegistry)
                .record(durationMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Record Redis operation time
     */
    public void recordRedisOperation(String operation, long durationMillis) {
        Timer.builder("security.gateway.redis.operation")
                .tag("operation", operation)
                .description("Time taken for specific Redis operation")
                .register(meterRegistry)
                .record(durationMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Record threat scoring time
     */
    public void recordThreatScoring(long durationMillis) {
        threatScoringTimer.record(durationMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Record decision engine time
     */
    public void recordDecisionEngine(long durationMillis) {
        decisionEngineTimer.record(durationMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Record detector execution with automatic timing
     */
    public <T> T recordDetectorExecutionWithTimer(String detectorName, java.util.function.Supplier<T> operation) {
        return Timer.builder("security.gateway.detector.execution")
                .tag("detector", detectorName)
                .register(meterRegistry)
                .record(operation);
    }

    /**
     * Record Redis operation with automatic timing
     */
    public <T> T recordRedisOperationWithTimer(String operation, java.util.function.Supplier<T> redisOperation) {
        return Timer.builder("security.gateway.redis.operation")
                .tag("operation", operation)
                .register(meterRegistry)
                .record(redisOperation);
    }
}
