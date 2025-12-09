# Implementation Plan

- [x] 1. Set up dependencies and configuration infrastructure





  - Add Redis and RabbitMQ dependencies to pom.xml
  - Create configuration properties classes for all security settings
  - Set up Redis connection pool configuration
  - Set up RabbitMQ exchange and queue configuration
  - _Requirements: 13.1, 14.1, 17.1_

- [x] 2. Implement core data models and interfaces





  - Create SecurityContext class with clientId, request, response, and attributes
  - Create DetectionResult class with detectorName, penaltyScore, triggered, and metadata
  - Create ThreatScore class with score, contributions, timestamps
  - Create Decision class with type, reason, and headers
  - Create SecurityEvent class with all event metadata fields
  - Create BlocklistEntry class with clientId, score, reason, timestamps
  - _Requirements: 3.1, 4.1, 12.1, 14.1_

- [x] 3. Implement Redis service layer





  - Create RedisService interface with counter, hash, sorted set, and HyperLogLog operations
  - Implement RedisService with Lettuce client
  - Add error handling with fail-open behavior for all Redis operations
  - Configure connection pooling (max 20 connections, 100ms wait, 50ms timeout)
  - _Requirements: 13.1, 13.2, 13.3, 13.4_

- [ ]* 3.1 Write property test for Redis service
  - **Property 53: Redis data structures match operation type**
  - **Validates: Requirements 13.2**

- [ ]* 3.2 Write property test for Redis atomicity
  - **Property 55: Counter operations are atomic**
  - **Validates: Requirements 13.4**

- [ ]* 3.3 Write unit tests for Redis error handling
  - Test connection failures return default values
  - Test operations log errors and continue
  - _Requirements: 13.3_

- [x] 4. Implement RabbitMQ event publishing





  - Create EventPublisher class with async publishing
  - Configure RabbitMQ template with publisher confirms
  - Implement error handling with fail-open behavior
  - Add optional fallback to local file logging
  - _Requirements: 14.1, 14.2, 14.3, 14.4, 14.5_

- [ ]* 4.1 Write property test for event publishing
  - **Property 56: Security events published to RabbitMQ**
  - **Validates: Requirements 14.1**

- [ ]* 4.2 Write property test for async publishing
  - **Property 57: Event publishing is asynchronous**
  - **Validates: Requirements 14.2**

- [ ]* 4.3 Write property test for event metadata
  - **Property 59: Events include standard metadata**
  - **Validates: Requirements 14.4**

- [ ]* 4.4 Write property test for routing keys
  - **Property 60: Event types use different routing keys**
  - **Validates: Requirements 14.5**

- [x] 5. Implement ClientId extraction





  - Create ClientIdExtractor interface
  - Implement extraction logic: JWT subject → API key → X-Forwarded-For → remote address
  - Add hash generation for anonymous requests (IP + User-Agent)
  - _Requirements: 11.2_

- [ ]* 5.1 Write property test for clientId extraction
  - **Property 47: ClientId extraction is deterministic**
  - **Validates: Requirements 11.2**

- [x] 6. Implement Blocklist service





  - Create BlocklistService with Redis sorted set backend
  - Implement isBlocked, block, unblock, and getEntry methods
  - Add TTL calculation based on threat score severity
  - Implement periodic cleanup job for expired entries
  - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5_

- [ ]* 6.1 Write property test for blocklist blocking
  - **Property 15: Blocklisted clients receive 403**
  - **Validates: Requirements 4.2**

- [ ]* 6.2 Write property test for severity-based TTL
  - **Property 14: Blocklist entries have severity-based TTL**
  - **Validates: Requirements 4.3**

- [ ]* 6.3 Write property test for manual operations
  - **Property 16: Manual blocklist operations work**
  - **Validates: Requirements 4.5**

- [ ]* 6.4 Write unit tests for blocklist service
  - Test blocklist entry creation
  - Test TTL calculation for different score ranges
  - Test cleanup job removes expired entries
  - _Requirements: 4.1, 4.3, 4.4_


- [x] 7. Implement detector interface and base class





  - Create Detector interface with detect, getDetectorName, and isEnabled methods
  - Create abstract BaseDetector class with common functionality
  - Add configuration support for enabling/disabling detectors
  - _Requirements: 17.4_

- [x] 8. Implement Rate Limit Detector





  - Create RateLimitDetector implementing Detector interface
  - Use Redis INCR with EXPIRE for sliding window counters
  - Support multiple rate limits: global, read, write, auth endpoints
  - Add rate limit header generation (X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset)
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

- [ ]* 8.1 Write property test for rate limit tracking
  - **Property 1: Rate limit tracking accuracy**
  - **Validates: Requirements 1.1**

- [ ]* 8.2 Write property test for rate limit violations
  - **Property 2: Rate limit violation triggers penalty**
  - **Validates: Requirements 1.2**

- [ ]* 8.3 Write property test for rate limit TTL
  - **Property 3: Rate limit TTL matches window**
  - **Validates: Requirements 1.3**

- [ ]* 8.4 Write property test for endpoint categories
  - **Property 4: Endpoint category rate limits are independent**
  - **Validates: Requirements 1.4**

- [ ]* 8.5 Write property test for rate limit headers
  - **Property 5: Rate limit headers presence**
  - **Validates: Requirements 1.5**

- [x] 9. Implement Honeypot Detector





  - Create HoneypotDetector implementing Detector interface
  - Load honeypot path patterns from configuration
  - Implement path matching logic
  - Return high penalty (80-100) on match
  - Validate honeypot paths don't conflict with registered routes
  - _Requirements: 2.1, 2.2, 2.3, 2.5_

- [ ]* 9.1 Write property test for honeypot penalties
  - **Property 6: Honeypot access triggers high penalty**
  - **Validates: Requirements 2.2**

- [ ]* 9.2 Write property test for honeypot events
  - **Property 7: Honeypot access publishes event**
  - **Validates: Requirements 2.3**

- [ ]* 9.3 Write property test for path conflicts
  - **Property 8: Honeypot paths don't conflict with legitimate routes**
  - **Validates: Requirements 2.5**

- [x] 10. Implement Endpoint Scan Detector





  - Create EndpointScanDetector implementing Detector interface
  - Use Redis HyperLogLog to count unique endpoints
  - Implement sliding window tracking
  - Add higher weighting for 404 responses
  - Include accessed endpoint list in detection metadata
  - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5_

- [ ]* 10.1 Write property test for scan counter
  - **Property 21: Endpoint scanning increments counter**
  - **Validates: Requirements 6.1**

- [ ]* 10.2 Write property test for scan threshold
  - **Property 22: Scan threshold triggers penalty**
  - **Validates: Requirements 6.2**

- [ ]* 10.3 Write property test for sliding window
  - **Property 23: Scan detection uses sliding window**
  - **Validates: Requirements 6.3**

- [ ]* 10.4 Write property test for 404 weighting
  - **Property 24: 404 responses weighted higher in scans**
  - **Validates: Requirements 6.4**

- [ ]* 10.5 Write property test for endpoint list in events
  - **Property 25: Scan events include endpoint list**
  - **Validates: Requirements 6.5**

- [x] 11. Implement Failed Login Detector




  - Create FailedLoginDetector implementing Detector interface
  - Track failed auth attempts using Redis counters
  - Implement counter reset on successful authentication
  - Support separate tracking for different auth endpoints
  - Set TTL equal to tracking window duration
  - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5_

- [ ]* 11.1 Write property test for failed login counter
  - **Property 26: Failed logins increment counter**
  - **Validates: Requirements 7.1**

- [ ]* 11.2 Write property test for failed login threshold
  - **Property 27: Failed login threshold triggers penalty**
  - **Validates: Requirements 7.2**

- [ ]* 11.3 Write property test for counter TTL
  - **Property 28: Failed login counter TTL matches window**
  - **Validates: Requirements 7.3**

- [ ]* 11.4 Write property test for counter reset
  - **Property 29: Successful auth resets failed login counter**
  - **Validates: Requirements 7.4**

- [ ]* 11.5 Write property test for endpoint separation
  - **Property 30: Auth endpoints tracked separately**
  - **Validates: Requirements 7.5**

- [x] 12. Implement Spam Detector




  - Create SpamDetector implementing Detector interface
  - Track POST and DELETE operations using Redis counters
  - Implement separate thresholds for each method
  - Support endpoint-specific thresholds for high-traffic endpoints
  - Include method distribution statistics in detection metadata
  - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5_

- [ ]* 12.1 Write property test for write operation tracking
  - **Property 31: Write operations tracked per client**
  - **Validates: Requirements 8.1**

- [ ]* 12.2 Write property test for write threshold
  - **Property 32: Write threshold triggers penalty**
  - **Validates: Requirements 8.2**

- [ ]* 12.3 Write property test for separate thresholds
  - **Property 33: POST and DELETE have separate thresholds**
  - **Validates: Requirements 8.3**

- [ ]* 12.4 Write property test for method distribution
  - **Property 34: Spam events include method distribution**
  - **Validates: Requirements 8.4**

- [ ]* 12.5 Write property test for endpoint-specific thresholds
  - **Property 35: Endpoint-specific spam thresholds**
  - **Validates: Requirements 8.5**
-

- [x] 13. Implement Error Rate Detector




  - Create ErrorRateDetector implementing Detector interface
  - Track total requests, 4xx errors, and 5xx errors using Redis counters
  - Calculate error rate percentage
  - Implement sliding window for rate calculation
  - Support different thresholds for different error code ranges
  - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5_

- [ ]* 13.1 Write property test for error counter
  - **Property 36: Error responses increment counters**
  - **Validates: Requirements 9.1**

- [ ]* 13.2 Write property test for error rate threshold
  - **Property 37: High error rate triggers penalty**
  - **Validates: Requirements 9.2**

- [ ]* 13.3 Write property test for separate error tracking
  - **Property 38: 4xx and 5xx tracked separately**
  - **Validates: Requirements 9.3**

- [ ]* 13.4 Write property test for sliding window
  - **Property 39: Error rate uses sliding window**
  - **Validates: Requirements 9.4**

- [ ]* 13.5 Write property test for error code ranges
  - **Property 40: Error code ranges have different thresholds**
  - **Validates: Requirements 9.5**

- [x] 14. Implement Anomaly Detector





  - Create AnomalyDetector implementing Detector interface
  - Track client behavior baselines in Redis hashes
  - Calculate z-scores for current behavior vs baseline
  - Use configurable standard deviation threshold
  - Fall back to system-wide averages for new clients
  - Include anomaly details in detection metadata
  - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5_

- [ ]* 14.1 Write property test for baseline tracking
  - **Property 17: Baselines are tracked per client**
  - **Validates: Requirements 5.1**

- [ ]* 14.2 Write property test for anomalous behavior
  - **Property 18: Anomalous behavior increases score**
  - **Validates: Requirements 5.2**

- [ ]* 14.3 Write property test for anomaly events
  - **Property 19: Anomaly detection publishes events**
  - **Validates: Requirements 5.3**

- [ ]* 14.4 Write property test for z-score threshold
  - **Property 20: Z-score threshold is configurable**
  - **Validates: Requirements 5.5**

- [x] 15. Implement Detection Orchestrator





  - Create DetectionOrchestrator class
  - Retrieve all detector beans from Spring context
  - Execute enabled detectors in parallel using CompletableFuture
  - Implement timeout handling (100ms per detector)
  - Collect and return detection results
  - Log and skip detectors that timeout or throw exceptions
  - _Requirements: 11.1, 11.5_

- [ ]* 15.1 Write unit tests for orchestrator
  - Test parallel execution of detectors
  - Test timeout handling
  - Test exception handling
  - Test filtering of disabled detectors
  - _Requirements: 11.5_

- [x] 16. Implement Threat Scoring Service




  - Create ThreatScoringService class
  - Implement weighted score calculation with configurable weights
  - Add score decay based on time elapsed
  - Store scores in Redis with TTL
  - Retrieve and update existing scores
  - Cap scores at 100
  - _Requirements: 3.1, 3.2, 3.5_

- [ ]* 16.1 Write property test for weighted sum
  - **Property 9: Threat score is weighted sum**
  - **Validates: Requirements 3.1**

- [ ]* 16.2 Write property test for score storage
  - **Property 10: Threat score storage includes TTL**
  - **Validates: Requirements 3.2**

- [ ]* 16.3 Write property test for detector weights
  - **Property 13: Detector weights affect scores**
  - **Validates: Requirements 3.5**

- [x] 17. Implement Decision Engine





  - Create DecisionEngine class
  - Implement threshold-based decision logic (ALLOW, WARN, BLOCK)
  - Add security headers for WARN and ALLOW decisions
  - Integrate with BlocklistService for blocklist checks
  - Trigger blocklist addition for high scores
  - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5, 3.3, 3.4_

- [ ]* 17.1 Write property test for decision thresholds
  - **Property 51: Decision engine follows threshold rules**
  - **Validates: Requirements 12.2, 12.3, 12.4**

- [ ]* 17.2 Write property test for high score blocklist
  - **Property 11: High scores trigger blocklist**
  - **Validates: Requirements 3.3**

- [ ]* 17.3 Write property test for warning headers
  - **Property 12: Warning range adds security headers**
  - **Validates: Requirements 3.4**

- [ ]* 17.4 Write property test for block events
  - **Property 52: Block decisions publish events before response**
  - **Validates: Requirements 12.5**

- [x] 18. Implement Response Interceptor





  - Create ResponseInterceptor implementing HandlerInterceptor
  - Extract clientId from request attributes
  - Update Redis counters based on response status
  - Track total requests, 4xx errors, 5xx errors, failed logins
  - Implement non-blocking error handling
  - _Requirements: 7.1, 9.1_

- [ ]* 18.1 Write unit tests for response interceptor
  - Test counter updates for different status codes
  - Test clientId extraction from attributes
  - Test error handling doesn't affect response
  - _Requirements: 7.1, 9.1_

- [x] 19. Implement Security Gateway Filter





  - Create SecurityGatewayFilter extending OncePerRequestFilter
  - Extract clientId using ClientIdExtractor
  - Check blocklist via BlocklistService
  - Execute detectors via DetectionOrchestrator
  - Calculate threat score via ThreatScoringService
  - Make decision via DecisionEngine
  - Enforce action (block, warn, allow)
  - Publish events asynchronously
  - Add security metadata to request attributes
  - Implement fail-open error handling
  - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5_

- [ ]* 19.1 Write property test for filter ordering
  - **Property 46: Security filter executes before JWT filter**
  - **Validates: Requirements 11.1**

- [ ]* 19.2 Write property test for early blocking
  - **Property 48: Blocklisted clients blocked early**
  - **Validates: Requirements 11.3**

- [ ]* 19.3 Write property test for metadata propagation
  - **Property 49: Security metadata added to request**
  - **Validates: Requirements 11.4**

- [ ]* 19.4 Write property test for fail-open
  - **Property 50: Filter errors fail open**
  - **Validates: Requirements 11.5**

- [ ]* 19.5 Write integration tests for full request flow
  - Test complete flow: request → filter → detectors → decision → response
  - Test blocklist check prevents downstream processing
  - Test security headers added to response
  - _Requirements: 11.1, 11.3, 11.4_

- [x] 20. Integrate Security Filter with Spring Security




  - Update SecurityConfig to add SecurityGatewayFilter before JWTFilter
  - Configure filter ordering
  - Ensure CORS filter runs before security filter
  - Test filter chain integration
  - _Requirements: 11.1_

- [ ]* 20.1 Write integration test for filter chain
  - Test SecurityGatewayFilter runs before JWTFilter
  - Test CORS filter runs before SecurityGatewayFilter
  - _Requirements: 11.1_

- [x] 21. Implement JWT and API Key validation enhancements





  - Enhance existing JWTFilter to increment failed auth counters
  - Add API key validation support
  - Return appropriate status codes (401 for JWT, 403 for API key)
  - Support dual credential validation
  - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5_

- [ ]* 21.1 Write property test for JWT validation
  - **Property 41: JWT validation checks signature, expiration, and issuer**
  - **Validates: Requirements 10.1**

- [ ]* 21.2 Write property test for API key validation
  - **Property 42: API key validation checks key store**
  - **Validates: Requirements 10.2**

- [ ]* 21.3 Write property test for failed JWT validation
  - **Property 43: Failed JWT validation returns 401 and increments counter**
  - **Validates: Requirements 10.3**

- [ ]* 21.4 Write property test for failed API key validation
  - **Property 44: Failed API key validation returns 403 and increments counter**
  - **Validates: Requirements 10.4**

- [ ]* 21.5 Write property test for dual credentials
  - **Property 45: Dual credentials use JWT subject as clientId**
  - **Validates: Requirements 10.5**

- [x] 22. Implement admin API endpoints for blocklist management





  - Create BlocklistController with endpoints for manual block/unblock
  - Add endpoint to list current blocklist entries
  - Add endpoint to get blocklist entry details
  - Secure endpoints with admin role requirement
  - _Requirements: 4.5_

- [ ]* 22.1 Write unit tests for blocklist controller
  - Test block endpoint adds entry
  - Test unblock endpoint removes entry
  - Test list endpoint returns all entries
  - Test admin authorization required
  - _Requirements: 4.5_

- [x] 23. Implement configuration validation





  - Create configuration validator that runs at startup
  - Validate all threshold values are positive and within valid ranges
  - Validate required properties are present
  - Validate honeypot paths don't conflict with routes
  - Fail fast with clear error messages on invalid configuration
  - _Requirements: 17.1, 17.2, 17.3_

- [ ]* 23.1 Write property test for configuration validation
  - **Property 70: Invalid configuration prevents startup**
  - **Validates: Requirements 17.3**

- [ ]* 23.2 Write property test for threshold independence
  - **Property 69: Configuration thresholds are independent**
  - **Validates: Requirements 17.2**

- [ ]* 23.3 Write unit tests for configuration validation
  - Test missing required properties fail startup
  - Test negative thresholds fail startup
  - Test invalid TTL values fail startup
  - _Requirements: 17.3_

- [x] 24. Implement observability and logging





  - Add structured logging with correlation IDs
  - Implement metrics emission for request counts, block counts, detector times, Redis latencies
  - Add log severity mapping (INFO for detections, WARN for blocks, ERROR for failures)
  - Support JSON log format when configured
  - Integrate with Micrometer for metrics
  - _Requirements: 18.1, 18.2, 18.3, 18.4_

- [ ]* 24.1 Write property test for log severity
  - **Property 72: Log severity matches event type**
  - **Validates: Requirements 18.1**

- [ ]* 24.2 Write property test for metrics emission
  - **Property 73: Metrics emitted for all requests**
  - **Validates: Requirements 18.2**

- [ ]* 24.3 Write property test for correlation IDs
  - **Property 74: Correlation IDs trace requests**
  - **Validates: Requirements 18.3**

- [ ]* 24.4 Write property test for JSON logging
  - **Property 75: JSON logging format when configured**
  - **Validates: Requirements 18.4**

- [x] 25. Checkpoint - Ensure all gateway tests pass





  - Ensure all tests pass, ask the user if questions arise.

- [x] 26. Create Analytics Consumer application





  - Create new Spring Boot application for Analytics Consumer
  - Set up RabbitMQ listener configuration
  - Set up JPA configuration for database persistence
  - Create database schema (security_events, anomaly_detections, client_baselines)
  - _Requirements: 15.1, 15.2, 15.3_

- [x] 27. Implement Event Listener





  - Create EventListener class with RabbitMQ listener
  - Parse incoming SecurityEvent messages
  - Persist events to database using JPA
  - Implement message acknowledgment on successful persistence
  - Handle database failures with retry and dead letter queue
  - Support batch processing for performance
  - _Requirements: 15.1, 15.2, 15.3, 15.4, 15.5_

- [ ]* 27.1 Write property test for event persistence
  - **Property 61: Analytics consumer persists all events**
  - **Validates: Requirements 15.2**

- [ ]* 27.2 Write property test for metadata storage
  - **Property 62: Event metadata stored in structured schema**
  - **Validates: Requirements 15.3**

- [ ]* 27.3 Write property test for message preservation
  - **Property 63: Database failures preserve messages**
  - **Validates: Requirements 15.4**

- [ ]* 27.4 Write property test for batch processing
  - **Property 64: Batch processing improves performance**
  - **Validates: Requirements 15.5**

- [x] 28. Implement Anomaly Analyzer




  - Create AnomalyAnalyzer scheduled job
  - Query events for lookback window per client
  - Calculate statistical aggregates (mean, std dev, percentiles)
  - Compare current metrics to baselines using z-scores
  - Create anomaly records for significant deviations
  - Update baselines with exponential moving average
  - Support configurable notification mechanisms
  - _Requirements: 16.1, 16.2, 16.3, 16.4, 16.5_

- [ ]* 28.1 Write property test for aggregate calculation
  - **Property 65: Statistical aggregates calculated per client**
  - **Validates: Requirements 16.1**

- [ ]* 28.2 Write property test for anomaly records
  - **Property 66: Significant deviations create anomaly records**
  - **Validates: Requirements 16.2**

- [ ]* 28.3 Write property test for lookback window
  - **Property 67: Anomaly calculation uses lookback window**
  - **Validates: Requirements 16.3**

- [ ]* 28.4 Write property test for notifications
  - **Property 68: Anomaly notifications are configurable**
  - **Validates: Requirements 16.4**

- [x] 29. Implement Baseline Updater





  - Create BaselineUpdater scheduled job
  - Calculate current behavior metrics per client
  - Update Redis baselines with exponential moving average
  - Persist baselines to database for durability
  - Handle new clients without historical data
  - _Requirements: 5.1, 5.4_

- [ ]* 29.1 Write unit tests for baseline updater
  - Test baseline calculation for existing clients
  - Test handling of new clients
  - Test exponential moving average calculation
  - _Requirements: 5.1, 5.4_

- [x] 30. Final Checkpoint - Ensure all tests pass





  - Ensure all tests pass, ask the user if questions arise.
