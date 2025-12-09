# Security Gateway Design Document

## Overview

The Security Gateway is a Spring Boot application that provides inline threat detection and mitigation for backend services. It operates as a security layer that intercepts all incoming HTTP requests, evaluates them against multiple threat detection mechanisms, calculates aggregate threat scores, and enforces blocking decisions before requests reach backend services.

The system follows a layered architecture with clear separation of concerns:
- **Filter Layer**: Inline request interception and decision enforcement
- **Detection Layer**: Pluggable threat detectors that analyze request patterns
- **Scoring Layer**: Weighted aggregation of detection results
- **Storage Layer**: Redis for high-performance state management
- **Messaging Layer**: RabbitMQ for asynchronous event publishing
- **Analytics Layer**: Separate consumer service for historical analysis

The design prioritizes low latency (sub-10ms overhead), high throughput (10k+ requests/second), and fail-open behavior to prevent the security layer from becoming a single point of failure.

## Architecture

### System Context

```
┌─────────────┐         ┌──────────────────────────────────────┐         ┌─────────────┐
│   Clients   │────────▶│      Security Gateway                │────────▶│   Backend   │
│             │         │  ┌────────────────────────────────┐  │         │  Services   │
└─────────────┘         │  │  Security Filter Chain         │  │         └─────────────┘
                        │  │  1. SecurityGatewayFilter      │  │
                        │  │  2. JWTFilter (existing)       │  │
                        │  │  3. Route to backend           │  │
                        │  └────────────────────────────────┘  │
                        │                                       │
                        │  ┌────────────────────────────────┐  │
                        │  │  Detection Engine              │  │
                        │  │  - Rate Limit Detector         │  │
                        │  │  - Honeypot Detector           │  │
                        │  │  - Scan Detector               │  │
                        │  │  - Failed Login Detector       │  │
                        │  │  - Spam Detector               │  │
                        │  │  - Error Rate Detector         │  │
                        │  │  - Anomaly Detector            │  │
                        │  └────────────────────────────────┘  │
                        │                                       │
                        │  ┌────────────────────────────────┐  │
                        │  │  Decision Engine               │  │
                        │  │  - Threat Scoring Service      │  │
                        │  │  - Blocklist Service           │  │
                        │  └────────────────────────────────┘  │
                        └───────────┬───────────────┬───────────┘
                                    │               │
                                    ▼               ▼
                            ┌──────────────┐  ┌──────────────┐
                            │    Redis     │  │  RabbitMQ    │
                            │  (State)     │  │  (Events)    │
                            └──────────────┘  └──────┬───────┘
                                                     │
                                                     ▼
                                            ┌──────────────────┐
                                            │    Analytics     │
                                            │    Consumer      │
                                            └────────┬─────────┘
                                                     │
                                                     ▼
                                            ┌──────────────────┐
                                            │    Database      │
                                            │  (Historical)    │
                                            └──────────────────┘
```


### Request Flow

1. **Request Arrival**: Client request enters the Security Gateway
2. **ClientId Extraction**: SecurityGatewayFilter extracts clientId from JWT subject, API key header, or IP address
3. **Blocklist Check**: Fast Redis lookup to check if clientId is blocklisted
4. **Detection Execution**: All enabled detectors run in parallel, each returning a detection result
5. **Threat Scoring**: ThreatScoringService aggregates detector results using configured weights
6. **Decision**: Decision engine determines ALLOW, WARN, or BLOCK based on thresholds
7. **Action Enforcement**: 
   - BLOCK: Return 403, publish event, update blocklist
   - WARN: Add security headers, publish event, continue
   - ALLOW: Continue to JWT validation and routing
8. **Event Publishing**: Asynchronous publish to RabbitMQ (non-blocking)
9. **Backend Routing**: Request forwarded to backend service (if allowed)

### Filter Chain Integration

The SecurityGatewayFilter is positioned **before** the existing JWTFilter in the Spring Security filter chain. This ensures:
- Blocklisted clients are rejected before expensive JWT validation
- Threat detection occurs on all requests, including unauthenticated ones
- Failed authentication attempts are tracked by the security system

Filter order:
1. CORS Filter (Spring default)
2. **SecurityGatewayFilter** (new)
3. JWTFilter (existing)
4. UsernamePasswordAuthenticationFilter (Spring default)

## Components and Interfaces

### 1. SecurityGatewayFilter

**Responsibility**: Inline request interception and security decision enforcement

**Interface**:
```java
public class SecurityGatewayFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest request, 
                                   HttpServletResponse response, 
                                   FilterChain filterChain);
}
```

**Behavior**:
- Extracts clientId using ClientIdExtractor
- Checks blocklist via BlocklistService
- Executes all detectors via DetectionOrchestrator
- Calculates threat score via ThreatScoringService
- Makes decision via DecisionEngine
- Enforces action (block, warn, allow)
- Publishes events asynchronously
- Fails open on errors (logs and continues)

**Dependencies**: ClientIdExtractor, BlocklistService, DetectionOrchestrator, ThreatScoringService, DecisionEngine, EventPublisher


### 2. ClientIdExtractor

**Responsibility**: Extract or derive unique client identifier from request

**Interface**:
```java
public interface ClientIdExtractor {
    String extractClientId(HttpServletRequest request);
}
```

**Implementation Strategy**:
1. If JWT present and valid: use subject claim
2. Else if API-Key header present: use API key value
3. Else if X-Forwarded-For header present: use first IP
4. Else: use remote address
5. For anonymous requests: hash combination of IP + User-Agent

**Returns**: Non-null clientId string

### 3. Detector Interface

**Responsibility**: Analyze request and return detection result

**Interface**:
```java
public interface Detector {
    DetectionResult detect(SecurityContext context);
    String getDetectorName();
    boolean isEnabled();
}

public class DetectionResult {
    private String detectorName;
    private int penaltyScore;      // 0-100
    private boolean triggered;
    private Map<String, Object> metadata;
}

public class SecurityContext {
    private String clientId;
    private HttpServletRequest request;
    private HttpServletResponse response;
    private Map<String, Object> attributes;
}
```

**Detector Implementations**:

#### RateLimitDetector
- Uses Redis INCR with EXPIRE for sliding window counters
- Key pattern: `ratelimit:{clientId}:{window}`
- Checks multiple rate limits: global, per-endpoint-category
- Returns penalty if any limit exceeded

#### HoneypotDetector
- Maintains in-memory set of honeypot path patterns
- Checks if request path matches any pattern
- Returns high penalty (80-100) on match
- No Redis needed (stateless check)

#### EndpointScanDetector
- Uses Redis HyperLogLog to count unique endpoints per client
- Key pattern: `scan:{clientId}:{window}`
- Tracks unique path accesses in sliding window
- Returns penalty if unique endpoint count exceeds threshold

#### FailedLoginDetector
- Uses Redis counter for failed auth attempts
- Key pattern: `failedlogin:{clientId}:{window}`
- Incremented by response interceptor on 401 responses
- Reset on successful authentication
- Returns penalty if threshold exceeded

#### SpamDetector
- Uses Redis counters for POST and DELETE methods
- Key patterns: `spam:post:{clientId}:{window}`, `spam:delete:{clientId}:{window}`
- Separate thresholds for each method
- Returns penalty if either threshold exceeded

#### ErrorRateDetector
- Uses Redis counters for total requests and error requests
- Key patterns: `errors:total:{clientId}:{window}`, `errors:4xx:{clientId}:{window}`, `errors:5xx:{clientId}:{window}`
- Calculates error rate percentage
- Returns penalty if rate exceeds threshold

#### AnomalyDetector
- Uses Redis hashes to store client behavior baselines
- Key pattern: `baseline:{clientId}`
- Fields: avg_request_rate, avg_endpoint_diversity, avg_payload_size, avg_error_rate
- Compares current behavior to baseline using z-score
- Returns penalty if deviation exceeds configured standard deviations


### 4. DetectionOrchestrator

**Responsibility**: Execute all enabled detectors in parallel

**Interface**:
```java
public class DetectionOrchestrator {
    public List<DetectionResult> executeDetectors(SecurityContext context);
}
```

**Behavior**:
- Retrieves all detector beans from Spring context
- Filters to enabled detectors only
- Executes detectors in parallel using CompletableFuture
- Collects results with timeout (100ms per detector)
- Logs and skips detectors that timeout or throw exceptions
- Returns list of detection results

### 5. ThreatScoringService

**Responsibility**: Calculate aggregate threat score from detection results

**Interface**:
```java
public class ThreatScoringService {
    public ThreatScore calculateScore(String clientId, List<DetectionResult> results);
    public ThreatScore getCurrentScore(String clientId);
    public void updateScore(String clientId, ThreatScore score);
}

public class ThreatScore {
    private String clientId;
    private int currentScore;      // 0-100
    private int previousScore;
    private Map<String, Integer> detectorContributions;
    private Instant calculatedAt;
    private Instant expiresAt;
}
```

**Scoring Algorithm**:
1. Retrieve previous score from Redis (if exists and not expired)
2. Apply decay factor based on time elapsed: `decayedScore = previousScore * e^(-λt)`
3. Sum weighted penalties from current detection results
4. Calculate new score: `newScore = min(100, decayedScore + weightedPenalties)`
5. Store in Redis with TTL (default 1 hour)

**Weights** (configurable):
- Honeypot: 1.0 (full penalty)
- Failed Login: 0.8
- Endpoint Scan: 0.7
- Rate Limit: 0.6
- Spam: 0.6
- Error Rate: 0.5
- Anomaly: 0.7

### 6. DecisionEngine

**Responsibility**: Determine request disposition based on threat score

**Interface**:
```java
public class DecisionEngine {
    public Decision makeDecision(SecurityContext context, ThreatScore score);
}

public enum DecisionType {
    ALLOW,
    WARN,
    BLOCK
}

public class Decision {
    private DecisionType type;
    private String reason;
    private Map<String, String> headers;  // Headers to add to response
}
```

**Decision Logic**:
```
if clientId in blocklist:
    return BLOCK
else if score >= blockThreshold (default 80):
    add to blocklist with TTL
    return BLOCK
else if score >= warnThreshold (default 50):
    return WARN
else:
    return ALLOW
```

**Headers Added**:
- WARN: `X-Security-Score: {score}`, `X-Security-Status: warning`
- ALLOW: `X-Security-Score: {score}` (if score > 0)


### 7. BlocklistService

**Responsibility**: Manage blocklist entries in Redis

**Interface**:
```java
public class BlocklistService {
    public boolean isBlocked(String clientId);
    public void block(String clientId, int ttlSeconds, String reason);
    public void unblock(String clientId);
    public BlocklistEntry getEntry(String clientId);
}

public class BlocklistEntry {
    private String clientId;
    private int threatScore;
    private String reason;
    private Instant blockedAt;
    private Instant expiresAt;
}
```

**Redis Implementation**:
- Uses Redis Sorted Set for blocklist
- Key: `blocklist`
- Score: expiration timestamp (Unix epoch)
- Member: `{clientId}:{reason}:{threatScore}`
- Periodic cleanup job removes expired entries (every 5 minutes)

**TTL Calculation**:
```
if score >= 95: ttl = 24 hours
else if score >= 85: ttl = 4 hours
else if score >= 80: ttl = 1 hour
else: ttl = 15 minutes
```

### 8. RedisService

**Responsibility**: Abstraction layer for Redis operations

**Interface**:
```java
public class RedisService {
    // Counter operations
    public long increment(String key, long delta);
    public long get(String key);
    public void expire(String key, int seconds);
    
    // Hash operations
    public void hset(String key, String field, String value);
    public String hget(String key, String field);
    public Map<String, String> hgetAll(String key);
    
    // Sorted set operations
    public void zadd(String key, double score, String member);
    public Set<String> zrangeByScore(String key, double min, double max);
    public void zremRangeByScore(String key, double min, double max);
    
    // HyperLogLog operations
    public long pfadd(String key, String... elements);
    public long pfcount(String key);
}
```

**Error Handling**:
- All methods catch RedisConnectionException
- Log error with context
- Return default values (0, empty collections, false)
- Allows gateway to fail open

**Connection Pooling**:
- Uses Lettuce (Spring Data Redis default)
- Connection pool size: 20
- Max wait time: 100ms
- Timeout: 50ms


### 9. EventPublisher

**Responsibility**: Publish security events to RabbitMQ asynchronously

**Interface**:
```java
public class EventPublisher {
    public void publishAsync(SecurityEvent event);
}

public class SecurityEvent {
    private String eventId;
    private String eventType;      // BLOCK, DETECTION, ANOMALY
    private String clientId;
    private Instant timestamp;
    private int threatScore;
    private String requestMethod;
    private String requestPath;
    private String requestIp;
    private String userAgent;
    private Map<String, Object> detectorResults;
    private String decision;
}
```

**RabbitMQ Configuration**:
- Exchange: `security.events` (topic exchange)
- Routing keys: `security.block`, `security.detection`, `security.anomaly`
- Queue: `security.events.queue` (durable)
- Message format: JSON
- Publisher confirms: enabled
- Async publishing with CompletableFuture

**Error Handling**:
- Catch all exceptions during publishing
- Log error with event details
- Do not block request processing
- Optional: fallback to local file logging if RabbitMQ unavailable

### 10. ResponseInterceptor

**Responsibility**: Intercept responses to track errors and update counters

**Implementation**:
```java
public class ResponseInterceptor implements HandlerInterceptor {
    @Override
    public void afterCompletion(HttpServletRequest request, 
                               HttpServletResponse response, 
                               Object handler, 
                               Exception ex);
}
```

**Behavior**:
- Extracts clientId from request attributes (set by SecurityGatewayFilter)
- Checks response status code
- Updates Redis counters:
  - Total requests: `errors:total:{clientId}:{window}`
  - 4xx errors: `errors:4xx:{clientId}:{window}`
  - 5xx errors: `errors:5xx:{clientId}:{window}`
  - Failed logins (401): `failedlogin:{clientId}:{window}`
- Non-blocking: errors are logged but don't affect response

### 11. Analytics Consumer

**Responsibility**: Consume events from RabbitMQ and persist to database

**Components**:
- **EventListener**: RabbitMQ listener that receives SecurityEvent messages
- **EventRepository**: JPA repository for persisting events
- **AnomalyAnalyzer**: Scheduled job that calculates statistical anomalies
- **BaselineUpdater**: Scheduled job that updates client behavior baselines

**Database Schema**:
```sql
CREATE TABLE security_events (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    event_id VARCHAR(36) UNIQUE,
    event_type VARCHAR(20),
    client_id VARCHAR(255),
    timestamp TIMESTAMP,
    threat_score INT,
    request_method VARCHAR(10),
    request_path VARCHAR(500),
    request_ip VARCHAR(45),
    user_agent VARCHAR(500),
    detector_results JSON,
    decision VARCHAR(20),
    INDEX idx_client_timestamp (client_id, timestamp),
    INDEX idx_event_type (event_type),
    INDEX idx_timestamp (timestamp)
);

CREATE TABLE anomaly_detections (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    client_id VARCHAR(255),
    detected_at TIMESTAMP,
    metric_name VARCHAR(50),
    expected_value DOUBLE,
    actual_value DOUBLE,
    z_score DOUBLE,
    INDEX idx_client_detected (client_id, detected_at)
);

CREATE TABLE client_baselines (
    client_id VARCHAR(255) PRIMARY KEY,
    avg_request_rate DOUBLE,
    avg_endpoint_diversity DOUBLE,
    avg_payload_size DOUBLE,
    avg_error_rate DOUBLE,
    last_updated TIMESTAMP
);
```

**Anomaly Detection Algorithm**:
1. Query events for last 24 hours per client
2. Calculate current metrics (request rate, endpoint diversity, etc.)
3. Compare to baseline using z-score: `z = (x - μ) / σ`
4. If |z| > threshold (default 3.0), create anomaly record
5. Update baseline with exponential moving average


## Data Models

### Redis Data Structures

**Rate Limit Counters**:
```
Key: ratelimit:{clientId}:{windowStart}
Type: String (integer)
TTL: window duration (e.g., 60 seconds)
Example: ratelimit:user123:1704067200 = "45"
```

**Scan Detection**:
```
Key: scan:{clientId}:{windowStart}
Type: HyperLogLog
TTL: window duration (e.g., 300 seconds)
Example: scan:user123:1704067200 contains unique endpoint hashes
```

**Failed Login Counters**:
```
Key: failedlogin:{clientId}:{windowStart}
Type: String (integer)
TTL: window duration (e.g., 300 seconds)
Example: failedlogin:user123:1704067200 = "3"
```

**Spam Counters**:
```
Key: spam:post:{clientId}:{windowStart}
Key: spam:delete:{clientId}:{windowStart}
Type: String (integer)
TTL: window duration (e.g., 60 seconds)
```

**Error Counters**:
```
Key: errors:total:{clientId}:{windowStart}
Key: errors:4xx:{clientId}:{windowStart}
Key: errors:5xx:{clientId}:{windowStart}
Type: String (integer)
TTL: window duration (e.g., 300 seconds)
```

**Threat Scores**:
```
Key: threatscore:{clientId}
Type: Hash
Fields: score, calculatedAt, expiresAt, detectorContributions (JSON)
TTL: 3600 seconds (1 hour)
```

**Client Baselines**:
```
Key: baseline:{clientId}
Type: Hash
Fields: avg_request_rate, avg_endpoint_diversity, avg_payload_size, avg_error_rate, last_updated
TTL: 604800 seconds (7 days)
```

**Blocklist**:
```
Key: blocklist
Type: Sorted Set
Score: expiration timestamp (Unix epoch)
Member: {clientId}:{reason}:{threatScore}
Example: blocklist ZADD 1704153600 "user123:honeypot:95"
```

### Configuration Properties

```properties
# Redis Configuration
spring.data.redis.host=localhost
spring.data.redis.port=6379
spring.data.redis.password=
spring.data.redis.lettuce.pool.max-active=20
spring.data.redis.lettuce.pool.max-idle=10
spring.data.redis.lettuce.pool.min-idle=5
spring.data.redis.timeout=50ms

# RabbitMQ Configuration
spring.rabbitmq.host=localhost
spring.rabbitmq.port=5672
spring.rabbitmq.username=guest
spring.rabbitmq.password=guest
spring.rabbitmq.publisher-confirms=true

# Security Gateway Configuration
security.gateway.enabled=true
security.gateway.fail-open=true

# Threat Scoring
security.scoring.block-threshold=80
security.scoring.warn-threshold=50
security.scoring.decay-lambda=0.0001
security.scoring.ttl-seconds=3600

# Detector Weights
security.weights.honeypot=1.0
security.weights.failed-login=0.8
security.weights.endpoint-scan=0.7
security.weights.rate-limit=0.6
security.weights.spam=0.6
security.weights.error-rate=0.5
security.weights.anomaly=0.7

# Rate Limiting
security.ratelimit.enabled=true
security.ratelimit.global-limit=100
security.ratelimit.global-window-seconds=60
security.ratelimit.read-limit=200
security.ratelimit.write-limit=50
security.ratelimit.auth-limit=10

# Honeypot
security.honeypot.enabled=true
security.honeypot.paths=/admin,/wp-admin,/.env,/config,/backup

# Endpoint Scanning
security.scan.enabled=true
security.scan.threshold=20
security.scan.window-seconds=300

# Failed Login
security.failedlogin.enabled=true
security.failedlogin.threshold=5
security.failedlogin.window-seconds=300

# Spam Detection
security.spam.enabled=true
security.spam.post-threshold=30
security.spam.delete-threshold=20
security.spam.window-seconds=60

# Error Rate
security.errorrate.enabled=true
security.errorrate.threshold-percent=50
security.errorrate.window-seconds=300

# Anomaly Detection
security.anomaly.enabled=true
security.anomaly.z-score-threshold=3.0
security.anomaly.baseline-window-days=7

# Blocklist
security.blocklist.ttl-high=86400
security.blocklist.ttl-medium=14400
security.blocklist.ttl-low=3600
security.blocklist.ttl-minimal=900
```


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system—essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Rate limit tracking accuracy
*For any* client making requests, the request count stored in Redis should equal the actual number of requests made within the sliding window.
**Validates: Requirements 1.1**

### Property 2: Rate limit violation triggers penalty
*For any* client whose request count exceeds the configured rate limit, the threat score should increase by the rate limit penalty weight.
**Validates: Requirements 1.2**

### Property 3: Rate limit TTL matches window
*For any* rate limit counter stored in Redis, the TTL should equal the configured sliding window duration.
**Validates: Requirements 1.3**

### Property 4: Endpoint category rate limits are independent
*For any* client, exceeding the rate limit for one endpoint category should not affect the rate limit counters for other categories.
**Validates: Requirements 1.4**

### Property 5: Rate limit headers presence
*For any* client whose request count is within 10% of the rate limit threshold, the response should include X-RateLimit-Limit, X-RateLimit-Remaining, and X-RateLimit-Reset headers.
**Validates: Requirements 1.5**

### Property 6: Honeypot access triggers high penalty
*For any* client accessing a honeypot endpoint, the threat score should increase by at least 80 points (high-value penalty).
**Validates: Requirements 2.2**

### Property 7: Honeypot access publishes event
*For any* client accessing a honeypot endpoint, a security event with type "HONEYPOT" should be published to RabbitMQ.
**Validates: Requirements 2.3**

### Property 8: Honeypot paths don't conflict with legitimate routes
*For any* configured honeypot path pattern, there should be no registered Spring MVC handler mapping that matches the same pattern.
**Validates: Requirements 2.5**

### Property 9: Threat score is weighted sum
*For any* set of detection results, the calculated threat score should equal the sum of (detector penalty × detector weight) for all detectors, capped at 100.
**Validates: Requirements 3.1**

### Property 10: Threat score storage includes TTL
*For any* calculated threat score stored in Redis, the entry should have a TTL equal to the configured score TTL (default 3600 seconds).
**Validates: Requirements 3.2**

### Property 11: High scores trigger blocklist
*For any* client whose threat score exceeds the blocking threshold, the clientId should be added to the Redis blocklist.
**Validates: Requirements 3.3**

### Property 12: Warning range adds security headers
*For any* client whose threat score is between the warn threshold and block threshold, the response should include X-Security-Score and X-Security-Status headers.
**Validates: Requirements 3.4**

### Property 13: Detector weights affect scores
*For any* detector, increasing its weight should proportionally increase the contribution of that detector's penalty to the total threat score.
**Validates: Requirements 3.5**

### Property 14: Blocklist entries have severity-based TTL
*For any* blocklist entry, the TTL should correlate with the threat score: scores ≥95 get 24hr TTL, scores ≥85 get 4hr TTL, scores ≥80 get 1hr TTL, lower scores get 15min TTL.
**Validates: Requirements 4.3**

### Property 15: Blocklisted clients receive 403
*For any* client in the blocklist, requests should return HTTP 403 Forbidden without reaching the JWT validation filter.
**Validates: Requirements 4.2**

### Property 16: Manual blocklist operations work
*For any* clientId, calling the block API endpoint should add it to the blocklist, and calling the unblock endpoint should remove it.
**Validates: Requirements 4.5**

### Property 17: Baselines are tracked per client
*For any* client making requests, the system should maintain a baseline hash in Redis containing avg_request_rate, avg_endpoint_diversity, avg_payload_size, and avg_error_rate.
**Validates: Requirements 5.1**

### Property 18: Anomalous behavior increases score
*For any* client whose current behavior deviates from their baseline by more than the configured z-score threshold, the threat score should increase by the anomaly penalty weight.
**Validates: Requirements 5.2**

### Property 19: Anomaly detection publishes events
*For any* detected anomaly, a security event with type "ANOMALY" and anomaly-specific metadata should be published to RabbitMQ.
**Validates: Requirements 5.3**

### Property 20: Z-score threshold is configurable
*For any* configured z-score threshold value, the anomaly detector should only trigger when |z| exceeds that value.
**Validates: Requirements 5.5**

### Property 21: Endpoint scanning increments counter
*For any* client accessing distinct endpoints, the scan counter in Redis should increment by the number of unique endpoints accessed within the window.
**Validates: Requirements 6.1**

### Property 22: Scan threshold triggers penalty
*For any* client whose unique endpoint count exceeds the scan threshold, the threat score should increase by the scan penalty weight.
**Validates: Requirements 6.2**

### Property 23: Scan detection uses sliding window
*For any* client, the unique endpoint count should only include endpoints accessed within the configured scan window duration.
**Validates: Requirements 6.3**

### Property 24: 404 responses weighted higher in scans
*For any* client accessing endpoints, 404 responses should contribute more to the scan penalty than 200 responses.
**Validates: Requirements 6.4**

### Property 25: Scan events include endpoint list
*For any* scan detection event, the published message should include the list of unique endpoints accessed by the client.
**Validates: Requirements 6.5**

### Property 26: Failed logins increment counter
*For any* client receiving a 401 response from an authentication endpoint, the failed login counter in Redis should increment by 1.
**Validates: Requirements 7.1**

### Property 27: Failed login threshold triggers penalty
*For any* client whose failed login count exceeds the configured threshold, the threat score should increase by the failed login penalty weight.
**Validates: Requirements 7.2**

### Property 28: Failed login counter TTL matches window
*For any* failed login counter in Redis, the TTL should equal the configured tracking window duration.
**Validates: Requirements 7.3**

### Property 29: Successful auth resets failed login counter
*For any* client who successfully authenticates (receives 200 from auth endpoint), the failed login counter should be reset to 0.
**Validates: Requirements 7.4**

### Property 30: Auth endpoints tracked separately
*For any* client, failed login counters for different authentication endpoints (login, token refresh, API key validation) should be tracked independently.
**Validates: Requirements 7.5**

### Property 31: Write operations tracked per client
*For any* client making POST or DELETE requests, the write operation counters in Redis should accurately reflect the number of each request type.
**Validates: Requirements 8.1**

### Property 32: Write threshold triggers penalty
*For any* client whose POST or DELETE count exceeds the respective threshold, the threat score should increase by the spam penalty weight.
**Validates: Requirements 8.2**

### Property 33: POST and DELETE have separate thresholds
*For any* client, exceeding the POST threshold should not affect the DELETE counter, and vice versa.
**Validates: Requirements 8.3**

### Property 34: Spam events include method distribution
*For any* spam detection event, the published message should include statistics showing the distribution of POST vs DELETE requests.
**Validates: Requirements 8.4**

### Property 35: Endpoint-specific spam thresholds
*For any* configured high-traffic write endpoint, the spam detector should apply the endpoint-specific threshold instead of the global threshold.
**Validates: Requirements 8.5**

### Property 36: Error responses increment counters
*For any* response with status code 4xx or 5xx, the appropriate error counter (errors:4xx or errors:5xx) should increment by 1 for that clientId.
**Validates: Requirements 9.1**

### Property 37: High error rate triggers penalty
*For any* client whose error rate (errors/total requests) exceeds the configured threshold percentage, the threat score should increase by the error rate penalty weight.
**Validates: Requirements 9.2**

### Property 38: 4xx and 5xx tracked separately
*For any* client, the system should maintain separate counters for 4xx client errors and 5xx server errors in Redis.
**Validates: Requirements 9.3**

### Property 39: Error rate uses sliding window
*For any* client, the error rate calculation should only include requests and errors within the configured error rate window duration.
**Validates: Requirements 9.4**

### Property 40: Error code ranges have different thresholds
*For any* configured error code range (400-403, 404, 429, 500-503), the system should apply the range-specific threshold when calculating penalties.
**Validates: Requirements 9.5**

### Property 41: JWT validation checks signature, expiration, and issuer
*For any* request containing a JWT token, the validation should verify the signature is valid, the token is not expired, and the issuer matches the configured value.
**Validates: Requirements 10.1**

### Property 42: API key validation checks key store
*For any* request containing an API key header, the validation should verify the key exists in the configured key store.
**Validates: Requirements 10.2**

### Property 43: Failed JWT validation returns 401 and increments counter
*For any* request with an invalid JWT, the response should be HTTP 401 Unauthorized and the failed authentication counter should increment.
**Validates: Requirements 10.3**

### Property 44: Failed API key validation returns 403 and increments counter
*For any* request with an invalid API key, the response should be HTTP 403 Forbidden and the failed authentication counter should increment.
**Validates: Requirements 10.4**

### Property 45: Dual credentials use JWT subject as clientId
*For any* request containing both JWT and API key, both should be validated, and the JWT subject should be used as the primary clientId.
**Validates: Requirements 10.5**

### Property 46: Security filter executes before JWT filter
*For any* request, the SecurityGatewayFilter should execute before the JWTFilter in the filter chain.
**Validates: Requirements 11.1**

### Property 47: ClientId extraction is deterministic
*For any* request with the same credentials and metadata, the extracted clientId should be identical across multiple extractions.
**Validates: Requirements 11.2**

### Property 48: Blocklisted clients blocked early
*For any* blocklisted client, the request should return 403 without invoking the JWTFilter or any downstream controllers.
**Validates: Requirements 11.3**

### Property 49: Security metadata added to request
*For any* request processed by the security filter, the request attributes should include security metadata (clientId, threatScore, decision).
**Validates: Requirements 11.4**

### Property 50: Filter errors fail open
*For any* exception thrown during security filter execution, the request should continue to the next filter and the error should be logged.
**Validates: Requirements 11.5**

### Property 51: Decision engine follows threshold rules
*For any* threat score, the decision should be BLOCK if score ≥ block threshold, WARN if warn threshold ≤ score < block threshold, and ALLOW if score < warn threshold.
**Validates: Requirements 12.2, 12.3, 12.4**

### Property 52: Block decisions publish events before response
*For any* BLOCK decision, a security event should be published to RabbitMQ before the HTTP 403 response is sent.
**Validates: Requirements 12.5**

### Property 53: Redis data structures match operation type
*For any* Redis operation, the system should use strings for counters, sorted sets for blocklists, hashes for metadata, and HyperLogLog for unique counting.
**Validates: Requirements 13.2**

### Property 54: Redis failures don't block requests
*For any* Redis operation failure, the system should log the error and continue processing the request (fail-open behavior).
**Validates: Requirements 13.3**

### Property 55: Counter operations are atomic
*For any* concurrent counter increment operations on the same key, the final count should equal the sum of all increments (no lost updates).
**Validates: Requirements 13.4**

### Property 56: Security events published to RabbitMQ
*For any* security-relevant event (block, detection, anomaly), a structured message should be published to the configured RabbitMQ exchange.
**Validates: Requirements 14.1**

### Property 57: Event publishing is asynchronous
*For any* event publication, the publishing operation should not block the request processing thread.
**Validates: Requirements 14.2**

### Property 58: RabbitMQ failures don't block requests
*For any* RabbitMQ publishing failure, the system should log the error and continue processing the request without blocking.
**Validates: Requirements 14.3**

### Property 59: Events include standard metadata
*For any* published security event, the message should include timestamp, clientId, eventType, threatScore, and request details.
**Validates: Requirements 14.4**

### Property 60: Event types use different routing keys
*For any* two events of different types (BLOCK vs DETECTION vs ANOMALY), they should be published with different routing keys.
**Validates: Requirements 14.5**

### Property 61: Analytics consumer persists all events
*For any* security event received from RabbitMQ, the Analytics Consumer should parse and persist it to the database.
**Validates: Requirements 15.2**

### Property 62: Event metadata stored in structured schema
*For any* persisted event, all metadata fields (clientId, timestamp, threatScore, etc.) should be stored in the appropriate database columns.
**Validates: Requirements 15.3**

### Property 63: Database failures preserve messages
*For any* database operation failure during event persistence, the RabbitMQ message should not be acknowledged (allowing retry).
**Validates: Requirements 15.4**

### Property 64: Batch processing improves performance
*For any* batch of N events, processing them as a batch should result in fewer database transactions than processing N events individually.
**Validates: Requirements 15.5**

### Property 65: Statistical aggregates calculated per client
*For any* client with historical events, the Analytics Consumer should calculate mean, standard deviation, and percentiles for key metrics.
**Validates: Requirements 16.1**

### Property 66: Significant deviations create anomaly records
*For any* client whose current metrics deviate from historical patterns by more than the configured z-score threshold, an anomaly record should be created in the database.
**Validates: Requirements 16.2**

### Property 67: Anomaly calculation uses lookback window
*For any* anomaly calculation, only events within the configured lookback window should be included in the historical baseline.
**Validates: Requirements 16.3**

### Property 68: Anomaly notifications are configurable
*For any* detected anomaly, the system should trigger the configured notification mechanisms (logs, alerts, webhooks).
**Validates: Requirements 16.4**

### Property 69: Configuration thresholds are independent
*For any* two different threshold types (rate limit vs threat score vs TTL), changing one should not affect the other.
**Validates: Requirements 17.2**

### Property 70: Invalid configuration prevents startup
*For any* invalid configuration value (negative threshold, missing required property), the Security Gateway should fail to start with a clear error message.
**Validates: Requirements 17.3**

### Property 71: Detector feature toggles work
*For any* detector, setting its enabled flag to false should prevent it from executing during request processing.
**Validates: Requirements 17.4**

### Property 72: Log severity matches event type
*For any* security event, the log level should be INFO for detections, WARN for blocks, and ERROR for system failures.
**Validates: Requirements 18.1**

### Property 73: Metrics emitted for all requests
*For any* processed request, the system should emit metrics for request count, block count (if blocked), detector execution times, and Redis operation latencies.
**Validates: Requirements 18.2**

### Property 74: Correlation IDs trace requests
*For any* request, all log entries related to that request should include the same correlation ID.
**Validates: Requirements 18.3**

### Property 75: JSON logging format when configured
*For any* log entry when structured logging is enabled, the output should be valid JSON with standard fields (timestamp, level, message, context).
**Validates: Requirements 18.4**


## Error Handling

### Fail-Open Philosophy

The Security Gateway is designed with a fail-open approach to prevent the security layer from becoming a single point of failure. If critical dependencies (Redis, RabbitMQ) are unavailable or if internal errors occur, the gateway should log the error and allow requests to proceed rather than blocking all traffic.

### Error Categories and Handling

**1. Redis Connection Failures**
- **Scenario**: Redis is unreachable or connection pool exhausted
- **Handling**: 
  - Log error with context (operation type, key, clientId)
  - Return default values (0 for counters, empty for collections, false for existence checks)
  - Allow request to proceed
  - Emit metric for Redis failure rate
- **Impact**: Detectors cannot access state, so they return no penalty (score remains unchanged)

**2. RabbitMQ Publishing Failures**
- **Scenario**: RabbitMQ is unreachable or exchange doesn't exist
- **Handling**:
  - Log error with event details
  - Optionally write event to local file as backup
  - Allow request to proceed
  - Emit metric for RabbitMQ failure rate
- **Impact**: Events are lost (acceptable for MVP; can add persistent queue later)

**3. Detector Execution Errors**
- **Scenario**: Detector throws exception or times out
- **Handling**:
  - Catch exception in DetectionOrchestrator
  - Log error with detector name and exception details
  - Skip that detector's result
  - Continue with other detectors
  - Emit metric for detector failure rate
- **Impact**: One detector's failure doesn't affect others

**4. JWT/API Key Validation Errors**
- **Scenario**: Malformed token, expired token, invalid signature
- **Handling**:
  - Return appropriate HTTP status (401 for JWT, 403 for API key)
  - Increment failed authentication counter
  - Log validation failure
  - Do not proceed to backend
- **Impact**: Request is rejected (expected behavior for invalid credentials)

**5. Configuration Errors**
- **Scenario**: Missing required property, invalid threshold value, negative TTL
- **Handling**:
  - Fail fast during application startup
  - Log clear error message indicating which property is invalid
  - Prevent application from starting
- **Impact**: Application won't start until configuration is fixed (prevents misconfiguration)

**6. Database Errors (Analytics Consumer)**
- **Scenario**: Database connection lost, constraint violation, disk full
- **Handling**:
  - Do not acknowledge RabbitMQ message (allows retry)
  - Log error with event details
  - Implement exponential backoff for retries
  - After max retries, move message to dead letter queue
- **Impact**: Events are not lost; can be reprocessed when database recovers

### Circuit Breaker Pattern

For external dependencies (Redis, RabbitMQ), implement circuit breaker pattern:
- **Closed**: Normal operation, all requests go through
- **Open**: After N consecutive failures, stop attempting operations for M seconds
- **Half-Open**: After M seconds, allow one test operation; if successful, close circuit; if failed, reopen

This prevents cascading failures and reduces load on struggling dependencies.

### Logging Standards

All errors should be logged with:
- Timestamp
- Correlation ID (request ID)
- Error type/category
- Context (clientId, operation, key/topic)
- Exception stack trace (if applicable)
- Impact statement (request allowed/blocked)

Example:
```
2024-01-01T12:00:00.000Z [ERROR] [req-123] Redis connection failed during rate limit check for client 'user456'. Operation: INCR key='ratelimit:user456:1704110400'. Failing open - request allowed. Exception: io.lettuce.core.RedisConnectionException: Unable to connect to localhost:6379
```


## Testing Strategy

### Overview

The Security Gateway requires comprehensive testing to ensure correctness, performance, and reliability. The testing strategy combines unit tests, property-based tests, and integration tests to provide confidence that the system behaves correctly under all conditions.

### Property-Based Testing

**Framework**: We will use **jqwik** (https://jqwik.net/) for property-based testing in Java. Jqwik is a mature PBT library that integrates seamlessly with JUnit 5 and provides powerful generators and shrinking capabilities.

**Configuration**: Each property-based test will run a minimum of 100 iterations to ensure adequate coverage of the input space.

**Tagging Convention**: Each property-based test must include a comment that explicitly references the correctness property from this design document using the format:
```java
/**
 * Feature: security-gateway, Property N: [property text]
 */
```

**Property Test Examples**:

```java
/**
 * Feature: security-gateway, Property 1: Rate limit tracking accuracy
 */
@Property(tries = 100)
void rateLimitTrackingAccuracy(@ForAll @IntRange(min = 1, max = 1000) int requestCount,
                               @ForAll @AlphaChars @StringLength(min = 5, max = 20) String clientId) {
    // Generate random client and request count
    // Track requests in Redis
    // Verify stored count equals actual count
}

/**
 * Feature: security-gateway, Property 9: Threat score is weighted sum
 */
@Property(tries = 100)
void threatScoreIsWeightedSum(@ForAll List<@IntRange(min = 0, max = 100) Integer> penalties,
                              @ForAll List<@DoubleRange(min = 0.0, max = 1.0) Double> weights) {
    Assume.that(penalties.size() == weights.size());
    // Calculate expected weighted sum
    // Call ThreatScoringService
    // Verify actual score matches expected (capped at 100)
}

/**
 * Feature: security-gateway, Property 51: Decision engine follows threshold rules
 */
@Property(tries = 100)
void decisionEngineFollowsThresholds(@ForAll @IntRange(min = 0, max = 100) int threatScore) {
    // Configure thresholds (warn=50, block=80)
    // Create ThreatScore with given value
    // Call DecisionEngine
    // Verify decision matches threshold rules
    if (threatScore >= 80) {
        assertThat(decision.getType()).isEqualTo(DecisionType.BLOCK);
    } else if (threatScore >= 50) {
        assertThat(decision.getType()).isEqualTo(DecisionType.WARN);
    } else {
        assertThat(decision.getType()).isEqualTo(DecisionType.ALLOW);
    }
}
```

**Smart Generators**: Property tests should use domain-specific generators that constrain inputs to valid ranges:
- ClientId generator: alphanumeric strings, IP addresses, JWT subjects
- Request generator: valid HTTP methods, paths, headers
- Timestamp generator: recent timestamps within sliding windows
- Score generator: integers 0-100
- Configuration generator: valid threshold values

### Unit Testing

Unit tests verify specific examples, edge cases, and component interactions. They complement property tests by testing concrete scenarios.

**Unit Test Focus Areas**:

1. **Edge Cases**:
   - Empty clientId
   - Zero threat score
   - Exact threshold boundaries (score = 50, score = 80)
   - TTL expiration edge cases
   - Empty detection result lists

2. **Component Integration**:
   - SecurityGatewayFilter orchestration
   - Filter chain ordering
   - Request attribute propagation
   - Response header injection

3. **Configuration Validation**:
   - Missing required properties
   - Invalid threshold values (negative, > 100)
   - Conflicting honeypot paths

4. **Error Scenarios**:
   - Redis connection failures
   - RabbitMQ publishing failures
   - Detector timeouts
   - Invalid JWT tokens

**Example Unit Tests**:

```java
@Test
void blockedClientReturns403() {
    // Given: client is in blocklist
    blocklistService.block("user123", 3600, "high threat score");
    
    // When: client makes request
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader("Authorization", "Bearer " + generateJwtForUser("user123"));
    MockHttpServletResponse response = new MockHttpServletResponse();
    
    // Then: filter returns 403 without calling next filter
    securityGatewayFilter.doFilterInternal(request, response, mockFilterChain);
    
    assertThat(response.getStatus()).isEqualTo(403);
    verify(mockFilterChain, never()).doFilter(any(), any());
}

@Test
void honeypotAccessAddsHighPenalty() {
    // Given: honeypot path configured
    configureHoneypot("/admin");
    
    // When: client accesses honeypot
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setRequestURI("/admin");
    SecurityContext context = new SecurityContext("user123", request, null);
    
    DetectionResult result = honeypotDetector.detect(context);
    
    // Then: high penalty returned
    assertThat(result.getPenaltyScore()).isGreaterThanOrEqualTo(80);
    assertThat(result.isTriggered()).isTrue();
}

@Test
void redisFailureFailsOpen() {
    // Given: Redis is unavailable
    when(redisService.increment(anyString(), anyLong()))
        .thenThrow(new RedisConnectionException("Connection refused"));
    
    // When: rate limit detector runs
    DetectionResult result = rateLimitDetector.detect(context);
    
    // Then: no penalty (fail open)
    assertThat(result.getPenaltyScore()).isEqualTo(0);
    assertThat(result.isTriggered()).isFalse();
}
```

### Integration Testing

Integration tests verify end-to-end behavior with real dependencies (embedded Redis, embedded RabbitMQ).

**Integration Test Scenarios**:
1. Full request flow: client → filter → detectors → scoring → decision → response
2. Event publishing and consumption: gateway → RabbitMQ → analytics consumer → database
3. Blocklist expiration: add entry → wait for TTL → verify removal
4. Concurrent requests: multiple threads → verify counter accuracy
5. Filter chain integration: security filter → JWT filter → controller

**Test Infrastructure**:
- Use Testcontainers for Redis and RabbitMQ
- Use H2 in-memory database for Analytics Consumer tests
- Use Spring Boot Test with @SpringBootTest for full context

### Performance Testing

While not part of the MVP implementation, the design should support future performance testing:
- Latency: p50, p95, p99 for filter execution (target: <10ms)
- Throughput: requests per second (target: 10k+ RPS)
- Redis operations: latency and throughput under load
- Detector execution: parallel execution time vs sequential

### Test Coverage Goals

- **Line Coverage**: >80% for all production code
- **Branch Coverage**: >75% for decision logic
- **Property Coverage**: 100% of correctness properties have corresponding property-based tests
- **Critical Path Coverage**: 100% for security-critical paths (blocklist check, threat scoring, decision making)

### Continuous Testing

- All tests run on every commit (CI pipeline)
- Property-based tests run with 100 iterations in CI, 1000 iterations nightly
- Integration tests run in CI with Testcontainers
- Performance tests run nightly with results tracked over time

### Test Organization

```
src/test/java/com/example/Gateway/
├── security/
│   ├── filter/
│   │   ├── SecurityGatewayFilterTest.java          (unit)
│   │   └── SecurityGatewayFilterPropertyTest.java  (property)
│   ├── detector/
│   │   ├── RateLimitDetectorTest.java              (unit)
│   │   ├── RateLimitDetectorPropertyTest.java      (property)
│   │   ├── HoneypotDetectorTest.java               (unit)
│   │   └── [other detectors...]
│   ├── scoring/
│   │   ├── ThreatScoringServiceTest.java           (unit)
│   │   └── ThreatScoringServicePropertyTest.java   (property)
│   ├── blocklist/
│   │   ├── BlocklistServiceTest.java               (unit)
│   │   └── BlocklistServicePropertyTest.java       (property)
│   └── integration/
│       ├── SecurityGatewayIntegrationTest.java
│       └── EventPublishingIntegrationTest.java
└── analytics/
    ├── EventListenerTest.java                      (unit)
    ├── AnomalyAnalyzerTest.java                    (unit)
    └── AnalyticsConsumerIntegrationTest.java       (integration)
```

### Testing Anti-Patterns to Avoid

1. **Don't mock Redis in property tests**: Use embedded Redis or Testcontainers for realistic behavior
2. **Don't test implementation details**: Test observable behavior, not internal state
3. **Don't write flaky tests**: Avoid time-dependent tests without proper synchronization
4. **Don't skip edge cases**: Empty inputs, boundary values, and null handling must be tested
5. **Don't ignore test failures**: All test failures must be investigated and fixed

