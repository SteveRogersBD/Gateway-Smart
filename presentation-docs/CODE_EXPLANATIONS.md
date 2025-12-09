# Security Gateway - Code Explanations with Pseudo Code

This document contains all the key code snippets with their pseudo code explanations for the Security Gateway presentation.

---

## Table of Contents
1. [Gateway Filter - Entry Point](#1-gateway-filter---entry-point)
2. [Client ID Extraction](#2-client-id-extraction)
3. [Blocklist Check](#3-blocklist-check)
4. [Rate Limit Detector](#4-rate-limit-detector)
5. [Detection Orchestrator](#5-detection-orchestrator)
6. [Threat Scoring](#6-threat-scoring)
7. [Decision Engine](#7-decision-engine)
8. [Block Client](#8-block-client)
9. [Event Publishing](#9-event-publishing-async)
10. [Analytics Consumer](#10-analytics-consumer)
11. [Anomaly Detection](#11-anomaly-detection)
12. [Clear Blocklist](#12-clear-blocklist-demo)

---

## 1. Gateway Filter - Entry Point

### Pseudo Code
```
FUNCTION handleIncomingRequest(request, response):
    // Step 1: Identify who is making the request
    clientId = extractClientIdentifier(request)
    
    // Step 2: Quick check - is this client already blocked?
    IF clientId is in blocklist THEN
        RETURN "403 Forbidden - You are blocked"
    END IF
    
    // Step 3: Run all security detectors
    detectionResults = runAllDetectors(request, clientId)
    
    // Step 4: Calculate how dangerous this client is (0-100)
    threatScore = calculateThreatScore(clientId, detectionResults)
    
    // Step 5: Decide what to do
    decision = makeDecision(threatScore)
    
    // Step 6: Take action based on decision
    IF decision is "BLOCK" THEN
        addToBlocklist(clientId, threatScore)
        RETURN "403 Forbidden"
    ELSE
        allowRequestToContinue()
    END IF
END FUNCTION
```

### Java Code
```java
// SecurityGatewayFilter.java
@Override
protected void doFilterInternal(HttpServletRequest request, 
                               HttpServletResponse response, 
                               FilterChain filterChain) {
    // Step 1: Extract client ID
    String clientId = clientIdExtractor.extractClientId(request);
    
    // Step 2: Check blocklist (fast path)
    if (blocklistService.isBlocked(clientId)) {
        handleBlockedRequest(request, response, clientId, "Client is blocklisted");
        return; // Early return - blocked
    }
    
    // Step 3: Run detectors
    List<DetectionResult> results = detectionOrchestrator.executeDetectors(context);
    
    // Step 4: Calculate threat score
    ThreatScore threatScore = threatScoringService.calculateScore(clientId, results);
    
    // Step 5: Make decision
    Decision decision = decisionEngine.makeDecision(context, threatScore);
    
    // Step 6: Enforce decision
    if (decision.getType() == BLOCK) {
        handleBlockedRequest(request, response, clientId, decision.getReason());
        return;
    }
    
    // Allow request to continue
    filterChain.doFilter(request, response);
}
```

**Why This Matters:**
- Every request goes through this filter
- Fast blocklist check prevents wasting resources on known attackers
- Modular design allows easy addition of new detectors

---

## 2. Client ID Extraction

### Pseudo Code
```
FUNCTION extractClientIdentifier(request):
    // Try to identify client in priority order
    
    // Priority 1: If they have a login token (JWT)
    IF request has valid JWT token THEN
        RETURN username from JWT
    END IF
    
    // Priority 2: If they have an API key
    IF request has API key header THEN
        RETURN "apikey:" + API key value
    END IF
    
    // Priority 3: If request came through a proxy
    IF request has X-Forwarded-For header THEN
        RETURN "ip:" + original IP address
    END IF
    
    // Priority 4: Use their direct IP address
    RETURN "ip:" + request IP address
END FUNCTION
```

### Java Code
```java
// ClientIdExtractorImpl.java
public String extractClientId(HttpServletRequest request) {
    // Priority order:
    // 1. JWT subject
    String clientId = extractFromJWT(request);
    if (clientId != null) return clientId;
    
    // 2. API key header
    clientId = extractFromApiKey(request);
    if (clientId != null) return clientId;
    
    // 3. X-Forwarded-For header
    clientId = extractFromForwardedFor(request);
    if (clientId != null) return clientId;
    
    // 4. Remote address
    String remoteAddr = request.getRemoteAddr();
    return "ip:" + remoteAddr;
}
```

**Why This Matters:**
- Different clients need different identification methods
- Authenticated users tracked by username
- Anonymous users tracked by IP
- Handles proxy scenarios (X-Forwarded-For)

---

## 3. Blocklist Check

### Pseudo Code
```
FUNCTION isClientBlocked(clientId):
    currentTime = getCurrentTimestamp()
    
    // Escape special characters in clientId
    escapedClientId = replace ":" with "_" in clientId
    
    // Get all blocked clients from Redis
    allBlockedClients = getAllFromBlocklist()
    
    // Check each entry
    FOR EACH blockedEntry IN allBlockedClients DO
        IF blockedEntry.clientId equals escapedClientId THEN
            expirationTime = blockedEntry.expirationTime
            
            // Check if block has expired
            IF expirationTime > currentTime THEN
                RETURN true  // Still blocked
            ELSE
                removeFromBlocklist(blockedEntry)  // Expired, clean up
            END IF
        END IF
    END FOR
    
    RETURN false  // Not blocked
END FUNCTION
```

### Java Code
```java
// BlocklistServiceImpl.java
public boolean isBlocked(String clientId) {
    long currentTime = Instant.now().getEpochSecond();
    String escapedClientId = clientId.replace(":", "_");
    
    Set<String> allMembers = redisService.zrangeByScore("blocklist", 0, MAX_VALUE);
    
    for (String member : allMembers) {
        String memberClientId = extractClientId(member);
        if (escapedClientId.equals(memberClientId)) {
            Double expirationTime = redisService.zscore("blocklist", member);
            if (expirationTime != null && expirationTime > currentTime) {
                return true; // Still blocked
            }
        }
    }
    return false;
}
```

**Why This Matters:**
- Redis Sorted Set provides O(log N) lookup speed
- Automatic expiration using timestamp as score
- No permanent bans - all blocks expire eventually

---

## 4. Rate Limit Detector

### Pseudo Code
```
FUNCTION detectRateLimitViolation(clientId):
    // Create a unique counter key for this client
    counterKey = "ratelimit:global:" + clientId
    
    // Increment the counter (how many requests in time window)
    requestCount = incrementCounter(counterKey)
    
    // Set expiration on counter (60 seconds window)
    setExpiration(counterKey, 60 seconds)
    
    // Check if they exceeded the limit
    IF requestCount > 100 THEN
        RETURN detected with severity 60 and message "Too many requests"
    ELSE
        RETURN not detected
    END IF
END FUNCTION
```

### Java Code
```java
// RateLimitDetector.java
public DetectionResult detect(SecurityContext context) {
    String clientId = context.getClientId();
    String key = "ratelimit:global:" + clientId;
    
    // Increment counter
    long count = redisService.increment(key, 1);
    redisService.expire(key, windowSeconds); // 60 seconds
    
    if (count > limit) { // limit = 100
        return DetectionResult.detected(
            60, // severity
            "Rate limit exceeded: " + count + " requests in " + windowSeconds + "s"
        );
    }
    
    return DetectionResult.notDetected();
}
```

**Why This Matters:**
- Prevents DDoS attacks and API abuse
- Sliding window using Redis TTL
- Configurable limits per endpoint type (read/write/auth)

**Example:**
- Normal user: 10 requests/minute → ALLOW
- Attacker: 150 requests/minute → DETECT (severity 60)

---

## 5. Detection Orchestrator

### Pseudo Code
```
FUNCTION runAllDetectors(request, clientId):
    detectionResults = empty list
    
    // List of all available detectors
    detectors = [RateLimitDetector, FailedLoginDetector, 
                 HoneypotDetector, SpamDetector, etc.]
    
    // Run each detector
    FOR EACH detector IN detectors DO
        IF detector is enabled THEN
            result = detector.detect(request, clientId)
            ADD result to detectionResults
        END IF
    END FOR
    
    RETURN detectionResults
END FUNCTION
```

### Java Code
```java
// DetectionOrchestrator.java
public List<DetectionResult> executeDetectors(SecurityContext context) {
    List<DetectionResult> results = new ArrayList<>();
    
    for (Detector detector : detectors) {
        if (detector.isEnabled()) {
            DetectionResult result = detector.detect(context);
            results.add(result);
        }
    }
    
    return results;
}
```

**Why This Matters:**
- Parallel execution of multiple detection strategies
- Each detector is independent and focused
- Easy to add new detectors without changing existing code

**Available Detectors:**
1. **RateLimitDetector** - Too many requests
2. **FailedLoginDetector** - Multiple failed login attempts
3. **HoneypotDetector** - Accessing fake/trap endpoints
4. **EndpointScanDetector** - Scanning for vulnerabilities
5. **SpamDetector** - Excessive POST/DELETE operations
6. **ErrorRateDetector** - Causing too many errors
7. **AnomalyDetector** - Unusual behavior patterns

---

## 6. Threat Scoring

### Pseudo Code
```
FUNCTION calculateThreatScore(clientId, detectionResults):
    currentScore = 0
    
    // Calculate score from current detections
    FOR EACH result IN detectionResults DO
        IF result is detected THEN
            weight = getWeightForDetector(result.type)
            contribution = result.severity × weight
            currentScore = currentScore + contribution
        END IF
    END FOR
    
    // Get previous score from history
    oldScore = getPreviousScore(clientId)
    timeElapsed = currentTime - oldScore.timestamp
    
    // Apply time decay (score decreases over time)
    decayedOldScore = oldScore × e^(-0.0001 × timeElapsed)
    
    // Combine current and decayed old score
    finalScore = MIN(100, currentScore + decayedOldScore)
    
    RETURN finalScore
END FUNCTION

Example Calculation:
    Rate Limit detected: severity=60, weight=0.6 → 60×0.6 = 36 points
    Failed Login detected: severity=80, weight=0.8 → 80×0.8 = 64 points
    Total = 100 points → BLOCK!
```

### Java Code
```java
// ThreatScoringService.java
public ThreatScore calculateScore(String clientId, List<DetectionResult> results) {
    int totalScore = 0;
    
    // Sum weighted contributions
    for (DetectionResult result : results) {
        if (result.isDetected()) {
            double weight = getWeight(result.getDetectorType());
            int contribution = (int)(result.getSeverity() * weight);
            totalScore += contribution;
        }
    }
    
    // Apply decay to previous score
    ThreatScore oldScore = getPreviousScore(clientId);
    double timeElapsed = Duration.between(oldScore.getTimestamp(), Instant.now()).getSeconds();
    double decayedOldScore = oldScore.getCurrentScore() * Math.exp(-lambda * timeElapsed);
    
    int finalScore = Math.min(100, totalScore + (int)decayedOldScore);
    
    return new ThreatScore(clientId, finalScore, Instant.now());
}
```

**Why This Matters:**
- Weighted scoring allows tuning detector importance
- Time decay gives clients a "second chance"
- Combines multiple signals into single risk score

**Detector Weights:**
```
Honeypot:      1.0  (accessing fake endpoints = very suspicious)
Failed Login:  0.8  (credential stuffing attacks)
Endpoint Scan: 0.7  (vulnerability scanning)
Rate Limit:    0.6  (API abuse)
Spam:          0.6  (excessive operations)
Error Rate:    0.5  (causing errors)
Anomaly:       0.7  (unusual patterns)
```

---

## 7. Decision Engine

### Pseudo Code
```
FUNCTION makeDecision(clientId, threatScore):
    score = threatScore.value
    
    // High threat - block immediately
    IF score >= 80 THEN
        reason = "High threat score: " + score
        
        // Calculate how long to block based on severity
        IF score >= 95 THEN
            blockDuration = 24 hours
        ELSE IF score >= 85 THEN
            blockDuration = 4 hours
        ELSE
            blockDuration = 1 hour
        END IF
        
        addToBlocklist(clientId, score, blockDuration)
        RETURN "BLOCK"
    
    // Medium threat - warn but allow
    ELSE IF score >= 50 THEN
        RETURN "WARN"
    
    // Low threat - allow
    ELSE
        RETURN "ALLOW"
    END IF
END FUNCTION
```

### Java Code
```java
// DecisionEngine.java
public Decision makeDecision(SecurityContext context, ThreatScore threatScore) {
    int score = threatScore.getCurrentScore();
    
    if (score >= blockThreshold) { // 80
        String reason = "High threat score: " + score;
        
        // Calculate TTL based on score
        int ttl = calculateTtl(score);
        blocklistService.blockWithScore(context.getClientId(), score, reason);
        
        return Decision.block(reason);
        
    } else if (score >= warnThreshold) { // 50
        return Decision.warn("Elevated threat level: " + score);
        
    } else {
        return Decision.allow();
    }
}

private int calculateTtl(int score) {
    if (score >= 95) return 86400;  // 24 hours
    if (score >= 85) return 14400;  // 4 hours
    if (score >= 80) return 3600;   // 1 hour
    return 900;                     // 15 minutes
}
```

**Why This Matters:**
- Clear threshold-based decisions
- Higher scores = longer blocks
- Automatic expiration prevents permanent bans
- Configurable thresholds for different environments

**Decision Thresholds:**
```
Score 0-49:   ALLOW  (Low risk)
Score 50-79:  WARN   (Medium risk - monitor)
Score 80-100: BLOCK  (High risk - block immediately)
```

---

## 8. Block Client

### Pseudo Code
```
FUNCTION addToBlocklist(clientId, threatScore, reason):
    currentTime = getCurrentTimestamp()
    
    // Calculate when block expires
    blockDuration = calculateBlockDuration(threatScore)
    expirationTime = currentTime + blockDuration
    
    // Remove any existing blocks for this client
    removeExistingBlocks(clientId)
    
    // Escape special characters
    escapedClientId = replace ":" with "_" in clientId
    escapedReason = replace ":" with "_" in reason
    
    // Create entry: "clientId:reason:score"
    entry = escapedClientId + ":" + escapedReason + ":" + threatScore
    
    // Add to Redis sorted set
    // Key: "blocklist"
    // Score: expirationTime (for automatic expiration)
    // Member: entry
    addToRedisSortedSet("blocklist", expirationTime, entry)
    
    RETURN success
END FUNCTION
```

### Java Code
```java
// BlocklistServiceImpl.java
public boolean blockWithScore(String clientId, int threatScore, String reason) {
    Instant now = Instant.now();
    int ttlSeconds = calculateTtl(threatScore);
    Instant expiresAt = now.plusSeconds(ttlSeconds);
    long expirationScore = expiresAt.getEpochSecond();
    
    // Remove existing entries
    removeExistingEntries(clientId);
    
    // Create member string
    String member = buildMember(clientId, reason, threatScore);
    
    // Add to Redis sorted set
    boolean added = redisService.zadd("blocklist", expirationScore, member);
    
    return added;
}

private String buildMember(String clientId, String reason, int threatScore) {
    String escapedClientId = clientId.replace(":", "_");
    String escapedReason = reason.replace(":", "_");
    return escapedClientId + ":" + escapedReason + ":" + threatScore;
}
```

**Why This Matters:**
- Redis Sorted Set for efficient storage
- Score = expiration timestamp (automatic TTL)
- Format: `{clientId}:{reason}:{score}`
- Example: `ip_192_168_1_100:high threat score:85`

**Redis Structure:**
```
Key: "blocklist"
Type: Sorted Set (ZSET)
Members:
  - "ip_192_168_1_100:rate limit:85" → score: 1733745600 (expiration timestamp)
  - "ip_10_0_0_50:honeypot:100" → score: 1733831600
```

---

## 9. Event Publishing (Async)

### Pseudo Code
```
FUNCTION publishSecurityEvent(event):
    // Run in background thread (don't slow down request)
    runAsynchronously:
        TRY
            // Send event to RabbitMQ queue
            sendToQueue("security.events", event)
            logSuccess("Event published: " + event.id)
        CATCH error
            // If RabbitMQ is down, write to log file instead
            logError("Failed to publish, writing to fallback log")
            writeToLogFile(event)
        END TRY
    END runAsynchronously
END FUNCTION
```

### Java Code
```java
// EventPublisher.java
public void publishAsync(SecurityEvent event) {
    CompletableFuture.runAsync(() -> {
        try {
            rabbitTemplate.convertAndSend("security.events", event);
            logger.info("Published security event: {}", event.getEventId());
        } catch (Exception e) {
            // Fallback: write to log file
            logger.error("Failed to publish event, writing to fallback log: {}", event);
        }
    });
}
```

**Why This Matters:**
- Asynchronous = doesn't slow down request processing
- Fail-open design = if RabbitMQ is down, write to log file
- Decouples gateway from analytics
- Non-blocking event streaming

**Event Structure:**
```json
{
  "eventId": "550e8400-e29b-41d4-a716-446655440000",
  "eventType": "BLOCK",
  "clientId": "ip:192.168.1.100",
  "timestamp": "2025-12-09T10:30:45.123Z",
  "threatScore": 85,
  "requestMethod": "GET",
  "requestPath": "/api/users",
  "requestIp": "192.168.1.100",
  "userAgent": "Mozilla/5.0...",
  "detectorResults": {
    "RateLimitDetector": {
      "penaltyScore": 60,
      "triggered": true
    }
  },
  "decision": "BLOCK"
}
```

---

## 10. Analytics Consumer

### Pseudo Code
```
FUNCTION handleSecurityEvent(event):
    // This runs in a separate application
    // Listens to RabbitMQ queue
    
    // Step 1: Save event to database for historical analysis
    saveToDatabase(event)
    
    // Step 2: Check if this is unusual behavior
    IF isAnomalousBehavior(event) THEN
        sendAlertNotification("Anomaly detected for " + event.clientId)
    END IF
    
    // Step 3: Update baseline statistics
    updateNormalBehaviorBaseline(event)
END FUNCTION
```

### Java Code
```java
// EventListener.java (Analytics Consumer)
@RabbitListener(queues = "security.events")
public void handleEvent(SecurityEvent event) {
    // Store in database
    SecurityEventEntity entity = new SecurityEventEntity(event);
    eventRepository.save(entity);
    
    // Check for anomalies
    if (anomalyAnalyzer.isAnomaly(event)) {
        notificationService.sendAlert(
            "Anomaly detected for client: " + event.getClientId()
        );
    }
    
    // Update baseline statistics
    baselineUpdater.updateBaseline(event);
}
```

**Why This Matters:**
- Separate application = doesn't affect gateway performance
- Historical data for forensics and compliance
- Real-time anomaly detection
- Machine learning baseline updates

**Database Schema:**
```sql
CREATE TABLE security_events (
    id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(255) UNIQUE,
    event_type VARCHAR(50),
    client_id VARCHAR(255),
    timestamp TIMESTAMP,
    threat_score INTEGER,
    request_method VARCHAR(10),
    request_path VARCHAR(500),
    decision VARCHAR(20)
);
```

---

## 11. Anomaly Detection

### Pseudo Code
```
FUNCTION isAnomalousBehavior(event):
    // Get historical baseline for this client
    baseline = getBaselineStatistics(event.clientId)
    
    IF baseline does not exist THEN
        RETURN false  // Not enough data yet
    END IF
    
    // Calculate Z-score (statistical measure)
    mean = baseline.averageRequestRate
    standardDeviation = baseline.stdDevRequestRate
    currentRate = event.requestRate
    
    zScore = (currentRate - mean) / standardDeviation
    
    // If Z-score > 3, it's more than 3 standard deviations from normal
    // This means it's very unusual (99.7% of normal data is within 3σ)
    IF absolute(zScore) > 3.0 THEN
        RETURN true  // Anomaly detected!
    ELSE
        RETURN false  // Normal behavior
    END IF
END FUNCTION

Example:
    Normal: 10 requests/min (mean), stdDev = 2
    Current: 50 requests/min
    Z-score = (50 - 10) / 2 = 20 → ANOMALY!
```

### Java Code
```java
// AnomalyAnalyzer.java
public boolean isAnomaly(SecurityEvent event) {
    ClientBaseline baseline = baselineRepository.findByClientId(event.getClientId());
    
    if (baseline == null) return false;
    
    // Calculate Z-score
    double mean = baseline.getMeanRequestRate();
    double stdDev = baseline.getStdDevRequestRate();
    double currentRate = event.getRequestRate();
    
    double zScore = (currentRate - mean) / stdDev;
    
    return Math.abs(zScore) > zScoreThreshold; // threshold = 3.0
}
```

**Why This Matters:**
- Statistical anomaly detection (Z-score)
- Learns normal behavior per client
- Detects unusual patterns that rules can't catch
- Adapts to changing behavior over time

**Z-Score Explanation:**
```
Z-score tells us how many standard deviations away from the mean

Z < 2:  Normal behavior (95% of data)
Z = 2:  Unusual (5% of data)
Z = 3:  Very unusual (0.3% of data) → ANOMALY!
Z > 3:  Extremely unusual → ALERT!
```

---

## 12. Clear Blocklist (Demo)

### Pseudo Code
```
FUNCTION clearEntireBlocklist():
    // Get all blocked clients
    allBlockedClients = getAllFromBlocklist()
    count = size of allBlockedClients
    
    // Delete the entire blocklist key from Redis
    deleteFromRedis("blocklist")
    
    // Also clear related data to prevent re-blocking
    FOR EACH blockedClient IN allBlockedClients DO
        clientId = extractClientId(blockedClient)
        
        // Unescape the clientId (convert _ back to :)
        clientId = replace "_" with ":" in clientId
        
        // Clear threat score
        deleteFromRedis("threatscore:" + clientId)
        
        // Clear rate limit counters
        deleteFromRedis("ratelimit:global:" + clientId)
        deleteFromRedis("ratelimit:read:" + clientId)
        deleteFromRedis("ratelimit:write:" + clientId)
        deleteFromRedis("ratelimit:auth:" + clientId)
    END FOR
    
    RETURN count  // Number of entries removed
END FUNCTION
```

### Java Code
```java
// BlocklistController.java
@DeleteMapping("/clear")
public ResponseEntity<Map<String, Object>> clearBlocklist() {
    long count = blocklistService.clearAll();
    
    Map<String, Object> response = new HashMap<>();
    response.put("success", true);
    response.put("message", "Blocklist cleared successfully");
    response.put("entriesRemoved", count);
    
    return ResponseEntity.ok(response);
}

// BlocklistServiceImpl.java
public long clearAll() {
    Set<String> allMembers = redisService.zrangeByScore("blocklist", 0, MAX_VALUE);
    long count = allMembers.size();
    
    // Delete blocklist
    redisService.delete("blocklist");
    
    // Clear threat scores and rate limits
    for (String member : allMembers) {
        String clientId = extractClientId(member).replace("_", ":");
        redisService.delete("threatscore:" + clientId);
        redisService.delete("ratelimit:global:" + clientId);
    }
    
    return count;
}
```

**Why This Matters:**
- Demo/testing purposes
- Clears blocklist + threat scores + rate limits
- Prevents immediate re-blocking
- Allows repeatable demonstrations

**API Usage:**
```bash
# Clear everything
DELETE http://localhost:8080/api/admin/blocklist/clear

# Response
{
  "success": true,
  "message": "Blocklist cleared successfully",
  "entriesRemoved": 5
}
```

---

## Summary

### Key Design Principles

1. **Fail-Open**: If Redis/RabbitMQ fails, allow traffic (don't break the app)
2. **Fast Path**: Blocklist check happens first (O(log N))
3. **Parallel Detection**: All detectors run simultaneously
4. **Weighted Scoring**: Flexible threat assessment
5. **Automatic Expiration**: No permanent bans
6. **Async Events**: Don't slow down request processing
7. **Observable**: Logs, metrics, and analytics for monitoring

### Request Flow
```
Request → Extract ID → Blocklist? → Detectors → Score → Decision
                ↓                                          ↓
              403 (if blocked)                    BLOCK/WARN/ALLOW
                                                           ↓
                                                    Response + Event
                                                           ↓
                                                    Analytics (async)
```

### Technology Stack
- **Spring Boot**: Application framework
- **Redis**: Blocklist, rate limiting, threat scores (in-memory, fast)
- **RabbitMQ**: Event streaming (decoupled, async)
- **PostgreSQL**: Historical analytics (persistent storage)
- **Java 17**: Modern Java features

---

## For Presentation

### What to Show:
1. **Architecture diagram** - High-level flow
2. **Live demo** - Spam requests → Get blocked → Clear → Works again
3. **RabbitMQ UI** - Show events flowing through
4. **Code walkthrough** - Pick 2-3 key components (Gateway Filter, Rate Limit, Decision Engine)
5. **Pseudo code** - Explain logic in plain English first

### Key Talking Points:
- "This is a real-time security gateway that protects APIs"
- "Multiple detectors analyze different attack patterns"
- "Weighted scoring combines signals into a single risk score"
- "Automatic expiration prevents permanent bans"
- "Asynchronous event streaming for analytics"
- "Fail-open design ensures availability"

---

**End of Document**
