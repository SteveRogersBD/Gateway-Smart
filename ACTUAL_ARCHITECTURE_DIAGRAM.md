# Intelligent API Gateway - Actual Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          INCOMING API REQUEST                                │
└────────────────────────────────┬────────────────────────────────────────────┘
                                 │
                                 ▼
                    ┌────────────────────────┐
                    │ SecurityGatewayFilter  │
                    │    (@Order(1))         │
                    └────────┬───────────────┘
                             │
                             ▼
                    ┌────────────────────────┐
                    │ ClientIdExtractor      │
                    │ (Extract IP/User-Agent)│
                    └────────┬───────────────┘
                             │
                             ▼
                    ┌────────────────────────┐
                    │  BlocklistService      │
                    │  (Redis Check)         │
                    └────────┬───────────────┘
                             │
                    ┌────────┴────────┐
                    │                 │
                    ▼                 ▼
            ┌──────────────┐   ┌──────────────────┐
            │   BLOCKED    │   │   NOT BLOCKED    │
            │ Return 403   │   │   Continue...    │
            └──────────────┘   └────────┬─────────┘
                                        │
                                        ▼
                            ┌───────────────────────┐
                            │ DetectionOrchestrator │
                            │ (Parallel Execution)  │
                            └───────────┬───────────┘
                                        │
                    ┌───────────────────┼───────────────────┐
                    │                   │                   │
        ┌───────────▼──────────┐ ┌─────▼──────┐ ┌─────────▼────────┐
        │  RateLimitDetector   │ │  Honeypot  │ │  FailedLogin     │
        │  (Redis Counters)    │ │  Detector  │ │  Detector        │
        └──────────────────────┘ └────────────┘ └──────────────────┘
        ┌──────────────────────┐ ┌────────────┐ ┌──────────────────┐
        │  EndpointScan        │ │   Spam     │ │  ErrorRate       │
        │  Detector            │ │  Detector  │ │  Detector        │
        └──────────────────────┘ └────────────┘ └──────────────────┘
        ┌──────────────────────┐
        │  AnomalyDetector     │
        │  (Pattern Analysis)  │
        └──────────┬───────────┘
                   │
                   └───────────────────┬───────────────────┘
                                       │
                                       ▼
                          ┌────────────────────────┐
                          │ ThreatScoringService   │
                          │ • Weighted Penalties   │
                          │ • Exponential Decay    │
                          │ • Redis Storage        │
                          └────────┬───────────────┘
                                   │
                                   ▼
                          ┌────────────────────────┐
                          │   DecisionEngine       │
                          │ • Score >= 80: BLOCK   │
                          │ • Score >= 60: WARN    │
                          │ • Score < 60: ALLOW    │
                          └────────┬───────────────┘
                                   │
                    ┌──────────────┼──────────────┐
                    │              │              │
                    ▼              ▼              ▼
            ┌──────────┐   ┌──────────┐   ┌──────────┐
            │  BLOCK   │   │   WARN   │   │  ALLOW   │
            │ Add to   │   │ Add      │   │ Forward  │
            │Blocklist │   │ Headers  │   │ Request  │
            │Return 403│   │ Continue │   │          │
            └────┬─────┘   └────┬─────┘   └────┬─────┘
                 │              │              │
                 └──────────────┼──────────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │   EventPublisher      │
                    │   (@Async)            │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │      RabbitMQ         │
                    │  Exchange: security   │
                    │  Queue: security.     │
                    │         events.queue  │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │   EventListener       │
                    │ (Analytics Consumer)  │
                    │ • Batch Processing    │
                    │ • Duplicate Check     │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │   PostgreSQL          │
                    │ security_events table │
                    │ • Event History       │
                    │ • Threat Analysis     │
                    │ • Audit Trail         │
                    └───────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│                          DATA STORES                                         │
├─────────────────────────────────────────────────────────────────────────────┤
│  Redis:                                                                      │
│  • blocklist (Sorted Set with TTL)                                          │
│  • threatscore:{clientId} (Hash with decay)                                 │
│  • ratelimit:{type}:{clientId} (Counters)                                   │
│                                                                              │
│  PostgreSQL:                                                                 │
│  • security_events (Historical data for analysis)                           │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Key Features

### 1. **Parallel Detection**
- 7 detectors run simultaneously using CompletableFuture
- 100ms timeout per detector
- Fail-open: detector failures don't block requests

### 2. **Intelligent Scoring**
- Weighted penalties from each detector
- Exponential decay: `score * e^(-λt)`
- Scores persist in Redis with TTL

### 3. **Threshold-Based Decisions**
- Score ≥ 80: BLOCK + add to blocklist
- Score ≥ 60: WARN + add headers
- Score < 60: ALLOW

### 4. **Async Event Publishing**
- Non-blocking RabbitMQ publishing
- Fallback to file logging if RabbitMQ fails
- Fail-open architecture

### 5. **Analytics Pipeline**
- Batch processing for efficiency
- Duplicate detection (idempotency)
- PostgreSQL for historical analysis
