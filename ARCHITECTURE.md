# Security Gateway Architecture

## Overview
This document describes the architecture and request flow of the Security Gateway system.

## System Flow

```mermaid
flowchart TD
    A[Incoming API Request] --> B[Gateway Filter]
    B --> C{Blocklist Check}
    C -->|Blocked| D[Return 403 Forbidden]
    C -->|Not Blocked| E[Detection Orchestrator]
    
    E --> F1[Rate Limit Detector]
    E --> F2[Failed Login Detector]
    E --> F3[Endpoint Scan Detector]
    E --> F4[Spam Detector]
    E --> F5[Error Rate Detector]
    E --> F6[Anomaly Detector]
    E --> F7[Honeypot Detector]
    
    F1 --> G[Threat Scoring Service]
    F2 --> G
    F3 --> G
    F4 --> G
    F5 --> G
    F6 --> G
    F7 --> G
    
    G --> H[Decision Engine]
    H --> I{Decision}
    
    I -->|ALLOW| J[Forward Request]
    I -->|BLOCK| K[Add to Blocklist]
    I -->|CHALLENGE| L[Return Challenge]
    
    K --> M[Return 403]
    J --> N[Response Interceptor]
    N --> O[Return Response]
    
    H --> P[Event Publisher]
    P --> Q[RabbitMQ]
    
    Q --> R[Analytics Consumer]
    R --> S[Store in PostgreSQL]
    R --> T[Anomaly Analyzer]
    
    T --> U{Anomaly Detected?}
    U -->|Yes| V[Notification Service]
    U -->|No| W[Update Baseline]
    
    V --> X[Send Alert]
    
    style A fill:#e1f5ff
    style D fill:#ffcdd2
    style M fill:#ffcdd2
    style O fill:#c8e6c9
    style X fill:#fff9c4
```

## Components

### Request Processing Pipeline
- **Gateway Filter**: Entry point for all API requests
- **Blocklist Check**: Fast Redis lookup to block known malicious clients
- **Detection Orchestrator**: Coordinates multiple threat detectors

### Threat Detectors
- **Rate Limit Detector**: Monitors request frequency per client
- **Failed Login Detector**: Tracks authentication failures
- **Endpoint Scan Detector**: Identifies reconnaissance attempts
- **Spam Detector**: Detects repetitive/malicious content
- **Error Rate Detector**: Monitors unusual error patterns
- **Anomaly Detector**: Statistical analysis of behavior
- **Honeypot Detector**: Catches requests to trap endpoints

### Decision Making
- **Threat Scoring Service**: Aggregates detector results into threat scores
- **Decision Engine**: Makes ALLOW/BLOCK/CHALLENGE decisions based on scores

### Analytics Pipeline (Async)
- **Event Publisher**: Publishes security events to RabbitMQ
- **Analytics Consumer**: Processes events from queue
- **PostgreSQL Storage**: Long-term event storage
- **Anomaly Analyzer**: Statistical analysis with baseline comparison
- **Notification Service**: Alerts on detected anomalies

## Data Stores
- **Redis**: Fast blocklist lookups and rate limiting counters
- **PostgreSQL**: Long-term analytics and event storage
- **RabbitMQ**: Async event processing queue
