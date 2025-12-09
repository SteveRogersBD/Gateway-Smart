-- Database schema for Analytics Consumer
-- Requirements: 15.3

-- Security Events Table
-- Stores all security events received from the gateway
CREATE TABLE IF NOT EXISTS security_events (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    event_id VARCHAR(36) UNIQUE NOT NULL,
    event_type VARCHAR(20) NOT NULL,
    client_id VARCHAR(255) NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    threat_score INT NOT NULL,
    request_method VARCHAR(10),
    request_path VARCHAR(500),
    request_ip VARCHAR(45),
    user_agent VARCHAR(500),
    detector_results TEXT,
    decision VARCHAR(20),
    INDEX idx_client_timestamp (client_id, timestamp),
    INDEX idx_event_type (event_type),
    INDEX idx_timestamp (timestamp)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Anomaly Detections Table
-- Stores detected anomalies with statistical details
CREATE TABLE IF NOT EXISTS anomaly_detections (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    client_id VARCHAR(255) NOT NULL,
    detected_at TIMESTAMP NOT NULL,
    metric_name VARCHAR(50) NOT NULL,
    expected_value DOUBLE NOT NULL,
    actual_value DOUBLE NOT NULL,
    z_score DOUBLE NOT NULL,
    INDEX idx_client_detected (client_id, detected_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Client Baselines Table
-- Stores statistical baselines for each client
CREATE TABLE IF NOT EXISTS client_baselines (
    client_id VARCHAR(255) PRIMARY KEY,
    avg_request_rate DOUBLE NOT NULL,
    avg_endpoint_diversity DOUBLE NOT NULL,
    avg_payload_size DOUBLE NOT NULL,
    avg_error_rate DOUBLE NOT NULL,
    last_updated TIMESTAMP NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
