# Analytics Consumer Application

## Overview

The Analytics Consumer is a separate Spring Boot application that consumes security events from RabbitMQ and persists them to a database for historical analysis and anomaly detection.

## Requirements

- Java 21
- MySQL 8.0+
- RabbitMQ 3.x
- Maven 3.6+

## Architecture

The Analytics Consumer consists of:

1. **Event Listener**: Consumes security events from RabbitMQ
2. **Event Repository**: Persists events to MySQL database
3. **Anomaly Analyzer**: Scheduled job that calculates statistical anomalies
4. **Baseline Updater**: Scheduled job that updates client behavior baselines

## Database Schema

The application uses three main tables:

- `security_events`: Stores all security events with full metadata
- `anomaly_detections`: Stores detected anomalies with statistical details
- `client_baselines`: Stores behavior baselines for each client

## Configuration

The application is configured via `application-analytics.properties`:

### Database Configuration
```properties
spring.datasource.url=jdbc:mysql://localhost:3306/security_analytics
spring.datasource.username=root
spring.datasource.password=
```

### RabbitMQ Configuration
```properties
spring.rabbitmq.host=localhost
spring.rabbitmq.port=5672
spring.rabbitmq.username=guest
spring.rabbitmq.password=guest
```

### Anomaly Detection Configuration
```properties
analytics.anomaly.lookback-window-hours=24
analytics.anomaly.z-score-threshold=3.0
analytics.anomaly.schedule-cron=0 */15 * * * *
```

## Running the Application

### Prerequisites

1. Start MySQL:
```bash
mysql -u root -p
CREATE DATABASE security_analytics;
```

2. Start RabbitMQ:
```bash
docker run -d --name rabbitmq -p 5672:5672 -p 15672:15672 rabbitmq:3-management
```

### Run with Maven

```bash
mvn spring-boot:run -Dspring-boot.run.profiles=analytics
```

### Run as JAR

```bash
mvn clean package
java -jar target/Gateway-0.0.1-SNAPSHOT.jar --spring.profiles.active=analytics
```

## Running Both Applications

To run both the Gateway and Analytics Consumer:

1. Terminal 1 - Start Gateway:
```bash
mvn spring-boot:run
```

2. Terminal 2 - Start Analytics Consumer:
```bash
mvn spring-boot:run -Dspring-boot.run.profiles=analytics
```

## Monitoring

The Analytics Consumer exposes actuator endpoints:

- Health: http://localhost:8081/actuator/health
- Metrics: http://localhost:8081/actuator/metrics

## Event Flow

1. Gateway detects security event
2. Gateway publishes event to RabbitMQ exchange `security.events`
3. Analytics Consumer receives event from queue `security.events.queue`
4. Event is parsed and persisted to `security_events` table
5. Scheduled jobs analyze events for anomalies and update baselines

## Troubleshooting

### Events not being consumed

Check RabbitMQ management UI: http://localhost:15672
- Verify exchange `security.events` exists
- Verify queue `security.events.queue` exists
- Verify bindings are correct

### Database connection errors

- Verify MySQL is running
- Verify database `security_analytics` exists
- Check credentials in application-analytics.properties

### Message acknowledgment errors

If messages are being redelivered repeatedly:
- Check application logs for exceptions during event processing
- Failed messages will be moved to dead letter queue `security.events.dlq`
- Inspect dead letter queue for problematic messages

## Development

### Adding New Event Types

1. Update `SecurityEvent` model in gateway
2. Update `SecurityEventEntity` in analytics consumer
3. Add new routing key in `RabbitMQConsumerConfig`
4. Update event listener to handle new event type

### Adding New Metrics

1. Add new column to `client_baselines` table
2. Update `ClientBaselineEntity`
3. Update baseline calculation logic in `BaselineUpdater`
4. Update anomaly detection logic in `AnomalyAnalyzer`

## Requirements Validation

This implementation satisfies:

- **Requirement 15.1**: RabbitMQ listener configuration with queue, exchange, and bindings
- **Requirement 15.2**: Event persistence to database with structured schema
- **Requirement 15.3**: Database schema with security_events, anomaly_detections, and client_baselines tables
