package com.example.Gateway.analytics;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Analytics Consumer Application
 * 
 * Separate Spring Boot application that consumes security events from RabbitMQ
 * and persists them to a database for historical analysis and anomaly detection.
 * 
 * Requirements: 15.1, 15.2, 15.3
 */
@SpringBootApplication(scanBasePackages = {
    "com.example.Gateway.analytics",
    "com.example.Gateway.security.model"  // Include security models for deserialization
})
@EnableJpaRepositories(basePackages = "com.example.Gateway.analytics.repository")
@EntityScan(basePackages = "com.example.Gateway.analytics.entity")
@EnableScheduling
public class AnalyticsConsumerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AnalyticsConsumerApplication.class, args);
    }
}
