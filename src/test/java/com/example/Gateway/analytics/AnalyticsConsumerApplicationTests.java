package com.example.Gateway.analytics;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * Basic smoke test for Analytics Consumer application.
 * Verifies that the application context loads successfully.
 */
@SpringBootTest(classes = AnalyticsConsumerApplication.class)
@ActiveProfiles("test")
class AnalyticsConsumerApplicationTests {

    @Test
    void contextLoads() {
        // This test verifies that the Spring application context loads successfully
        // with all beans properly configured (excluding RabbitMQ for unit tests)
    }
}
