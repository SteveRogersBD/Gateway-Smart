package com.example.Gateway.security.detector;

import com.example.Gateway.security.model.DetectionResult;
import com.example.Gateway.security.model.SecurityContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for BaseDetector abstract class.
 * Tests common functionality like enabled/disabled behavior and error handling.
 */
class BaseDetectorTest {

    @Mock
    private HttpServletRequest request;

    @Mock
    private HttpServletResponse response;

    private SecurityContext context;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        context = new SecurityContext("test-client", request, response);
    }

    @Test
    void disabledDetectorReturnsNoTriggerResult() {
        // Given: a disabled detector
        TestDetector detector = new TestDetector(false, 50);

        // When: detect is called
        DetectionResult result = detector.detect(context);

        // Then: no trigger result is returned
        assertThat(result.isTriggered()).isFalse();
        assertThat(result.getPenaltyScore()).isEqualTo(0);
        assertThat(result.getDetectorName()).isEqualTo("TestDetector");
    }

    @Test
    void enabledDetectorExecutesDetectionLogic() {
        // Given: an enabled detector that triggers
        TestDetector detector = new TestDetector(true, 75);

        // When: detect is called
        DetectionResult result = detector.detect(context);

        // Then: detection logic executes and returns result
        assertThat(result.isTriggered()).isTrue();
        assertThat(result.getPenaltyScore()).isEqualTo(75);
        assertThat(result.getDetectorName()).isEqualTo("TestDetector");
    }

    @Test
    void detectorExceptionFailsOpenWithNoTrigger() {
        // Given: a detector that throws an exception
        FailingDetector detector = new FailingDetector(true);

        // When: detect is called
        DetectionResult result = detector.detect(context);

        // Then: exception is caught and no trigger result is returned (fail-open)
        assertThat(result.isTriggered()).isFalse();
        assertThat(result.getPenaltyScore()).isEqualTo(0);
        assertThat(result.getDetectorName()).isEqualTo("FailingDetector");
    }

    @Test
    void createTriggeredResultWithMetadata() {
        // Given: an enabled detector with metadata
        Map<String, Object> metadata = new HashMap<>();
        metadata.put("reason", "test");
        metadata.put("count", 5);
        TestDetectorWithMetadata detector = new TestDetectorWithMetadata(true, 60, metadata);

        // When: detect is called
        DetectionResult result = detector.detect(context);

        // Then: result includes metadata
        assertThat(result.isTriggered()).isTrue();
        assertThat(result.getPenaltyScore()).isEqualTo(60);
        assertThat(result.getMetadata()).containsEntry("reason", "test");
        assertThat(result.getMetadata()).containsEntry("count", 5);
    }

    /**
     * Test detector implementation for testing BaseDetector functionality.
     */
    private static class TestDetector extends BaseDetector {
        private final boolean enabled;
        private final int penalty;

        TestDetector(boolean enabled, int penalty) {
            this.enabled = enabled;
            this.penalty = penalty;
        }

        @Override
        protected DetectionResult detectInternal(SecurityContext context) {
            return createTriggeredResult(penalty);
        }

        @Override
        public String getDetectorName() {
            return "TestDetector";
        }

        @Override
        public boolean isEnabled() {
            return enabled;
        }
    }

    /**
     * Test detector that throws an exception to test error handling.
     */
    private static class FailingDetector extends BaseDetector {
        private final boolean enabled;

        FailingDetector(boolean enabled) {
            this.enabled = enabled;
        }

        @Override
        protected DetectionResult detectInternal(SecurityContext context) {
            throw new RuntimeException("Simulated detector failure");
        }

        @Override
        public String getDetectorName() {
            return "FailingDetector";
        }

        @Override
        public boolean isEnabled() {
            return enabled;
        }
    }

    /**
     * Test detector with metadata.
     */
    private static class TestDetectorWithMetadata extends BaseDetector {
        private final boolean enabled;
        private final int penalty;
        private final Map<String, Object> metadata;

        TestDetectorWithMetadata(boolean enabled, int penalty, Map<String, Object> metadata) {
            this.enabled = enabled;
            this.penalty = penalty;
            this.metadata = metadata;
        }

        @Override
        protected DetectionResult detectInternal(SecurityContext context) {
            return createTriggeredResult(penalty, metadata);
        }

        @Override
        public String getDetectorName() {
            return "TestDetectorWithMetadata";
        }

        @Override
        public boolean isEnabled() {
            return enabled;
        }
    }
}
