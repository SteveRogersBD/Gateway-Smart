package com.example.Gateway.security.service;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.Decision;
import com.example.Gateway.security.model.DecisionType;
import com.example.Gateway.security.model.SecurityContext;
import com.example.Gateway.security.model.ThreatScore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Instant;
import java.util.HashMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class DecisionEngineTest {
    
    @Mock
    private BlocklistService blocklistService;
    
    @Mock
    private MetricsService metricsService;
    
    private SecurityGatewayProperties properties;
    private DecisionEngine decisionEngine;
    
    @BeforeEach
    void setUp() {
        properties = new SecurityGatewayProperties();
        properties.getScoring().setBlockThreshold(80);
        properties.getScoring().setWarnThreshold(50);
        decisionEngine = new DecisionEngine(blocklistService, properties, metricsService);
    }
    
    @Test
    void shouldReturnBlockWhenClientIsBlocklisted() {
        // Given
        String clientId = "user123";
        when(blocklistService.isBlocked(clientId)).thenReturn(true);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, 30);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.BLOCK);
        assertThat(decision.getReason()).contains("blocklisted");
        verify(blocklistService, never()).blockWithScore(anyString(), anyInt(), anyString());
    }
    
    @Test
    void shouldReturnBlockAndAddToBlocklistWhenScoreExceedsThreshold() {
        // Given
        String clientId = "user456";
        int score = 85;
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        when(blocklistService.blockWithScore(eq(clientId), eq(score), anyString())).thenReturn(true);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.BLOCK);
        assertThat(decision.getReason()).contains("Threat score 85 exceeds threshold 80");
        verify(blocklistService).blockWithScore(clientId, score, "high threat score");
    }
    
    @Test
    void shouldReturnBlockEvenIfBlocklistAddFails() {
        // Given
        String clientId = "user789";
        int score = 90;
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        when(blocklistService.blockWithScore(eq(clientId), eq(score), anyString())).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.BLOCK);
        assertThat(decision.getReason()).contains("Threat score 90 exceeds threshold 80");
    }
    
    @Test
    void shouldReturnBlockWhenScoreEqualsBlockThreshold() {
        // Given
        String clientId = "user_boundary";
        int score = 80;  // Exactly at threshold
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        when(blocklistService.blockWithScore(eq(clientId), eq(score), anyString())).thenReturn(true);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.BLOCK);
        verify(blocklistService).blockWithScore(clientId, score, "high threat score");
    }
    
    @Test
    void shouldReturnWarnWithHeadersWhenScoreInWarningRange() {
        // Given
        String clientId = "user_warn";
        int score = 65;
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.WARN);
        assertThat(decision.getReason()).contains("Threat score 65 in warning range");
        assertThat(decision.getHeaders()).containsEntry("X-Security-Score", "65");
        assertThat(decision.getHeaders()).containsEntry("X-Security-Status", "warning");
        verify(blocklistService, never()).blockWithScore(anyString(), anyInt(), anyString());
    }
    
    @Test
    void shouldReturnWarnWhenScoreEqualsWarnThreshold() {
        // Given
        String clientId = "user_warn_boundary";
        int score = 50;  // Exactly at warn threshold
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.WARN);
        assertThat(decision.getHeaders()).containsEntry("X-Security-Score", "50");
        assertThat(decision.getHeaders()).containsEntry("X-Security-Status", "warning");
    }
    
    @Test
    void shouldReturnWarnWhenScoreJustBelowBlockThreshold() {
        // Given
        String clientId = "user_warn_high";
        int score = 79;  // Just below block threshold
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.WARN);
        assertThat(decision.getHeaders()).containsEntry("X-Security-Score", "79");
    }
    
    @Test
    void shouldReturnAllowWhenScoreBelowWarnThreshold() {
        // Given
        String clientId = "user_safe";
        int score = 30;
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.ALLOW);
        assertThat(decision.getReason()).contains("Threat score 30 below warning threshold");
        assertThat(decision.getHeaders()).containsEntry("X-Security-Score", "30");
        verify(blocklistService, never()).blockWithScore(anyString(), anyInt(), anyString());
    }
    
    @Test
    void shouldReturnAllowWithoutScoreHeaderWhenScoreIsZero() {
        // Given
        String clientId = "user_clean";
        int score = 0;
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.ALLOW);
        assertThat(decision.getHeaders()).doesNotContainKey("X-Security-Score");
    }
    
    @Test
    void shouldReturnAllowWhenScoreJustBelowWarnThreshold() {
        // Given
        String clientId = "user_almost_warn";
        int score = 49;  // Just below warn threshold
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then
        assertThat(decision.getType()).isEqualTo(DecisionType.ALLOW);
        assertThat(decision.getHeaders()).containsEntry("X-Security-Score", "49");
    }
    
    @Test
    void shouldUseConfiguredThresholds() {
        // Given - custom thresholds
        properties.getScoring().setBlockThreshold(90);
        properties.getScoring().setWarnThreshold(60);
        decisionEngine = new DecisionEngine(blocklistService, properties, metricsService);
        
        String clientId = "user_custom";
        int score = 70;
        when(blocklistService.isBlocked(clientId)).thenReturn(false);
        
        SecurityContext context = createContext(clientId);
        ThreatScore threatScore = createThreatScore(clientId, score);
        
        // When
        Decision decision = decisionEngine.makeDecision(context, threatScore);
        
        // Then - should be WARN with custom thresholds (60 <= 70 < 90)
        assertThat(decision.getType()).isEqualTo(DecisionType.WARN);
    }
    
    private SecurityContext createContext(String clientId) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        return new SecurityContext(clientId, request, response);
    }
    
    private ThreatScore createThreatScore(String clientId, int score) {
        return new ThreatScore(
            clientId,
            score,
            new HashMap<>(),
            Instant.now(),
            Instant.now().plusSeconds(3600)
        );
    }
}
