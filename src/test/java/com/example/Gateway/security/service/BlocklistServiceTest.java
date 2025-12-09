package com.example.Gateway.security.service;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import com.example.Gateway.security.model.BlocklistEntry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.mockito.Mockito.lenient;

/**
 * Unit tests for BlocklistService implementation.
 * Tests core blocklist functionality including blocking, unblocking, and TTL calculation.
 */
@ExtendWith(MockitoExtension.class)
class BlocklistServiceTest {
    
    @Mock
    private RedisService redisService;
    
    @Mock
    private SecurityGatewayProperties properties;
    
    @Mock
    private SecurityGatewayProperties.Blocklist blocklistConfig;
    
    private BlocklistServiceImpl blocklistService;
    
    @BeforeEach
    void setUp() {
        // Configure default blocklist TTL values with lenient stubbing
        lenient().when(properties.getBlocklist()).thenReturn(blocklistConfig);
        lenient().when(blocklistConfig.getTtlHigh()).thenReturn(86400);      // 24 hours
        lenient().when(blocklistConfig.getTtlMedium()).thenReturn(14400);    // 4 hours
        lenient().when(blocklistConfig.getTtlLow()).thenReturn(3600);        // 1 hour
        lenient().when(blocklistConfig.getTtlMinimal()).thenReturn(900);     // 15 minutes
        
        SecurityLogger securityLogger = mock(SecurityLogger.class);
        blocklistService = new BlocklistServiceImpl(redisService, properties, securityLogger);
    }
    
    @Test
    void testBlockWithTtl_Success() {
        // Given
        String clientId = "user123";
        int ttlSeconds = 3600;
        String reason = "high threat score";
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(Collections.emptySet());
        when(redisService.zadd(anyString(), anyDouble(), anyString())).thenReturn(true);
        
        // When
        boolean result = blocklistService.blockWithTtl(clientId, ttlSeconds, reason);
        
        // Then
        assertThat(result).isTrue();
        verify(redisService).zadd(eq("blocklist"), anyDouble(), contains(clientId));
    }
    
    @Test
    void testBlockWithScore_HighScore() {
        // Given
        String clientId = "user456";
        int threatScore = 95;
        String reason = "honeypot access";
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(Collections.emptySet());
        when(redisService.zadd(anyString(), anyDouble(), anyString())).thenReturn(true);
        
        // When
        boolean result = blocklistService.blockWithScore(clientId, threatScore, reason);
        
        // Then
        assertThat(result).isTrue();
        verify(redisService).zadd(eq("blocklist"), anyDouble(), contains(clientId));
        // Verify TTL calculation: score >= 95 should use ttlHigh (24 hours)
        verify(blocklistConfig).getTtlHigh();
    }
    
    @Test
    void testBlockWithScore_MediumScore() {
        // Given
        String clientId = "user789";
        int threatScore = 85;
        String reason = "multiple violations";
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(Collections.emptySet());
        when(redisService.zadd(anyString(), anyDouble(), anyString())).thenReturn(true);
        
        // When
        boolean result = blocklistService.blockWithScore(clientId, threatScore, reason);
        
        // Then
        assertThat(result).isTrue();
        // Verify TTL calculation: score >= 85 should use ttlMedium (4 hours)
        verify(blocklistConfig).getTtlMedium();
    }
    
    @Test
    void testIsBlocked_ClientIsBlocked() {
        // Given
        String clientId = "blockedUser";
        long futureTime = Instant.now().plusSeconds(3600).getEpochSecond();
        String member = clientId + ":high_threat:90";
        
        Set<String> members = new HashSet<>();
        members.add(member);
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(members);
        when(redisService.zscore("blocklist", member)).thenReturn((double) futureTime);
        
        // When
        boolean result = blocklistService.isBlocked(clientId);
        
        // Then
        assertThat(result).isTrue();
    }
    
    @Test
    void testIsBlocked_ClientNotBlocked() {
        // Given
        String clientId = "normalUser";
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(Collections.emptySet());
        
        // When
        boolean result = blocklistService.isBlocked(clientId);
        
        // Then
        assertThat(result).isFalse();
    }
    
    @Test
    void testIsBlocked_ExpiredEntry() {
        // Given
        String clientId = "expiredUser";
        long pastTime = Instant.now().minusSeconds(3600).getEpochSecond();
        String member = clientId + ":old_violation:80";
        
        Set<String> members = new HashSet<>();
        members.add(member);
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(members);
        when(redisService.zscore("blocklist", member)).thenReturn((double) pastTime);
        when(redisService.zrem(anyString(), anyString())).thenReturn(true);
        
        // When
        boolean result = blocklistService.isBlocked(clientId);
        
        // Then
        assertThat(result).isFalse();
        verify(redisService).zrem("blocklist", member);
    }
    
    @Test
    void testUnblock_Success() {
        // Given
        String clientId = "user123";
        String member = clientId + ":reason:80";
        
        Set<String> members = new HashSet<>();
        members.add(member);
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(members);
        when(redisService.zrem(anyString(), anyString())).thenReturn(true);
        
        // When
        boolean result = blocklistService.unblock(clientId);
        
        // Then
        assertThat(result).isTrue();
        verify(redisService).zrem("blocklist", member);
    }
    
    @Test
    void testGetEntry_ClientBlocked() {
        // Given
        String clientId = "user123";
        long futureTime = Instant.now().plusSeconds(3600).getEpochSecond();
        String member = clientId + ":high_threat:90";
        
        Set<String> members = new HashSet<>();
        members.add(member);
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(members);
        when(redisService.zscore("blocklist", member)).thenReturn((double) futureTime);
        
        // When
        BlocklistEntry entry = blocklistService.getEntry(clientId);
        
        // Then
        assertThat(entry).isNotNull();
        assertThat(entry.getClientId()).isEqualTo(clientId);
        assertThat(entry.getThreatScore()).isEqualTo(90);
        assertThat(entry.getReason()).isEqualTo("high_threat");
    }
    
    @Test
    void testGetEntry_ClientNotBlocked() {
        // Given
        String clientId = "user123";
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(Collections.emptySet());
        
        // When
        BlocklistEntry entry = blocklistService.getEntry(clientId);
        
        // Then
        assertThat(entry).isNull();
    }
    
    @Test
    void testCleanupExpiredEntries() {
        // Given
        when(redisService.zremRangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenReturn(5L);
        
        // When
        long removed = blocklistService.cleanupExpiredEntries();
        
        // Then
        assertThat(removed).isEqualTo(5L);
        verify(redisService).zremRangeByScore(eq("blocklist"), eq(0.0), anyDouble());
    }
    
    @Test
    void testBlockWithTtl_NullClientId() {
        // When
        boolean result = blocklistService.blockWithTtl(null, 3600, "reason");
        
        // Then
        assertThat(result).isFalse();
        verify(redisService, never()).zadd(anyString(), anyDouble(), anyString());
    }
    
    @Test
    void testBlockWithTtl_InvalidTtl() {
        // When
        boolean result = blocklistService.blockWithTtl("user123", -100, "reason");
        
        // Then
        assertThat(result).isFalse();
        verify(redisService, never()).zadd(anyString(), anyDouble(), anyString());
    }
    
    @Test
    void testIsBlocked_RedisFailure() {
        // Given
        String clientId = "user123";
        
        when(redisService.zrangeByScore(anyString(), anyDouble(), anyDouble()))
            .thenThrow(new RuntimeException("Redis connection failed"));
        
        // When
        boolean result = blocklistService.isBlocked(clientId);
        
        // Then - should fail open (return false)
        assertThat(result).isFalse();
    }
}
