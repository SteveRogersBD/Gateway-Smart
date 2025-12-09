package com.example.Gateway.security.service;

import io.lettuce.core.RedisConnectionException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Redis service implementation with fail-open behavior.
 * All Redis operations are wrapped with error handling that logs failures
 * and returns default values to prevent the security layer from blocking requests.
 */
@Slf4j
@Service
public class RedisServiceImpl implements RedisService {
    
    private final RedisTemplate<String, Object> redisTemplate;
    private final MetricsService metricsService;
    private final SecurityLogger securityLogger;
    
    public RedisServiceImpl(RedisTemplate<String, Object> redisTemplate,
                           MetricsService metricsService,
                           SecurityLogger securityLogger) {
        this.redisTemplate = redisTemplate;
        this.metricsService = metricsService;
        this.securityLogger = securityLogger;
    }
    
    @Override
    public long increment(String key, long delta) {
        return metricsService.recordRedisOperationWithTimer("increment", () -> {
            try {
                Long result = redisTemplate.opsForValue().increment(key, delta);
                return result != null ? result : 0L;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                metricsService.recordRedisError();
                securityLogger.logRedisError("increment", key, null, e);
                return 0L;
            } catch (Exception e) {
                metricsService.recordRedisError();
                securityLogger.logRedisError("increment", key, null, e);
                return 0L;
            }
        });
    }
    
    @Override
    public long get(String key) {
        try {
            Object value = redisTemplate.opsForValue().get(key);
            if (value == null) {
                return 0L;
            }
            if (value instanceof Number) {
                return ((Number) value).longValue();
            }
            // Try to parse as string
            try {
                return Long.parseLong(value.toString());
            } catch (NumberFormatException e) {
                log.warn("Redis value for key {} is not a number: {}. Returning 0.", key, value);
                return 0L;
            }
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during get operation. Key: {}. Failing open - returning 0.", 
                    key, e);
            return 0L;
        } catch (Exception e) {
            log.error("Unexpected error during Redis get operation. Key: {}. Failing open - returning 0.", 
                    key, e);
            return 0L;
        }
    }
    
    @Override
    public boolean expire(String key, int seconds) {
        try {
            Boolean result = redisTemplate.expire(key, seconds, TimeUnit.SECONDS);
            return result != null && result;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during expire operation. Key: {}, TTL: {}s. Failing open - returning false.", 
                    key, seconds, e);
            return false;
        } catch (Exception e) {
            log.error("Unexpected error during Redis expire operation. Key: {}, TTL: {}s. Failing open - returning false.", 
                    key, seconds, e);
            return false;
        }
    }
    
    @Override
    public boolean hset(String key, String field, String value) {
        try {
            redisTemplate.opsForHash().put(key, field, value);
            return true;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during hset operation. Key: {}, Field: {}. Failing open - returning false.", 
                    key, field, e);
            return false;
        } catch (Exception e) {
            log.error("Unexpected error during Redis hset operation. Key: {}, Field: {}. Failing open - returning false.", 
                    key, field, e);
            return false;
        }
    }
    
    @Override
    public String hget(String key, String field) {
        try {
            Object value = redisTemplate.opsForHash().get(key, field);
            return value != null ? value.toString() : null;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during hget operation. Key: {}, Field: {}. Failing open - returning null.", 
                    key, field, e);
            return null;
        } catch (Exception e) {
            log.error("Unexpected error during Redis hget operation. Key: {}, Field: {}. Failing open - returning null.", 
                    key, field, e);
            return null;
        }
    }
    
    @Override
    public Map<String, String> hgetAll(String key) {
        try {
            Map<Object, Object> entries = redisTemplate.opsForHash().entries(key);
            if (entries == null || entries.isEmpty()) {
                return Collections.emptyMap();
            }
            // Convert to String map
            Map<String, String> result = new java.util.HashMap<>();
            entries.forEach((k, v) -> result.put(k.toString(), v != null ? v.toString() : null));
            return result;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during hgetAll operation. Key: {}. Failing open - returning empty map.", 
                    key, e);
            return Collections.emptyMap();
        } catch (Exception e) {
            log.error("Unexpected error during Redis hgetAll operation. Key: {}. Failing open - returning empty map.", 
                    key, e);
            return Collections.emptyMap();
        }
    }
    
    @Override
    public boolean zadd(String key, double score, String member) {
        try {
            Boolean result = redisTemplate.opsForZSet().add(key, member, score);
            return result != null && result;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during zadd operation. Key: {}, Member: {}, Score: {}. Failing open - returning false.", 
                    key, member, score, e);
            return false;
        } catch (Exception e) {
            log.error("Unexpected error during Redis zadd operation. Key: {}, Member: {}, Score: {}. Failing open - returning false.", 
                    key, member, score, e);
            return false;
        }
    }
    
    @Override
    public Set<String> zrangeByScore(String key, double min, double max) {
        try {
            Set<Object> members = redisTemplate.opsForZSet().rangeByScore(key, min, max);
            if (members == null || members.isEmpty()) {
                return Collections.emptySet();
            }
            // Convert to String set
            Set<String> result = new java.util.HashSet<>();
            members.forEach(m -> result.add(m.toString()));
            return result;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during zrangeByScore operation. Key: {}, Min: {}, Max: {}. Failing open - returning empty set.", 
                    key, min, max, e);
            return Collections.emptySet();
        } catch (Exception e) {
            log.error("Unexpected error during Redis zrangeByScore operation. Key: {}, Min: {}, Max: {}. Failing open - returning empty set.", 
                    key, min, max, e);
            return Collections.emptySet();
        }
    }
    
    @Override
    public long zremRangeByScore(String key, double min, double max) {
        try {
            Long result = redisTemplate.opsForZSet().removeRangeByScore(key, min, max);
            return result != null ? result : 0L;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during zremRangeByScore operation. Key: {}, Min: {}, Max: {}. Failing open - returning 0.", 
                    key, min, max, e);
            return 0L;
        } catch (Exception e) {
            log.error("Unexpected error during Redis zremRangeByScore operation. Key: {}, Min: {}, Max: {}. Failing open - returning 0.", 
                    key, min, max, e);
            return 0L;
        }
    }
    
    @Override
    public boolean zrem(String key, String member) {
        try {
            Long result = redisTemplate.opsForZSet().remove(key, member);
            return result != null && result > 0;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during zrem operation. Key: {}, Member: {}. Failing open - returning false.", 
                    key, member, e);
            return false;
        } catch (Exception e) {
            log.error("Unexpected error during Redis zrem operation. Key: {}, Member: {}. Failing open - returning false.", 
                    key, member, e);
            return false;
        }
    }
    
    @Override
    public Double zscore(String key, String member) {
        try {
            return redisTemplate.opsForZSet().score(key, member);
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during zscore operation. Key: {}, Member: {}. Failing open - returning null.", 
                    key, member, e);
            return null;
        } catch (Exception e) {
            log.error("Unexpected error during Redis zscore operation. Key: {}, Member: {}. Failing open - returning null.", 
                    key, member, e);
            return null;
        }
    }
    
    @Override
    public long pfadd(String key, String... elements) {
        try {
            Long result = redisTemplate.opsForHyperLogLog().add(key, (Object[]) elements);
            return result != null ? result : 0L;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during pfadd operation. Key: {}, Elements count: {}. Failing open - returning 0.", 
                    key, elements.length, e);
            return 0L;
        } catch (Exception e) {
            log.error("Unexpected error during Redis pfadd operation. Key: {}, Elements count: {}. Failing open - returning 0.", 
                    key, elements.length, e);
            return 0L;
        }
    }
    
    @Override
    public long pfcount(String key) {
        try {
            Long result = redisTemplate.opsForHyperLogLog().size(key);
            return result != null ? result : 0L;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during pfcount operation. Key: {}. Failing open - returning 0.", 
                    key, e);
            return 0L;
        } catch (Exception e) {
            log.error("Unexpected error during Redis pfcount operation. Key: {}. Failing open - returning 0.", 
                    key, e);
            return 0L;
        }
    }
    
    @Override
    public boolean delete(String key) {
        try {
            Boolean result = redisTemplate.delete(key);
            return result != null && result;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during delete operation. Key: {}. Failing open - returning false.", 
                    key, e);
            return false;
        } catch (Exception e) {
            log.error("Unexpected error during Redis delete operation. Key: {}. Failing open - returning false.", 
                    key, e);
            return false;
        }
    }
    
    @Override
    public boolean exists(String key) {
        try {
            Boolean result = redisTemplate.hasKey(key);
            return result != null && result;
        } catch (RedisConnectionException | RedisConnectionFailureException e) {
            log.error("Redis connection failed during exists operation. Key: {}. Failing open - returning false.", 
                    key, e);
            return false;
        } catch (Exception e) {
            log.error("Unexpected error during Redis exists operation. Key: {}. Failing open - returning false.", 
                    key, e);
            return false;
        }
    }
}
