package com.example.Gateway.analytics.config;

import com.example.Gateway.security.service.RedisService;
import io.lettuce.core.RedisConnectionException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.StringRedisSerializer;

import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Redis configuration for Analytics Consumer application.
 * 
 * Provides Redis connectivity for baseline updates.
 * 
 * Requirements: 5.1
 */
@Configuration
@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
    name = "analytics.consumer.enabled",
    havingValue = "true",
    matchIfMissing = false
)
public class RedisAnalyticsConfig {

    @Bean
    public RedisConnectionFactory redisConnectionFactory() {
        return new LettuceConnectionFactory();
    }

    @Bean
    public RedisTemplate<String, String> redisTemplate(RedisConnectionFactory connectionFactory) {
        RedisTemplate<String, String> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);
        template.setKeySerializer(new StringRedisSerializer());
        template.setValueSerializer(new StringRedisSerializer());
        template.setHashKeySerializer(new StringRedisSerializer());
        template.setHashValueSerializer(new StringRedisSerializer());
        template.afterPropertiesSet();
        return template;
    }

    @Bean
    public RedisService redisService(RedisTemplate<String, String> redisTemplate) {
        return new SimpleRedisService(redisTemplate);
    }

    /**
     * Simplified Redis service implementation for analytics application.
     * Only implements the methods needed for baseline updates.
     */
    @Slf4j
    static class SimpleRedisService implements RedisService {
        private final RedisTemplate<String, String> redisTemplate;

        SimpleRedisService(RedisTemplate<String, String> redisTemplate) {
            this.redisTemplate = redisTemplate;
        }

        @Override
        public long increment(String key, long delta) {
            try {
                Long result = redisTemplate.opsForValue().increment(key, delta);
                return result != null ? result : 0L;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during increment. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            } catch (Exception e) {
                log.error("Unexpected error during Redis increment. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            }
        }

        @Override
        public long get(String key) {
            try {
                String value = redisTemplate.opsForValue().get(key);
                if (value == null) {
                    return 0L;
                }
                return Long.parseLong(value);
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during get. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            } catch (Exception e) {
                log.error("Unexpected error during Redis get. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            }
        }

        @Override
        public boolean expire(String key, int seconds) {
            try {
                Boolean result = redisTemplate.expire(key, seconds, TimeUnit.SECONDS);
                return result != null && result;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during expire. Key: {}. Failing open - returning false.", key, e);
                return false;
            } catch (Exception e) {
                log.error("Unexpected error during Redis expire. Key: {}. Failing open - returning false.", key, e);
                return false;
            }
        }

        @Override
        public boolean hset(String key, String field, String value) {
            try {
                redisTemplate.opsForHash().put(key, field, value);
                return true;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during hset. Key: {}, Field: {}. Failing open - returning false.", key, field, e);
                return false;
            } catch (Exception e) {
                log.error("Unexpected error during Redis hset. Key: {}, Field: {}. Failing open - returning false.", key, field, e);
                return false;
            }
        }

        @Override
        public String hget(String key, String field) {
            try {
                Object value = redisTemplate.opsForHash().get(key, field);
                return value != null ? value.toString() : null;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during hget. Key: {}, Field: {}. Failing open - returning null.", key, field, e);
                return null;
            } catch (Exception e) {
                log.error("Unexpected error during Redis hget. Key: {}, Field: {}. Failing open - returning null.", key, field, e);
                return null;
            }
        }

        @Override
        public Map<String, String> hgetAll(String key) {
            try {
                Map<Object, Object> entries = redisTemplate.opsForHash().entries(key);
                Map<String, String> result = new java.util.HashMap<>();
                entries.forEach((k, v) -> result.put(k.toString(), v.toString()));
                return result;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during hgetAll. Key: {}. Failing open - returning empty map.", key, e);
                return Collections.emptyMap();
            } catch (Exception e) {
                log.error("Unexpected error during Redis hgetAll. Key: {}. Failing open - returning empty map.", key, e);
                return Collections.emptyMap();
            }
        }

        @Override
        public boolean zadd(String key, double score, String member) {
            try {
                Boolean result = redisTemplate.opsForZSet().add(key, member, score);
                return result != null && result;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during zadd. Key: {}. Failing open - returning false.", key, e);
                return false;
            } catch (Exception e) {
                log.error("Unexpected error during Redis zadd. Key: {}. Failing open - returning false.", key, e);
                return false;
            }
        }

        @Override
        public Set<String> zrangeByScore(String key, double min, double max) {
            try {
                return redisTemplate.opsForZSet().rangeByScore(key, min, max);
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during zrangeByScore. Key: {}. Failing open - returning empty set.", key, e);
                return Collections.emptySet();
            } catch (Exception e) {
                log.error("Unexpected error during Redis zrangeByScore. Key: {}. Failing open - returning empty set.", key, e);
                return Collections.emptySet();
            }
        }

        @Override
        public long zremRangeByScore(String key, double min, double max) {
            try {
                Long result = redisTemplate.opsForZSet().removeRangeByScore(key, min, max);
                return result != null ? result : 0L;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during zremRangeByScore. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            } catch (Exception e) {
                log.error("Unexpected error during Redis zremRangeByScore. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            }
        }

        @Override
        public boolean zrem(String key, String member) {
            try {
                Long result = redisTemplate.opsForZSet().remove(key, member);
                return result != null && result > 0;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during zrem. Key: {}. Failing open - returning false.", key, e);
                return false;
            } catch (Exception e) {
                log.error("Unexpected error during Redis zrem. Key: {}. Failing open - returning false.", key, e);
                return false;
            }
        }

        @Override
        public Double zscore(String key, String member) {
            try {
                return redisTemplate.opsForZSet().score(key, member);
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during zscore. Key: {}. Failing open - returning null.", key, e);
                return null;
            } catch (Exception e) {
                log.error("Unexpected error during Redis zscore. Key: {}. Failing open - returning null.", key, e);
                return null;
            }
        }

        @Override
        public long pfadd(String key, String... elements) {
            try {
                Long result = redisTemplate.opsForHyperLogLog().add(key, elements);
                return result != null ? result : 0L;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during pfadd. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            } catch (Exception e) {
                log.error("Unexpected error during Redis pfadd. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            }
        }

        @Override
        public long pfcount(String key) {
            try {
                Long result = redisTemplate.opsForHyperLogLog().size(key);
                return result != null ? result : 0L;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during pfcount. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            } catch (Exception e) {
                log.error("Unexpected error during Redis pfcount. Key: {}. Failing open - returning 0.", key, e);
                return 0L;
            }
        }

        @Override
        public boolean delete(String key) {
            try {
                Boolean result = redisTemplate.delete(key);
                return result != null && result;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during delete. Key: {}. Failing open - returning false.", key, e);
                return false;
            } catch (Exception e) {
                log.error("Unexpected error during Redis delete. Key: {}. Failing open - returning false.", key, e);
                return false;
            }
        }

        @Override
        public boolean exists(String key) {
            try {
                Boolean result = redisTemplate.hasKey(key);
                return result != null && result;
            } catch (RedisConnectionException | RedisConnectionFailureException e) {
                log.error("Redis connection failed during exists. Key: {}. Failing open - returning false.", key, e);
                return false;
            } catch (Exception e) {
                log.error("Unexpected error during Redis exists. Key: {}. Failing open - returning false.", key, e);
                return false;
            }
        }
    }
}
