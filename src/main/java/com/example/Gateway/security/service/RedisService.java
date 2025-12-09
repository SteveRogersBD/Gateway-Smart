package com.example.Gateway.security.service;

import java.util.Map;
import java.util.Set;

/**
 * Abstraction layer for Redis operations with fail-open behavior.
 * All methods handle Redis connection failures gracefully by returning default values.
 */
public interface RedisService {
    
    // Counter operations
    
    /**
     * Increment a counter by the specified delta.
     * @param key Redis key
     * @param delta Amount to increment
     * @return New value after increment, or 0 if operation fails
     */
    long increment(String key, long delta);
    
    /**
     * Get the current value of a counter.
     * @param key Redis key
     * @return Current value, or 0 if key doesn't exist or operation fails
     */
    long get(String key);
    
    /**
     * Set expiration time for a key.
     * @param key Redis key
     * @param seconds TTL in seconds
     * @return true if expiration was set, false if operation fails
     */
    boolean expire(String key, int seconds);
    
    // Hash operations
    
    /**
     * Set a field in a hash.
     * @param key Redis key
     * @param field Hash field name
     * @param value Field value
     * @return true if operation succeeded, false if it fails
     */
    boolean hset(String key, String field, String value);
    
    /**
     * Get a field from a hash.
     * @param key Redis key
     * @param field Hash field name
     * @return Field value, or null if field doesn't exist or operation fails
     */
    String hget(String key, String field);
    
    /**
     * Get all fields and values from a hash.
     * @param key Redis key
     * @return Map of field-value pairs, or empty map if key doesn't exist or operation fails
     */
    Map<String, String> hgetAll(String key);
    
    // Sorted set operations
    
    /**
     * Add a member to a sorted set with a score.
     * @param key Redis key
     * @param score Member score
     * @param member Member value
     * @return true if member was added, false if operation fails
     */
    boolean zadd(String key, double score, String member);
    
    /**
     * Get members from a sorted set within a score range.
     * @param key Redis key
     * @param min Minimum score (inclusive)
     * @param max Maximum score (inclusive)
     * @return Set of members, or empty set if operation fails
     */
    Set<String> zrangeByScore(String key, double min, double max);
    
    /**
     * Remove members from a sorted set within a score range.
     * @param key Redis key
     * @param min Minimum score (inclusive)
     * @param max Maximum score (inclusive)
     * @return Number of members removed, or 0 if operation fails
     */
    long zremRangeByScore(String key, double min, double max);
    
    /**
     * Remove a specific member from a sorted set.
     * @param key Redis key
     * @param member Member to remove
     * @return true if member was removed, false if member didn't exist or operation fails
     */
    boolean zrem(String key, String member);
    
    /**
     * Get the score of a member in a sorted set.
     * @param key Redis key
     * @param member Member value
     * @return Score of the member, or null if member doesn't exist or operation fails
     */
    Double zscore(String key, String member);
    
    // HyperLogLog operations
    
    /**
     * Add elements to a HyperLogLog.
     * @param key Redis key
     * @param elements Elements to add
     * @return Number of elements added (approximate), or 0 if operation fails
     */
    long pfadd(String key, String... elements);
    
    /**
     * Get the approximate cardinality of a HyperLogLog.
     * @param key Redis key
     * @return Approximate count of unique elements, or 0 if operation fails
     */
    long pfcount(String key);
    
    // Utility operations
    
    /**
     * Delete a key.
     * @param key Redis key
     * @return true if key was deleted, false if key didn't exist or operation fails
     */
    boolean delete(String key);
    
    /**
     * Check if a key exists.
     * @param key Redis key
     * @return true if key exists, false if it doesn't or operation fails
     */
    boolean exists(String key);
}
