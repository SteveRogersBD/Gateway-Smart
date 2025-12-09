package com.example.Gateway.configuration;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import java.util.List;

@Data
@Configuration
@ConfigurationProperties(prefix = "security.gateway")
public class SecurityGatewayProperties {
    
    private boolean enabled = true;
    private boolean failOpen = true;
    
    private Scoring scoring = new Scoring();
    private Weights weights = new Weights();
    private RateLimit rateLimit = new RateLimit();
    private Honeypot honeypot = new Honeypot();
    private Scan scan = new Scan();
    private FailedLogin failedLogin = new FailedLogin();
    private Spam spam = new Spam();
    private ErrorRate errorRate = new ErrorRate();
    private Anomaly anomaly = new Anomaly();
    private Blocklist blocklist = new Blocklist();
    
    @Data
    public static class Scoring {
        private int blockThreshold = 80;
        private int warnThreshold = 50;
        private double decayLambda = 0.0001;
        private int ttlSeconds = 3600;
    }
    
    @Data
    public static class Weights {
        private double honeypot = 1.0;
        private double failedLogin = 0.8;
        private double endpointScan = 0.7;
        private double rateLimit = 0.6;
        private double spam = 0.6;
        private double errorRate = 0.5;
        private double anomaly = 0.7;
    }
    
    @Data
    public static class RateLimit {
        private boolean enabled = true;
        private int globalLimit = 100;
        private int globalWindowSeconds = 60;
        private int readLimit = 200;
        private int writeLimit = 50;
        private int authLimit = 10;
    }
    
    @Data
    public static class Honeypot {
        private boolean enabled = true;
        private List<String> paths = List.of("/admin", "/wp-admin", "/.env", "/config", "/backup");
    }
    
    @Data
    public static class Scan {
        private boolean enabled = true;
        private int threshold = 20;
        private int windowSeconds = 300;
    }
    
    @Data
    public static class FailedLogin {
        private boolean enabled = true;
        private int threshold = 5;
        private int windowSeconds = 300;
    }
    
    @Data
    public static class Spam {
        private boolean enabled = true;
        private int postThreshold = 30;
        private int deleteThreshold = 20;
        private int windowSeconds = 60;
    }
    
    @Data
    public static class ErrorRate {
        private boolean enabled = true;
        private double thresholdPercent = 50.0;
        private int windowSeconds = 300;
        // Different thresholds for different error code ranges
        private double threshold400_403Percent = 40.0;  // Client errors (bad request, unauthorized, forbidden)
        private double threshold404Percent = 60.0;       // Not found errors (more tolerable)
        private double threshold429Percent = 30.0;       // Rate limit errors (more serious)
        private double threshold500_503Percent = 20.0;   // Server errors (most serious)
    }
    
    @Data
    public static class Anomaly {
        private boolean enabled = true;
        private double zScoreThreshold = 3.0;
        private int baselineWindowDays = 7;
    }
    
    @Data
    public static class Blocklist {
        private int ttlHigh = 86400;      // 24 hours
        private int ttlMedium = 14400;    // 4 hours
        private int ttlLow = 3600;        // 1 hour
        private int ttlMinimal = 900;     // 15 minutes
    }
    
    @Data
    public static class ApiKey {
        private boolean enabled = true;
        private List<String> validKeys = List.of();  // List of valid API keys
    }
    
    @Data
    public static class Jwt {
        private String issuer = "security-gateway";
        private boolean validateIssuer = false;
    }
    
    private ApiKey apiKey = new ApiKey();
    private Jwt jwt = new Jwt();
}
