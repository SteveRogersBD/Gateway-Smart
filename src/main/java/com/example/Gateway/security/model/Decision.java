package com.example.Gateway.security.model;

import java.util.HashMap;
import java.util.Map;

/**
 * Decision made by the decision engine about how to handle a request.
 * Includes the decision type, reason, and any headers to add to the response.
 */
public class Decision {
    private final DecisionType type;
    private final String reason;
    private final Map<String, String> headers;

    public Decision(DecisionType type, String reason, Map<String, String> headers) {
        this.type = type;
        this.reason = reason;
        this.headers = headers != null ? new HashMap<>(headers) : new HashMap<>();
    }

    public Decision(DecisionType type, String reason) {
        this(type, reason, new HashMap<>());
    }

    public DecisionType getType() {
        return type;
    }

    public String getReason() {
        return reason;
    }

    public Map<String, String> getHeaders() {
        return headers;
    }
}
