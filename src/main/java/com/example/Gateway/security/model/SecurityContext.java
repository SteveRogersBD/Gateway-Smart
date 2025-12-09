package com.example.Gateway.security.model;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.util.HashMap;
import java.util.Map;

/**
 * Security context containing request information and attributes for threat detection.
 * This context is passed to detectors for analysis.
 */
public class SecurityContext {
    private final String clientId;
    private final HttpServletRequest request;
    private final HttpServletResponse response;
    private final Map<String, Object> attributes;

    public SecurityContext(String clientId, HttpServletRequest request, HttpServletResponse response) {
        this.clientId = clientId;
        this.request = request;
        this.response = response;
        this.attributes = new HashMap<>();
    }

    public SecurityContext(String clientId, HttpServletRequest request, HttpServletResponse response, Map<String, Object> attributes) {
        this.clientId = clientId;
        this.request = request;
        this.response = response;
        this.attributes = attributes != null ? new HashMap<>(attributes) : new HashMap<>();
    }

    public String getClientId() {
        return clientId;
    }

    public HttpServletRequest getRequest() {
        return request;
    }

    public HttpServletResponse getResponse() {
        return response;
    }

    public Map<String, Object> getAttributes() {
        return attributes;
    }

    public void setAttribute(String key, Object value) {
        attributes.put(key, value);
    }

    public Object getAttribute(String key) {
        return attributes.get(key);
    }
}
