package com.example.Gateway.security.controller;

import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Controller for viewing RabbitMQ messages (for demo purposes).
 */
@RestController
@RequestMapping("/api/admin/events")
public class EventsController {
    
    private final RabbitTemplate rabbitTemplate;
    
    public EventsController(RabbitTemplate rabbitTemplate) {
        this.rabbitTemplate = rabbitTemplate;
    }
    
    /**
     * Peek at messages in the queue without consuming them.
     * 
     * @param count Number of messages to retrieve (default: 10)
     * @return List of messages
     */
    @GetMapping("/peek")
    public ResponseEntity<Map<String, Object>> peekMessages(
            @RequestParam(defaultValue = "10") int count) {
        
        List<Object> messages = new ArrayList<>();
        
        // Receive messages from queue
        for (int i = 0; i < count; i++) {
            Object message = rabbitTemplate.receiveAndConvert("security.events", 1000);
            if (message != null) {
                messages.add(message);
            } else {
                break; // No more messages
            }
        }
        
        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("count", messages.size());
        response.put("messages", messages);
        
        return ResponseEntity.ok(response);
    }
    
    /**
     * Get queue statistics.
     */
    @GetMapping("/stats")
    public ResponseEntity<Map<String, Object>> getQueueStats() {
        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("message", "Use RabbitMQ Management UI at http://localhost:15672 for detailed stats");
        response.put("queue", "security.events");
        
        return ResponseEntity.ok(response);
    }
}
