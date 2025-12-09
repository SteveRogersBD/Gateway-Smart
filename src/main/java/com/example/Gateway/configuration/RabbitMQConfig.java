package com.example.Gateway.configuration;

import org.springframework.amqp.core.*;
import org.springframework.amqp.rabbit.connection.ConnectionFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.amqp.support.converter.Jackson2JsonMessageConverter;
import org.springframework.amqp.support.converter.MessageConverter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class RabbitMQConfig {
    
    public static final String EXCHANGE_NAME = "security.events";
    public static final String QUEUE_NAME = "security.events.queue";
    public static final String ROUTING_KEY_BLOCK = "security.block";
    public static final String ROUTING_KEY_DETECTION = "security.detection";
    public static final String ROUTING_KEY_ANOMALY = "security.anomaly";
    
    @Bean
    public TopicExchange securityEventsExchange() {
        return new TopicExchange(EXCHANGE_NAME, true, false);
    }
    
    @Bean
    public Queue securityEventsQueue() {
        return QueueBuilder.durable(QUEUE_NAME)
                .build();
    }
    
    @Bean
    public Binding blockEventsBinding(Queue securityEventsQueue, TopicExchange securityEventsExchange) {
        return BindingBuilder.bind(securityEventsQueue)
                .to(securityEventsExchange)
                .with(ROUTING_KEY_BLOCK);
    }
    
    @Bean
    public Binding detectionEventsBinding(Queue securityEventsQueue, TopicExchange securityEventsExchange) {
        return BindingBuilder.bind(securityEventsQueue)
                .to(securityEventsExchange)
                .with(ROUTING_KEY_DETECTION);
    }
    
    @Bean
    public Binding anomalyEventsBinding(Queue securityEventsQueue, TopicExchange securityEventsExchange) {
        return BindingBuilder.bind(securityEventsQueue)
                .to(securityEventsExchange)
                .with(ROUTING_KEY_ANOMALY);
    }
    
    @Bean
    public MessageConverter jsonMessageConverter() {
        return new Jackson2JsonMessageConverter();
    }
    
    @Bean
    public RabbitTemplate rabbitTemplate(ConnectionFactory connectionFactory, MessageConverter messageConverter) {
        RabbitTemplate rabbitTemplate = new RabbitTemplate(connectionFactory);
        rabbitTemplate.setMessageConverter(messageConverter);
        rabbitTemplate.setMandatory(true);
        
        // Enable publisher confirms
        rabbitTemplate.setConfirmCallback((correlationData, ack, cause) -> {
            if (!ack) {
                // Log failed publish
                System.err.println("Failed to publish message: " + cause);
            }
        });
        
        // Handle returned messages (when mandatory=true and message can't be routed)
        rabbitTemplate.setReturnsCallback(returned -> {
            System.err.println("Message returned: " + returned.getMessage() + 
                             ", reply code: " + returned.getReplyCode() + 
                             ", reply text: " + returned.getReplyText());
        });
        
        return rabbitTemplate;
    }
}
