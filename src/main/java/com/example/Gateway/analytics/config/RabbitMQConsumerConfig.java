package com.example.Gateway.analytics.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.springframework.amqp.core.*;
import org.springframework.amqp.rabbit.config.SimpleRabbitListenerContainerFactory;
import org.springframework.amqp.rabbit.connection.ConnectionFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.amqp.support.converter.Jackson2JsonMessageConverter;
import org.springframework.amqp.support.converter.MessageConverter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * RabbitMQ configuration for Analytics Consumer.
 * 
 * Configures the queue, exchange, and bindings for consuming security events.
 * Uses JSON message converter for automatic serialization/deserialization.
 * 
 * Requirements: 15.1
 */
@Configuration
@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
    name = "analytics.consumer.enabled",
    havingValue = "true",
    matchIfMissing = false
)
public class RabbitMQConsumerConfig {

    public static final String EXCHANGE_NAME = "security.events";
    public static final String QUEUE_NAME = "security.events.queue";
    public static final String ROUTING_KEY_BLOCK = "security.block";
    public static final String ROUTING_KEY_DETECTION = "security.detection";
    public static final String ROUTING_KEY_ANOMALY = "security.anomaly";
    public static final String DEAD_LETTER_EXCHANGE = "security.events.dlx";
    public static final String DEAD_LETTER_QUEUE = "security.events.dlq";

    /**
     * Topic exchange for security events.
     * Allows routing based on event type.
     */
    @Bean
    public TopicExchange securityEventsExchange() {
        return new TopicExchange(EXCHANGE_NAME, true, false);
    }

    /**
     * Main queue for security events.
     * Durable to survive broker restarts.
     * Configured with dead letter exchange for failed messages.
     */
    @Bean
    public Queue securityEventsQueue() {
        return QueueBuilder.durable(QUEUE_NAME)
                .withArgument("x-dead-letter-exchange", DEAD_LETTER_EXCHANGE)
                .build();
    }

    /**
     * Dead letter exchange for failed messages.
     */
    @Bean
    public DirectExchange deadLetterExchange() {
        return new DirectExchange(DEAD_LETTER_EXCHANGE, true, false);
    }

    /**
     * Dead letter queue for messages that failed processing.
     */
    @Bean
    public Queue deadLetterQueue() {
        return QueueBuilder.durable(DEAD_LETTER_QUEUE).build();
    }

    /**
     * Bind main queue to exchange with all event type routing keys.
     */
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

    /**
     * Bind dead letter queue to dead letter exchange.
     */
    @Bean
    public Binding deadLetterBinding(Queue deadLetterQueue, DirectExchange deadLetterExchange) {
        return BindingBuilder.bind(deadLetterQueue)
                .to(deadLetterExchange)
                .with(DEAD_LETTER_QUEUE);
    }

    /**
     * ObjectMapper with Java 8 time support for JSON serialization.
     */
    @Bean
    public ObjectMapper objectMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModule(new JavaTimeModule());
        return mapper;
    }

    /**
     * JSON message converter for automatic serialization/deserialization.
     */
    @Bean
    public MessageConverter jsonMessageConverter(ObjectMapper objectMapper) {
        return new Jackson2JsonMessageConverter(objectMapper);
    }

    /**
     * RabbitMQ template with JSON converter.
     */
    @Bean
    public RabbitTemplate rabbitTemplate(ConnectionFactory connectionFactory, 
                                        MessageConverter jsonMessageConverter) {
        RabbitTemplate template = new RabbitTemplate(connectionFactory);
        template.setMessageConverter(jsonMessageConverter);
        return template;
    }

    /**
     * Listener container factory with JSON converter.
     * Configured for AUTO acknowledgment with retry support.
     */
    @Bean
    public SimpleRabbitListenerContainerFactory rabbitListenerContainerFactory(
            ConnectionFactory connectionFactory,
            MessageConverter jsonMessageConverter) {
        SimpleRabbitListenerContainerFactory factory = new SimpleRabbitListenerContainerFactory();
        factory.setConnectionFactory(connectionFactory);
        factory.setMessageConverter(jsonMessageConverter);
        factory.setAcknowledgeMode(AcknowledgeMode.AUTO);
        factory.setPrefetchCount(10); // Process up to 10 messages at a time
        return factory;
    }

    /**
     * Batch listener container factory for improved performance.
     * Processes multiple messages in a single transaction.
     * 
     * Requirements: 15.5
     */
    @Bean
    public SimpleRabbitListenerContainerFactory batchListenerContainerFactory(
            ConnectionFactory connectionFactory,
            MessageConverter jsonMessageConverter) {
        SimpleRabbitListenerContainerFactory factory = new SimpleRabbitListenerContainerFactory();
        factory.setConnectionFactory(connectionFactory);
        factory.setMessageConverter(jsonMessageConverter);
        factory.setAcknowledgeMode(AcknowledgeMode.AUTO);
        factory.setPrefetchCount(20); // Fetch more messages for batching
        factory.setBatchListener(true); // Enable batch processing
        factory.setConsumerBatchEnabled(true);
        factory.setBatchSize(20); // Process up to 20 messages per batch
        return factory;
    }
}
