package com.example.keycloak.otp;

import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.CommonClientConfigs;
import org.apache.kafka.common.config.SaslConfigs;
import org.apache.kafka.common.header.internals.RecordHeader;
import org.apache.kafka.common.serialization.StringSerializer;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

public final class KafkaOtpPublisher implements OtpPublisher {
    private static final int DEFAULT_PUBLISH_TIMEOUT_MILLIS = 10_000;

    private final Settings settings;
    private final KafkaProducer<String, String> producer;

    public KafkaOtpPublisher() {


        this.settings = Settings.fromEnvironment();
        System.out.println("[OTP-KAFKA] Constructor started");
        System.out.println("[OTP-KAFKA] Bootstrap: " + settings.bootstrapServers());
        System.out.println("[OTP-KAFKA] Topic: " + settings.topic());

        Properties properties = new Properties();
        properties.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, settings.bootstrapServers());
        properties.put(ProducerConfig.CLIENT_ID_CONFIG, settings.clientId());
        properties.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class);
        properties.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class);
        properties.put(ProducerConfig.ACKS_CONFIG, "all");
        properties.put(ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG, true);
        properties.put(ProducerConfig.MAX_IN_FLIGHT_REQUESTS_PER_CONNECTION, 5);
        properties.put(ProducerConfig.LINGER_MS_CONFIG, 0);
        properties.put(ProducerConfig.REQUEST_TIMEOUT_MS_CONFIG, settings.publishTimeoutMillis());
        properties.put(ProducerConfig.DELIVERY_TIMEOUT_MS_CONFIG, settings.publishTimeoutMillis());
        properties.put(ProducerConfig.MAX_BLOCK_MS_CONFIG, settings.publishTimeoutMillis());
        properties.put(CommonClientConfigs.SECURITY_PROTOCOL_CONFIG, settings.securityProtocol());

        putIfPresent(properties, SaslConfigs.SASL_MECHANISM, settings.saslMechanism());
        putIfPresent(properties, SaslConfigs.SASL_JAAS_CONFIG, settings.saslJaasConfig());

        this.producer = new KafkaProducer<>(properties);
    }

    @Override
    public void publish(OtpMessage message) throws Exception {

        System.out.println("[OTP-KAFKA] Publishing OTP message...");
        System.out.println("[OTP-KAFKA] Bootstrap: " + settings.bootstrapServers());
        System.out.println("[OTP-KAFKA] Topic: " + settings.topic());

        try {
            ProducerRecord<String, String> record = new ProducerRecord<>(
                    settings.topic(),
                    null,
                    message.userId(),
                    message.toJson("kafka"),
                    java.util.List.of(
                            new RecordHeader(
                                    "content-type",
                                    "application/json".getBytes(StandardCharsets.UTF_8)),
                            new RecordHeader(
                                    "otp-provider",
                                    "kafka".getBytes(StandardCharsets.UTF_8))
                    )
            );

            producer.send(record)
                    .get(settings.publishTimeoutMillis(), TimeUnit.MILLISECONDS);

            System.out.println("[OTP-KAFKA] Message published successfully.");

        } catch (Exception exception) {

            System.err.println("[OTP-KAFKA] Failed to publish message:");
            exception.printStackTrace();

            throw exception;
        }
    }

    @Override
    public void close() {
        producer.close(Duration.ofMillis(settings.publishTimeoutMillis()));
    }

    private static void putIfPresent(Properties properties, String name, String value) {
        if (value != null && !value.isBlank()) {
            properties.put(name, value);
        }
    }

    private record Settings(
            String bootstrapServers,
            String topic,
            String clientId,
            String securityProtocol,
            String saslMechanism,
            String saslJaasConfig,
            int publishTimeoutMillis) {

        private static Settings fromEnvironment() {
            return new Settings(
                    requiredEnvironment("KAFKA_BOOTSTRAP_SERVERS"),
                    environment("KAFKA_TOPIC", "keycloak.otp"),
                    environment("KAFKA_CLIENT_ID", "keycloak-otp-publisher"),
                    environment("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT"),
                    optionalEnvironment("KAFKA_SASL_MECHANISM"),
                    optionalEnvironment("KAFKA_SASL_JAAS_CONFIG"),
                    positiveInteger("KAFKA_PUBLISH_TIMEOUT_MS", DEFAULT_PUBLISH_TIMEOUT_MILLIS));
        }

        private static String requiredEnvironment(String name) {
            String value = System.getenv(name);
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException(name + " must be set when OTP_PROVIDER=kafka");
            }
            return value.trim();
        }

        private static String environment(String name, String defaultValue) {
            String value = System.getenv(name);
            return value == null || value.isBlank() ? defaultValue : value.trim();
        }

        private static String optionalEnvironment(String name) {
            String value = System.getenv(name);
            return value == null || value.isBlank() ? null : value.trim();
        }

        private static int positiveInteger(String name, int defaultValue) {
            String value = System.getenv(name);
            if (value == null || value.isBlank()) {
                return defaultValue;
            }
            try {
                int parsed = Integer.parseInt(value.trim());
                if (parsed <= 0) {
                    throw new IllegalArgumentException(name + " must be a positive integer");
                }
                return parsed;
            } catch (NumberFormatException exception) {
                throw new IllegalArgumentException(name + " must be a positive integer", exception);
            }
        }
    }
}
