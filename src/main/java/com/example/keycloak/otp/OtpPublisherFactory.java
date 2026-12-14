package com.example.keycloak.otp;

import java.util.Locale;


public final class OtpPublisherFactory {

    private static final String PROVIDER_ENVIRONMENT_VARIABLE = "OTP_BROKER";

    private OtpPublisherFactory() {
    }

    public static OtpPublisher create() {

        String configuredProvider = System.getenv(PROVIDER_ENVIRONMENT_VARIABLE);

        String provider = configuredProvider == null || configuredProvider.isBlank()
                ? "rabbitmq"
                : configuredProvider.trim().toLowerCase(Locale.ROOT);

        System.out.println("[OTP-PUBLISHER] Selected provider: " + provider);

        return switch (provider) {
            case "rabbitmq" -> new RabbitMqOtpPublisher();
            case "kafka" -> new KafkaOtpPublisher();
            default -> throw new IllegalArgumentException(
                    PROVIDER_ENVIRONMENT_VARIABLE + " must be either 'rabbitmq' or 'kafka'");
        };
    }
}
