package com.example.keycloak.otp;

public interface OtpPublisher extends AutoCloseable {
    void publish(OtpMessage message) throws Exception;

    @Override
    default void close() {
    }
}
