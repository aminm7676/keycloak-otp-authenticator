# Keycloak OTP/TOTP Authenticator

Java 21, Keycloak 26.8.0, RabbitMQ and Kafka are supported. Build with Maven and
copy one of these JARs to Keycloak's `providers` directory:

- `target/keycloak-otp-authenticator-1.0.0.jar`
- `target/keycloak-Totp-authenticator-1.0.0.jar`

Then run `kc.sh build` or `kc.bat build`. The existing Keycloak provider IDs are
kept for flow compatibility, while the Admin Console display names show that both
RabbitMQ and Kafka are supported.

## Select the message provider

Set `OTP_PROVIDER` to `rabbitmq` or `kafka`. The default is `rabbitmq`.

Docker Compose example:

```yaml
services:
  keycloak:
    environment:
      OTP_PROVIDER: ${OTP_PROVIDER:-rabbitmq}

      RABBITMQ_HOST: ${RABBITMQ_HOST:-rabbitmq}
      RABBITMQ_PORT: ${RABBITMQ_PORT:-5672}
      RABBITMQ_USERNAME: ${RABBITMQ_USERNAME:-guest}
      RABBITMQ_PASSWORD: ${RABBITMQ_PASSWORD:-guest}
      RABBITMQ_VHOST: ${RABBITMQ_VHOST:-/}
      RABBITMQ_QUEUE: ${RABBITMQ_QUEUE:-keycloak.otp}

      KAFKA_BOOTSTRAP_SERVERS: ${KAFKA_BOOTSTRAP_SERVERS:-kafka:9092}
      KAFKA_TOPIC: ${KAFKA_TOPIC:-keycloak.otp}
      KAFKA_CLIENT_ID: ${KAFKA_CLIENT_ID:-keycloak-otp-publisher}
      KAFKA_SECURITY_PROTOCOL: ${KAFKA_SECURITY_PROTOCOL:-PLAINTEXT}
      KAFKA_PUBLISH_TIMEOUT_MS: ${KAFKA_PUBLISH_TIMEOUT_MS:-10000}
```

For SASL, also set `KAFKA_SASL_MECHANISM` and `KAFKA_SASL_JAAS_CONFIG`. A Kafka
send is successful only after broker acknowledgement (`acks=all` with idempotence);
otherwise authentication fails closed.

Published JSON contains `provider`, `userId`, `username`, `phoneNumber`, and `otp`.
The RabbitMQ queue is durable. Copy `.env.example` and replace all production
credentials and `TOTP_SERVER_SECRET` before deployment.
