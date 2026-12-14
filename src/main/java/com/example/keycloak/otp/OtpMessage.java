package com.example.keycloak.otp;

import java.util.Objects;

public record OtpMessage(String userId, String username, String phoneNumber, String otp) {
    public OtpMessage {
        Objects.requireNonNull(userId, "userId");
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(phoneNumber, "phoneNumber");
        Objects.requireNonNull(otp, "otp");
    }

    public String toJson(String provider) {
        return "{\"provider\":\"" + escapeJson(provider)
                + "\",\"userId\":\"" + escapeJson(userId)
                + "\",\"username\":\"" + escapeJson(username)
                + "\",\"phoneNumber\":\"" + escapeJson(phoneNumber)
                + "\",\"otp\":\"" + escapeJson(otp) + "\"}";
    }

    private static String escapeJson(String value) {
        StringBuilder escaped = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            switch (character) {
                case '"' -> escaped.append("\\\"");
                case '\\' -> escaped.append("\\\\");
                case '\b' -> escaped.append("\\b");
                case '\f' -> escaped.append("\\f");
                case '\n' -> escaped.append("\\n");
                case '\r' -> escaped.append("\\r");
                case '\t' -> escaped.append("\\t");
                default -> {
                    if (character < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) character));
                    } else {
                        escaped.append(character);
                    }
                }
            }
        }
        return escaped.toString();
    }
}
