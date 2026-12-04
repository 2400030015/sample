package com.example.training.reporting.model;

import java.time.Instant;

public record Report(long id, String title, String teamCode, String classification,
                     String body, Instant createdAt) {
}
