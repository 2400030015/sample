package io.hackathon.sample.analytics.model;

import java.time.Instant;

public record SessionRow(String sessionId, Instant startedAt, long durationMs, String countryCode, int pageCount) {
}
