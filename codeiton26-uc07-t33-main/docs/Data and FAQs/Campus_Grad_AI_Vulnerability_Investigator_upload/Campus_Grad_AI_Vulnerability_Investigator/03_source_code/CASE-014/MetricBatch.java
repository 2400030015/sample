package io.hackathon.sample.telemetry.ingest;

import java.time.Instant;
import java.util.List;

public record MetricBatch(List<Sample> samples) {

    public record Sample(String metric, double value, Instant observedAt) {
    }
}
