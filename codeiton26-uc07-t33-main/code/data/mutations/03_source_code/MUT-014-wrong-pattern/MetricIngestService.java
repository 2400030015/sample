package io.hackathon.sample.telemetry.ingest;

import java.util.Objects;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class MetricIngestService {

    private final int maxBatch;
    private final MetricSink sink;

    public MetricIngestService(@Value("${telemetry.ingest.max-batch:500}") int maxBatch, MetricSink sink) {
        this.maxBatch = maxBatch;
        this.sink = sink;
    }

    public void accept(String deviceId, MetricBatch batch) {
        Objects.requireNonNull(deviceId, "deviceId");
        if (batch.samples() == null || batch.samples().isEmpty() || batch.samples().size() > maxBatch) {
            throw new IllegalArgumentException("Batch size out of range");
        }
        batch.samples().forEach(s -> sink.write(deviceId, s));
    }

    public interface MetricSink {
        void write(String deviceId, MetricBatch.Sample sample);
    }
}
