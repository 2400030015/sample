package io.hackathon.sample.telemetry.web;

import io.hackathon.sample.telemetry.ingest.MetricBatch;
import io.hackathon.sample.telemetry.ingest.MetricIngestService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/ingest")
public class TelemetryIngestController {

    private final MetricIngestService ingestService;

    public TelemetryIngestController(MetricIngestService ingestService) {
        this.ingestService = ingestService;
    }

    @PostMapping("/v1/metrics")
    public ResponseEntity<Void> ingest(@RequestBody MetricBatch batch, HttpServletRequest request) {
        String deviceId = (String) request.getAttribute(DeviceTokenFilter.DEVICE_ATTRIBUTE);
        ingestService.accept(deviceId, batch);
        return ResponseEntity.accepted().build();
    }
}
