package com.example.training.warehouse.sync;

import com.example.training.warehouse.feed.UpstreamFeedClient;
import com.example.training.warehouse.repository.InventorySnapshotRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class InventorySyncJob {

    private static final Logger log = LoggerFactory.getLogger(InventorySyncJob.class);

    private final UpstreamFeedClient feedClient;
    private final InventorySnapshotRepository repository;

    public InventorySyncJob(UpstreamFeedClient feedClient, InventorySnapshotRepository repository) {
        this.feedClient = feedClient;
        this.repository = repository;
    }

    @Scheduled(cron = "${warehouse.sync.cron}")
    public void run() {
        try {
            String snapshot = feedClient.fetchSnapshot();
            int rows = repository.replaceSnapshot(snapshot);
            log.info("Inventory snapshot synchronised, {} rows", rows);
        } catch (Exception e) {
            log.error("Inventory sync failed: {}", e.getMessage());
        }
    }
}
