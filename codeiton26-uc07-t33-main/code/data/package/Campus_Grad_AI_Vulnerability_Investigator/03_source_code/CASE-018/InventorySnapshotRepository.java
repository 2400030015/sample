package com.example.training.warehouse.repository;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class InventorySnapshotRepository {

    private final JdbcTemplate jdbcTemplate;

    public InventorySnapshotRepository(JdbcTemplate warehouseJdbcTemplate) {
        this.jdbcTemplate = warehouseJdbcTemplate;
    }

    @Transactional
    public int replaceSnapshot(String snapshotCsv) {
        jdbcTemplate.update("DELETE FROM inventory_snapshot");
        int rows = 0;
        for (String line : snapshotCsv.split("\n")) {
            String[] cols = line.split(",");
            if (cols.length != 3 || "sku".equals(cols[0])) {
                continue;
            }
            jdbcTemplate.update("INSERT INTO inventory_snapshot (sku, warehouse, quantity) VALUES (?, ?, ?)",
                    cols[0].trim(), cols[1].trim(), Integer.parseInt(cols[2].trim()));
            rows++;
        }
        return rows;
    }
}
