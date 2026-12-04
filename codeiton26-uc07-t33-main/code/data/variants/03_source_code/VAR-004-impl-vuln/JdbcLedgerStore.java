package com.example.training.inventory.store;

import com.example.training.inventory.model.LedgerEntry;
import com.example.training.inventory.model.LedgerFilter;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class JdbcLedgerStore implements LedgerStore {
    private final JdbcTemplate jdbcTemplate;

    public JdbcLedgerStore(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public List<LedgerEntry> query(LedgerFilter filter) {
        String wh = filter.criteria().get("warehouse");
        String sql = "SELECT id, sku, warehouse, movement, quantity, posted_on FROM ledger_entries WHERE warehouse = '" + wh + "'";
        return jdbcTemplate.query(sql, (rs, n) -> null);
    }

    @Override
    public long count(LedgerFilter filter) {
        return 0L;
    }
}
