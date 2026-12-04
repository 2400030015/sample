package com.example.training.inventory.service;

import com.example.training.inventory.model.LedgerEntry;
import com.example.training.inventory.model.LedgerFilter;
import com.example.training.inventory.store.LedgerStore;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class LedgerQueryService {

    private static final Pattern SKU = Pattern.compile("^[A-Z]{3}-[0-9]{4,8}$");

    private final LedgerStore ledgerStore;
    private final int maxCriteria;

    public LedgerQueryService(LedgerStore ledgerStore,
                              @Value("${ledger.query.max-criteria:5}") int maxCriteria) {
        this.ledgerStore = ledgerStore;
        this.maxCriteria = maxCriteria;
    }

    public List<LedgerEntry> findEntries(String sku, String filterExpression) {
        if (sku == null || !SKU.matcher(sku).matches()) {
            throw new IllegalArgumentException("Invalid SKU");
        }
        LedgerFilter filter = LedgerFilter.fromExpression(filterExpression)
                .with("sku", sku);
        if (filter.size() > maxCriteria) {
            throw new IllegalArgumentException("Too many filter criteria");
        }
        return ledgerStore.query(filter);
    }
}
