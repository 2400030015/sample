package com.example.training.inventory.store;

import com.example.training.inventory.model.LedgerEntry;
import com.example.training.inventory.model.LedgerFilter;
import java.util.List;

/**
 * Storage port for ledger entries. The SQL-backed adapter is supplied at runtime by the
 * inventory-persistence artifact and selected through the ledger.store.backend property.
 */
public interface LedgerStore {

    List<LedgerEntry> query(LedgerFilter filter);

    long count(LedgerFilter filter);
}
