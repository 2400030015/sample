package com.example.training.inventory.model;

import java.math.BigDecimal;
import java.time.LocalDate;

public record LedgerEntry(long id, String sku, String warehouse, String movement,
                          BigDecimal quantity, LocalDate postedOn) {
}
