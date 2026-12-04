package com.example.training.inventory.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Parsed form of a filter expression such as {@code warehouse:BLR-02;movement:OUT}.
 */
public final class LedgerFilter {

    private final Map<String, String> criteria;

    private LedgerFilter(Map<String, String> criteria) {
        this.criteria = criteria;
    }

    public static LedgerFilter fromExpression(String expression) {
        Map<String, String> parsed = new LinkedHashMap<>();
        if (expression != null && !expression.isBlank()) {
            for (String pair : expression.split(";")) {
                int idx = pair.indexOf(':');
                if (idx > 0 && idx < pair.length() - 1) {
                    parsed.put(pair.substring(0, idx).trim(), pair.substring(idx + 1).trim());
                }
            }
        }
        return new LedgerFilter(parsed);
    }

    public LedgerFilter with(String field, String value) {
        Map<String, String> copy = new LinkedHashMap<>(criteria);
        copy.put(field, value);
        return new LedgerFilter(copy);
    }

    public Map<String, String> criteria() {
        return Collections.unmodifiableMap(criteria);
    }

    public int size() {
        return criteria.size();
    }
}
