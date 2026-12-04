package com.example.training.customers.validation;

import com.example.training.customers.model.SearchCriteria;
import java.util.Set;
import org.springframework.stereotype.Component;

@Component
public class SearchCriteriaValidator {

    private static final int MIN_NAME_LENGTH = 2;
    private static final int MAX_NAME_LENGTH = 64;
    private static final Set<String> REGIONS = Set.of("EU", "NA", "APAC", "LATAM");

    public void validate(SearchCriteria criteria) {
        if (criteria.name() == null || criteria.name().isBlank()) {
            throw new IllegalArgumentException("Search name must not be blank");
        }
        int length = criteria.name().trim().length();
        if (length < MIN_NAME_LENGTH || length > MAX_NAME_LENGTH) {
            throw new IllegalArgumentException("Search name must be between 2 and 64 characters");
        }
        if (!REGIONS.contains(criteria.region())) {
            throw new IllegalArgumentException("Unsupported region: " + criteria.region());
        }
    }
}
