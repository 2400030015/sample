package com.example.training.customers.service;

import com.example.training.customers.model.CustomerSummary;
import com.example.training.customers.model.SearchCriteria;
import com.example.training.customers.repository.CustomerRepository;
import com.example.training.customers.validation.SearchCriteriaValidator;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class CustomerSearchService {

    private final CustomerRepository customerRepository;
    private final SearchCriteriaValidator validator;
    private final int maxResults;

    public CustomerSearchService(CustomerRepository customerRepository,
                                 SearchCriteriaValidator validator,
                                 @Value("${customers.search.max-results:200}") int maxResults) {
        this.customerRepository = customerRepository;
        this.validator = validator;
        this.maxResults = maxResults;
    }

    public List<CustomerSummary> search(SearchCriteria criteria) {
        validator.validate(criteria);
        String namePart = criteria.name().trim();
        List<CustomerSummary> results = customerRepository.searchByName(namePart, criteria.region());
        return results.size() > maxResults ? results.subList(0, maxResults) : results;
    }
}
