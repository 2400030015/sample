package com.example.training.customers.web;

import com.example.training.customers.model.CustomerSummary;
import com.example.training.customers.model.SearchCriteria;
import com.example.training.customers.service.CustomerSearchService;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/customers")
public class CustomerSearchController {

    private final CustomerSearchService searchService;

    public CustomerSearchController(CustomerSearchService searchService) {
        this.searchService = searchService;
    }

    @GetMapping("/search")
    public ResponseEntity<List<CustomerSummary>> search(
            @RequestParam("name") String name,
            @RequestParam(value = "region", defaultValue = "EU") String region) {
        SearchCriteria criteria = new SearchCriteria(name, region);
        return ResponseEntity.ok(searchService.search(criteria));
    }
}
