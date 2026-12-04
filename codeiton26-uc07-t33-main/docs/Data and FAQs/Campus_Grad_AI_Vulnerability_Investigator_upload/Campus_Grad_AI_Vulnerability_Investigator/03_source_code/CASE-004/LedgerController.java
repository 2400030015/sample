package com.example.training.inventory.web;

import com.example.training.inventory.model.LedgerEntry;
import com.example.training.inventory.service.LedgerQueryService;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/ledger")
public class LedgerController {

    private final LedgerQueryService queryService;

    public LedgerController(LedgerQueryService queryService) {
        this.queryService = queryService;
    }

    @GetMapping("/entries")
    public ResponseEntity<List<LedgerEntry>> entries(
            @RequestParam("sku") String sku,
            @RequestParam(value = "filter", required = false) String filter) {
        return ResponseEntity.ok(queryService.findEntries(sku, filter));
    }
}
