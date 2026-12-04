package com.example.training.payroll.web;

import com.example.training.payroll.model.PayrollSummary;
import com.example.training.payroll.service.PayrollExportService;
import java.security.Principal;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/payroll")
public class PayrollExportController {

    private final PayrollExportService exportService;

    public PayrollExportController(PayrollExportService exportService) {
        this.exportService = exportService;
    }

    @GetMapping("/periods/{periodId}/summary")
    public ResponseEntity<PayrollSummary> summary(@PathVariable String periodId, Authentication auth) {
        return ResponseEntity.ok(exportService.summary(periodId, auth));
    }

    @PostMapping(value = "/periods/{periodId}/export", produces = "text/csv")
    public ResponseEntity<String> export(@PathVariable String periodId, Authentication auth) {
        String csv = exportService.exportPeriod(periodId, auth);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=payroll-" + periodId + ".csv")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(csv);
    }
}
