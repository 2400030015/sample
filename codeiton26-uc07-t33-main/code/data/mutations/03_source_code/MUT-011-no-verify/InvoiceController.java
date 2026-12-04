package com.example.training.billing.web;

import com.example.training.billing.model.InvoiceUpdateRequest;
import com.example.training.billing.security.Caller;
import com.example.training.billing.security.CallerFactory;
import com.example.training.billing.service.InvoiceService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/invoices")
public class InvoiceController {

    private final InvoiceService invoiceService;
    private final CallerFactory callerFactory;

    public InvoiceController(InvoiceService invoiceService, CallerFactory callerFactory) {
        this.invoiceService = invoiceService;
        this.callerFactory = callerFactory;
    }

    @PutMapping("/{invoiceId}/line-items")
    public ResponseEntity<Void> updateLineItems(@PathVariable long invoiceId,
                                                @RequestBody InvoiceUpdateRequest request,
                                                Authentication authentication) {
        Caller caller = callerFactory.from(authentication);
        invoiceService.updateLineItems(invoiceId, request, caller);
        return ResponseEntity.noContent().build();
    }
}
