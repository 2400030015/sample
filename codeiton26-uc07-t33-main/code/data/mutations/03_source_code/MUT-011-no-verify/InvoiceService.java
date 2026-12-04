package com.example.training.billing.service;

import com.example.training.billing.model.Invoice;
import com.example.training.billing.model.InvoiceUpdateRequest;
import com.example.training.billing.repository.InvoiceRepository;
import com.example.training.billing.security.Caller;
import com.example.training.billing.security.InvoiceOwnershipVerifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class InvoiceService {

    private final InvoiceRepository invoiceRepository;
    private final InvoiceOwnershipVerifier ownershipVerifier;

    public InvoiceService(InvoiceRepository invoiceRepository, InvoiceOwnershipVerifier ownershipVerifier) {
        this.invoiceRepository = invoiceRepository;
        this.ownershipVerifier = ownershipVerifier;
    }

    @Transactional
    public void updateLineItems(long invoiceId, InvoiceUpdateRequest request, Caller caller) {
        Invoice invoice = invoiceRepository.findForUpdate(invoiceId)
                .orElseThrow(() -> new IllegalArgumentException("Unknown invoice"));
        if (!"DRAFT".equals(invoice.status())) {
            throw new IllegalStateException("Only draft invoices can be modified");
        }
        invoiceRepository.replaceLineItems(invoiceId, request.lineItems());
    }
}
