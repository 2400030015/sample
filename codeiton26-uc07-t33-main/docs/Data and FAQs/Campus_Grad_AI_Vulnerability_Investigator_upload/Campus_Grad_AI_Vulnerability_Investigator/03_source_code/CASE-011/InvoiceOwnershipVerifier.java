package com.example.training.billing.security;

import com.example.training.billing.model.Invoice;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Component;

@Component
public class InvoiceOwnershipVerifier {

    public void verifyCanModify(Caller caller, Invoice invoice) {
        if (!caller.organizationId().equals(invoice.organizationId())) {
            throw new AccessDeniedException("Invoice belongs to another organization");
        }
        boolean isOwner = caller.accountId().equals(invoice.ownerAccountId());
        boolean isOrgBillingAdmin = caller.roles().contains("ROLE_BILLING_ADMIN");
        if (!isOwner && !isOrgBillingAdmin) {
            throw new AccessDeniedException("Caller does not own invoice " + invoice.id());
        }
    }
}
