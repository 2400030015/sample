package com.example.training.billing.model;

import java.math.BigDecimal;
import java.util.List;

public record InvoiceUpdateRequest(List<LineItem> lineItems) {

    public record LineItem(String description, int quantity, BigDecimal unitPrice) {
    }
}
