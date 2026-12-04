package com.example.training.orders.model;

import java.math.BigDecimal;
import java.time.LocalDate;

public record OrderRow(long orderId, String reference, OrderStatus status,
                       LocalDate orderDate, BigDecimal total) {
}
