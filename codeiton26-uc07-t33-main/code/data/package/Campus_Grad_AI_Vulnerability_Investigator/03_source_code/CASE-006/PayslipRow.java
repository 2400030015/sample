package com.example.training.payroll.model;

import java.math.BigDecimal;

public record PayslipRow(String employeeId, String fullName, String bankReference,
                         BigDecimal grossPay, BigDecimal netPay) {
}
