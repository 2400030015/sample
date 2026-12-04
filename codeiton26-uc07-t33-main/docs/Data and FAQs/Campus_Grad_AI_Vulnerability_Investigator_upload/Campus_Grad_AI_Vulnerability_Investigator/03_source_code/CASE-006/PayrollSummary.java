package com.example.training.payroll.model;

import java.math.BigDecimal;

public record PayrollSummary(String periodId, int employeeCount, BigDecimal totalNetPay) {
}
