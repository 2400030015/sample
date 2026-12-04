package com.example.training.payroll.service;

import com.example.training.payroll.model.PayrollSummary;
import com.example.training.payroll.model.PayslipRow;
import com.example.training.payroll.repository.PayrollRepository;
import com.example.training.payroll.security.PayrollAccessPolicy;
import java.math.BigDecimal;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class PayrollExportService {

    private static final Logger log = LoggerFactory.getLogger(PayrollExportService.class);

    private final PayrollRepository payrollRepository;
    private final PayrollAccessPolicy accessPolicy;

    public PayrollExportService(PayrollRepository payrollRepository, PayrollAccessPolicy accessPolicy) {
        this.payrollRepository = payrollRepository;
        this.accessPolicy = accessPolicy;
    }

    public PayrollSummary summary(String periodId, Authentication auth) {
        accessPolicy.requirePayrollAdmin(auth);
        List<PayslipRow> rows = payrollRepository.findAllForPeriod(periodId);
        BigDecimal total = rows.stream().map(PayslipRow::netPay).reduce(BigDecimal.ZERO, BigDecimal::add);
        return new PayrollSummary(periodId, rows.size(), total);
    }

    public String exportPeriod(String periodId, Authentication auth) {
        accessPolicy.requirePayrollAdmin(auth);
        String requestedBy = auth.getName();
        log.info("Payroll export for period {} requested by {}", periodId, requestedBy);
        List<PayslipRow> rows = payrollRepository.findAllForPeriod(periodId);
        StringBuilder csv = new StringBuilder("employee_id,full_name,bank_reference,gross_pay,net_pay\n");
        for (PayslipRow row : rows) {
            csv.append(row.employeeId()).append(',')
               .append(row.fullName()).append(',')
               .append(row.bankReference()).append(',')
               .append(row.grossPay()).append(',')
               .append(row.netPay()).append('\n');
        }
        payrollRepository.recordExport(periodId, requestedBy, rows.size());
        return csv.toString();
    }
}
