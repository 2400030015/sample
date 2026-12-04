package com.example.training.payroll.repository;

import com.example.training.payroll.model.PayslipRow;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class PayrollRepository {

    private final JdbcTemplate jdbcTemplate;

    public PayrollRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<PayslipRow> findAllForPeriod(String periodId) {
        return jdbcTemplate.query(
                "SELECT employee_id, full_name, bank_reference, gross_pay, net_pay "
                        + "FROM payslips WHERE period_id = ? ORDER BY employee_id",
                (rs, n) -> new PayslipRow(rs.getString("employee_id"), rs.getString("full_name"),
                        rs.getString("bank_reference"), rs.getBigDecimal("gross_pay"), rs.getBigDecimal("net_pay")),
                periodId);
    }

    public void recordExport(String periodId, String requestedBy, int rowCount) {
        jdbcTemplate.update(
                "INSERT INTO payroll_export_audit (period_id, requested_by, row_count, exported_at) "
                        + "VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
                periodId, requestedBy, rowCount);
    }
}
