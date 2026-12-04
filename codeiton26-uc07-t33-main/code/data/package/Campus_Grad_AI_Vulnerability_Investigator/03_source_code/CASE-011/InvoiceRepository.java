package com.example.training.billing.repository;

import com.example.training.billing.model.Invoice;
import com.example.training.billing.model.InvoiceUpdateRequest.LineItem;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class InvoiceRepository {

    private final JdbcTemplate jdbcTemplate;

    public InvoiceRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<Invoice> findForUpdate(long invoiceId) {
        List<Invoice> rows = jdbcTemplate.query(
                "SELECT id, organization_id, owner_account_id, status FROM invoices WHERE id = ? FOR UPDATE",
                (rs, n) -> new Invoice(rs.getLong("id"), rs.getString("organization_id"),
                        rs.getString("owner_account_id"), rs.getString("status")),
                invoiceId);
        return rows.stream().findFirst();
    }

    public void replaceLineItems(long invoiceId, List<LineItem> items) {
        jdbcTemplate.update("DELETE FROM invoice_line_items WHERE invoice_id = ?", invoiceId);
        for (LineItem item : items) {
            jdbcTemplate.update(
                    "INSERT INTO invoice_line_items (invoice_id, description, quantity, unit_price) VALUES (?, ?, ?, ?)",
                    invoiceId, item.description(), item.quantity(), item.unitPrice());
        }
    }
}
