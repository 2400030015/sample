package com.example.training.orders.repository;

import com.example.training.orders.model.OrderRow;
import com.example.training.orders.model.OrderStatus;
import java.sql.Date;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class OrderHistoryRepository {

    private static final RowMapper<OrderRow> MAPPER = (rs, n) -> new OrderRow(
            rs.getLong("order_id"), rs.getString("reference"), OrderStatus.valueOf(rs.getString("status")),
            rs.getDate("order_date").toLocalDate(), rs.getBigDecimal("total"));

    private final JdbcTemplate jdbcTemplate;

    public OrderHistoryRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<OrderRow> findOrders(long customerId, OrderStatus status, LocalDate from, String referencePrefix) {
        StringBuilder sql = new StringBuilder(
                "SELECT order_id, reference, status, order_date, total FROM orders WHERE customer_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(customerId);
        if (status != null) {
            sql.append(" AND status = ?");
            params.add(status.name());
        }
        if (from != null) {
            sql.append(" AND order_date >= ?");
            params.add(Date.valueOf(from));
        }
        if (referencePrefix != null && !referencePrefix.isBlank()) {
            sql.append(" AND reference LIKE '" + referencePrefix + "%'");
        }
        sql.append(" ORDER BY order_date DESC LIMIT 100");
        return jdbcTemplate.query(sql.toString(), MAPPER, params.toArray());
    }

    static String escapeLike(String value) {
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
