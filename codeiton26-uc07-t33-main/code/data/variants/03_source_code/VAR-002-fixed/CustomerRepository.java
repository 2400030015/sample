package com.example.training.customers.repository;

import com.example.training.customers.model.CustomerSummary;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class CustomerRepository {

    private static final RowMapper<CustomerSummary> MAPPER = (rs, n) -> new CustomerSummary(
            rs.getLong("id"), rs.getString("full_name"), rs.getString("email"), rs.getString("region"));

    private final JdbcTemplate jdbcTemplate;

    public CustomerRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<CustomerSummary> searchByName(String namePart, String region) {
        String sql = "SELECT id, full_name, email, region FROM customers "
                + "WHERE region = ? AND full_name LIKE ? "
                + "ORDER BY full_name";
        return jdbcTemplate.query(sql, MAPPER, region, "%" + namePart + "%");
    }

    public int countByRegion(String region) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM customers WHERE region = ?", Integer.class, region);
        return count == null ? 0 : count;
    }
}
