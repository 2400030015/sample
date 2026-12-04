package com.example.training.legacy;

import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class LegacyReportRepository {
    private final JdbcTemplate jdbcTemplate;

    public LegacyReportRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<String> legacySearch(String filter) {
        String sql = "SELECT title FROM legacy_reports WHERE title = '" + filter + "'";
        return jdbcTemplate.queryForList(sql, String.class);
    }
}
