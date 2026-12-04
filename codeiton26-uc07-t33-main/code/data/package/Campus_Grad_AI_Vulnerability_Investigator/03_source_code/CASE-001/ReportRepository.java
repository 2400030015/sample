package com.example.training.reporting.repository;

import com.example.training.reporting.model.Report;
import com.example.training.reporting.model.ReportHeader;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class ReportRepository {

    private static final RowMapper<ReportHeader> HEADER_MAPPER = (rs, n) -> new ReportHeader(
            rs.getLong("id"), rs.getString("title"), rs.getString("team_code"), rs.getString("classification"));

    private static final RowMapper<Report> REPORT_MAPPER = (rs, n) -> new Report(
            rs.getLong("id"), rs.getString("title"), rs.getString("team_code"),
            rs.getString("classification"), rs.getString("body"),
            rs.getTimestamp("created_at").toInstant());

    private final JdbcTemplate jdbcTemplate;

    public ReportRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<ReportHeader> findHeader(long reportId) {
        List<ReportHeader> rows = jdbcTemplate.query(
                "SELECT id, title, team_code, classification FROM reports WHERE id = ?",
                HEADER_MAPPER, reportId);
        return rows.stream().findFirst();
    }

    public Optional<Report> findReportById(long reportId) {
        List<Report> rows = jdbcTemplate.query(
                "SELECT id, title, team_code, classification, body, created_at FROM reports WHERE id = ?",
                REPORT_MAPPER, reportId);
        return rows.stream().findFirst();
    }

    public List<ReportHeader> findHeadersByTeam(String teamCode) {
        return jdbcTemplate.query(
                "SELECT id, title, team_code, classification FROM reports WHERE team_code = ? ORDER BY id DESC",
                HEADER_MAPPER, teamCode);
    }
}
