package io.hackathon.sample.analytics.repository;

import io.hackathon.sample.analytics.model.SessionRow;
import io.hackathon.sample.analytics.model.SortSpec;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class SessionAnalyticsRepository {

    private static final RowMapper<SessionRow> MAPPER = (rs, n) -> new SessionRow(
            rs.getString("session_id"), rs.getTimestamp("started_at").toInstant(),
            rs.getLong("duration_ms"), rs.getString("country_code"), rs.getInt("page_count"));

    private final JdbcTemplate jdbcTemplate;

    public SessionAnalyticsRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<SessionRow> findSessions(SortSpec sort, int limit, int offset) {
        String sql = "SELECT session_id, started_at, duration_ms, country_code, page_count FROM web_sessions "
                + "ORDER BY " + sort.column() + " " + sort.direction().name() + " "
                + "LIMIT ? OFFSET ?";
        return jdbcTemplate.query(sql, MAPPER, limit, offset);
    }
}
