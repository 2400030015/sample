package com.example.training.forum.service;

import com.example.training.forum.model.Post;
import java.time.Instant;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class PostService {

    private static final int MAX_BODY = 10_000;

    private final JdbcTemplate jdbcTemplate;

    public PostService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void addPost(long threadId, String author, String body) {
        if (body == null || body.isBlank() || body.length() > MAX_BODY) {
            throw new IllegalArgumentException("Invalid post body");
        }
        jdbcTemplate.update("INSERT INTO posts (thread_id, author, body, created_at) VALUES (?, ?, ?, ?)",
                threadId, author, body, java.sql.Timestamp.from(Instant.now()));
    }

    public String threadTitle(long threadId) {
        return jdbcTemplate.queryForObject("SELECT title FROM threads WHERE id = ?", String.class, threadId);
    }

    public List<Post> postsForThread(long threadId) {
        return jdbcTemplate.query(
                "SELECT id, author, body, created_at FROM posts WHERE thread_id = ? ORDER BY created_at",
                (rs, n) -> new Post(rs.getLong("id"), rs.getString("author"), rs.getString("body"),
                        rs.getTimestamp("created_at").toInstant()),
                threadId);
    }
}
