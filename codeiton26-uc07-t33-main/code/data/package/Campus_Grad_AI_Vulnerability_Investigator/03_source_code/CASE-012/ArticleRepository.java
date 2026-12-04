package com.example.training.kb.repository;

import com.example.training.kb.model.Article;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ArticleRepository {

    private final JdbcTemplate jdbcTemplate;

    public ArticleRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<Article> findBySlug(String slug) {
        List<Article> rows = jdbcTemplate.query(
                "SELECT slug, title, summary, body, author FROM kb_articles WHERE slug = ?",
                (rs, n) -> new Article(rs.getString("slug"), rs.getString("title"), rs.getString("summary"),
                        rs.getString("body"), rs.getString("author")),
                slug);
        return rows.stream().findFirst();
    }

    public void insert(String slug, String title, String summary, String body, String author) {
        jdbcTemplate.update(
                "INSERT INTO kb_articles (slug, title, summary, body, author) VALUES (?, ?, ?, ?, ?)",
                slug, title, summary, body, author);
    }
}
