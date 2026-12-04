package com.example.training.kb.service;

import com.example.training.kb.model.Article;
import com.example.training.kb.repository.ArticleRepository;
import java.text.Normalizer;
import java.util.Locale;
import org.springframework.stereotype.Service;

@Service
public class ArticleService {

    private static final int MAX_BODY_LENGTH = 50_000;

    private final ArticleRepository repository;

    public ArticleService(ArticleRepository repository) {
        this.repository = repository;
    }

    public Article findBySlug(String slug) {
        return repository.findBySlug(slug)
                .orElseThrow(() -> new IllegalArgumentException("Article not found"));
    }

    public String create(Article draft) {
        if (draft.title() == null || draft.title().isBlank()) {
            throw new IllegalArgumentException("Title is required");
        }
        if (draft.body() == null || draft.body().length() > MAX_BODY_LENGTH) {
            throw new IllegalArgumentException("Body is missing or too long");
        }
        String slug = slugify(draft.title());
        repository.insert(slug, draft.title().trim(), draft.summary(), draft.body(), draft.author());
        return slug;
    }

    static String slugify(String title) {
        String ascii = Normalizer.normalize(title, Normalizer.Form.NFD).replaceAll("[^\\p{ASCII}]", "");
        return ascii.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
    }
}
