package com.example.training.kb.web;

import com.example.training.kb.model.Article;
import com.example.training.kb.service.ArticleService;
import com.example.training.kb.view.ArticlePageBuilder;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ArticleController {

    private final ArticleService articleService;
    private final ArticlePageBuilder pageBuilder;

    public ArticleController(ArticleService articleService, ArticlePageBuilder pageBuilder) {
        this.articleService = articleService;
        this.pageBuilder = pageBuilder;
    }

    @GetMapping(value = "/kb/articles/{slug}", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> view(@PathVariable String slug) {
        Article article = articleService.findBySlug(slug);
        return ResponseEntity.ok(pageBuilder.build(article));
    }

    @PostMapping("/kb/articles")
    public ResponseEntity<Void> create(@RequestBody Article draft) {
        String slug = articleService.create(draft);
        return ResponseEntity.created(java.net.URI.create("/kb/articles/" + slug)).build();
    }
}
