package com.example.training.kb.view;

import com.example.training.kb.model.Article;
import org.springframework.stereotype.Component;

@Component
public class ArticlePageBuilder {

    public String build(Article article) {
        StringBuilder html = new StringBuilder(8192);
        html.append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>")
            .append(TextEscaper.escape(article.title()))
            .append("</title></head><body>");
        html.append("<h1>").append(TextEscaper.escape(article.title())).append("</h1>");
        html.append("<p class=\"summary\">").append(TextEscaper.escape(article.summary())).append("</p>");
        html.append("<p class=\"byline\">By ").append(TextEscaper.escape(article.author())).append("</p>");
        html.append("<section class=\"article-body\">");
        html.append(formatBody(article.body()));
        html.append("</section>");
        html.append("</body></html>");
        return html.toString();
    }

    private String formatBody(String body) {
        StringBuilder out = new StringBuilder();
        for (String paragraph : body.split("\\n\\s*\\n")) {
            out.append("<p>")
               .append(TextEscaper.escape(paragraph).replace("\n", "<br>")
                                .replace("**", ""))
               .append("</p>");
        }
        return out.toString();
    }
}
