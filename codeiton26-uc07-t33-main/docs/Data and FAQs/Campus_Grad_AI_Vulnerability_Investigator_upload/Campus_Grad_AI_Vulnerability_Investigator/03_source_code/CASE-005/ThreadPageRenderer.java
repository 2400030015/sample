package com.example.training.forum.view;

import java.util.List;
import org.springframework.stereotype.Component;

@Component
public class ThreadPageRenderer {

    public String render(String encodedTitle, List<PostView> posts) {
        StringBuilder html = new StringBuilder(4096);
        html.append("<!DOCTYPE html><html><head><meta charset=\"utf-8\">");
        html.append("<title>").append(encodedTitle).append("</title></head><body>");
        html.append("<h1>").append(encodedTitle).append("</h1>");
        for (PostView post : posts) {
            html.append("<article class=\"post\">");
            html.append("<header>").append(post.author()).append(" &middot; ")
                .append(post.postedAt()).append("</header>");
            html.append("<div class=\"post-body\">").append(post.bodyHtml()).append("</div>");
            html.append("</article>");
        }
        html.append("</body></html>");
        return html.toString();
    }
}
