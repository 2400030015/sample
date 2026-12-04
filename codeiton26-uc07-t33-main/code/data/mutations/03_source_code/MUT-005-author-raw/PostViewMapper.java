package com.example.training.forum.view;

import com.example.training.forum.model.Post;
import com.example.training.forum.util.HtmlEscaper;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import org.springframework.stereotype.Component;

@Component
public class PostViewMapper {

    private static final DateTimeFormatter FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    public List<PostView> toViews(List<Post> posts) {
        return posts.stream().map(this::toView).toList();
    }

    public String toTitle(String rawTitle) {
        return HtmlEscaper.escape(rawTitle);
    }

    PostView toView(Post post) {
        String safeBody = HtmlEscaper.escape(post.body()).replace("\n", "<br>");
        return new PostView(post.author(), safeBody, FORMAT.format(post.createdAt()));
    }
}
