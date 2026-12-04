package com.example.training.forum.web;

import com.example.training.forum.model.Post;
import com.example.training.forum.service.PostService;
import com.example.training.forum.view.PostViewMapper;
import com.example.training.forum.view.ThreadPageRenderer;
import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ThreadController {

    private final PostService postService;
    private final PostViewMapper viewMapper;
    private final ThreadPageRenderer renderer;

    public ThreadController(PostService postService, PostViewMapper viewMapper, ThreadPageRenderer renderer) {
        this.postService = postService;
        this.viewMapper = viewMapper;
        this.renderer = renderer;
    }

    @GetMapping(value = "/threads/{threadId}", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> showThread(@PathVariable long threadId) {
        String threadTitle = postService.threadTitle(threadId);
        List<Post> posts = postService.postsForThread(threadId);
        String html = renderer.render(viewMapper.toTitle(threadTitle), viewMapper.toViews(posts));
        return ResponseEntity.ok(html);
    }

    @PostMapping("/threads/{threadId}/posts")
    public ResponseEntity<Void> reply(@PathVariable long threadId,
                                      @RequestParam("author") String author,
                                      @RequestParam("body") String body) {
        postService.addPost(threadId, author, body);
        return ResponseEntity.status(201).build();
    }
}
