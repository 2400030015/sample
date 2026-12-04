package com.example.training.media.web;

import com.example.training.media.service.ThumbnailService;
import java.util.concurrent.TimeUnit;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/media")
public class MediaController {

    private final ThumbnailService thumbnailService;

    public MediaController(ThumbnailService thumbnailService) {
        this.thumbnailService = thumbnailService;
    }

    @GetMapping("/thumbnails")
    public ResponseEntity<byte[]> thumbnail(@RequestParam("name") String name) {
        byte[] data = thumbnailService.loadThumbnail(name);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(10, TimeUnit.MINUTES))
                .contentType(thumbnailService.mediaTypeFor(name))
                .body(data);
    }
}
