package com.example.training.media.service;

import com.example.training.media.io.MediaFileReader;
import com.example.training.media.validation.FileNameChecker;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;

@Service
public class ThumbnailService {

    private final FileNameChecker fileNameChecker;
    private final MediaFileReader fileReader;
    private final String thumbnailDir;

    public ThumbnailService(FileNameChecker fileNameChecker, MediaFileReader fileReader,
                            @Value("${media.thumbnail-dir}") String thumbnailDir) {
        this.fileNameChecker = fileNameChecker;
        this.fileReader = fileReader;
        this.thumbnailDir = thumbnailDir;
    }

    public byte[] loadThumbnail(String name) {
        if (!fileNameChecker.isAcceptable(name)) {
            throw new IllegalArgumentException("Unsupported thumbnail name");
        }
        Path root = Paths.get(thumbnailDir).toAbsolutePath().normalize();
        Path requested = Paths.get(name);
        if (requested.isAbsolute()) { throw new IllegalArgumentException("Absolute path rejected"); }
        Path path = root.resolve(requested).normalize();
        if (!path.startsWith(root)) { throw new IllegalArgumentException("Path outside thumbnail root"); }
        return fileReader.readBytes(path);
    }

    public MediaType mediaTypeFor(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".png")) {
            return MediaType.IMAGE_PNG;
        }
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) {
            return MediaType.IMAGE_JPEG;
        }
        return MediaType.parseMediaType("image/webp");
    }
}
