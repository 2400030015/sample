package com.example.training.media.io;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import org.springframework.stereotype.Component;

@Component
public class MediaFileReader {

    public byte[] readBytes(Path path) {
        try {
            return Files.readAllBytes(path);
        } catch (NoSuchFileException e) {
            throw new IllegalStateException("Thumbnail not found");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
