package com.example.training.media.validation;

import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

@Component
public class FileNameChecker {

    private static final Set<String> EXTENSIONS = Set.of(".png", ".jpg", ".jpeg", ".webp");
    private static final int MAX_LENGTH = 180;

    public boolean isAcceptable(String name) {
        if (name == null || name.isBlank() || name.length() > MAX_LENGTH) {
            return false;
        }
        if (name.startsWith("/") || name.startsWith("../")) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return EXTENSIONS.stream().anyMatch(lower::endsWith);
    }
}
