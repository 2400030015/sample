package com.example.training.vault.storage;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class StoragePathResolver {

    private static final Pattern TENANT_ID = Pattern.compile("^[a-z0-9]{3,32}$");

    private final Path storageRoot;
    private final int maxDepth;

    public StoragePathResolver(@Value("${vault.storage.root}") String storageRoot,
                               @Value("${vault.storage.max-depth:4}") int maxDepth) {
        this.storageRoot = Paths.get(storageRoot).toAbsolutePath().normalize();
        this.maxDepth = maxDepth;
    }

    public Path resolveForTenant(String tenantId, String requestedFile) {
        if (tenantId == null || !TENANT_ID.matcher(tenantId).matches()) {
            throw new IllegalArgumentException("Invalid tenant identifier");
        }
        if (requestedFile == null || requestedFile.isBlank() || requestedFile.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Invalid file name");
        }
        Path requested = Paths.get(requestedFile);
        if (requested.isAbsolute()) {
            throw new IllegalArgumentException("Absolute paths are not accepted");
        }
        Path tenantRoot = storageRoot.resolve(tenantId).normalize();
        Path candidate = tenantRoot.resolve(requested).normalize();
        if (candidate.equals(tenantRoot)) {
            throw new IllegalArgumentException("Requested file is outside the tenant directory");
        }
        if (tenantRoot.relativize(candidate).getNameCount() > maxDepth) {
            throw new IllegalArgumentException("Requested file is nested too deeply");
        }
        return candidate;
    }
}
