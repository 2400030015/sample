package com.example.training.vault.service;

import com.example.training.vault.storage.FileStorageGateway;
import com.example.training.vault.storage.StoragePathResolver;
import java.io.InputStream;
import java.nio.file.Path;
import org.springframework.stereotype.Service;

@Service
public class DocumentService {

    private final StoragePathResolver pathResolver;
    private final FileStorageGateway storageGateway;

    public DocumentService(StoragePathResolver pathResolver, FileStorageGateway storageGateway) {
        this.pathResolver = pathResolver;
        this.storageGateway = storageGateway;
    }

    public InputStream openDocument(String tenantId, String requestedFile) {
        Path resolved = pathResolver.resolveForTenant(tenantId, requestedFile);
        return storageGateway.open(resolved);
    }
}
