package com.example.training.vault.web;

import com.example.training.vault.service.DocumentService;
import java.io.InputStream;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/tenants/{tenantId}/documents")
public class DocumentDownloadController {

    private final DocumentService documentService;

    public DocumentDownloadController(DocumentService documentService) {
        this.documentService = documentService;
    }

    @GetMapping("/download")
    public ResponseEntity<InputStreamResource> download(@PathVariable String tenantId,
                                                        @RequestParam("file") String file) {
        InputStream stream = documentService.openDocument(tenantId, file);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment")
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(new InputStreamResource(stream));
    }
}
