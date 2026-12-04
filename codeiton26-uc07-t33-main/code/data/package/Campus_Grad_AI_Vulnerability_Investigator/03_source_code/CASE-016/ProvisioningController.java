package com.example.training.provisioning.web;

import com.example.training.provisioning.model.ActivationRequest;
import com.example.training.provisioning.model.ActivationResult;
import com.example.training.provisioning.service.ProvisioningService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/provisioning")
public class ProvisioningController {

    private final ProvisioningService provisioningService;

    public ProvisioningController(ProvisioningService provisioningService) {
        this.provisioningService = provisioningService;
    }

    @PostMapping("/devices/{serial}/activate")
    public ResponseEntity<ActivationResult> activate(@PathVariable String serial,
                                                     @RequestBody ActivationRequest request) {
        return ResponseEntity.ok(
                provisioningService.activate(serial, request.tenantId(), request.activationCode()));
    }
}
