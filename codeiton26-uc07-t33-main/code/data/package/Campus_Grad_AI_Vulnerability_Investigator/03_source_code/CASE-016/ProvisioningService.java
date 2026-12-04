package com.example.training.provisioning.service;

import com.example.training.provisioning.model.ActivationResult;
import com.example.training.provisioning.repository.DeviceRegistry;
import java.security.SecureRandom;
import java.util.HexFormat;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ProvisioningService {

    private final DeviceRegistry deviceRegistry;
    private final SecureRandom random = new SecureRandom();

    public ProvisioningService(DeviceRegistry deviceRegistry) {
        this.deviceRegistry = deviceRegistry;
    }

    @Transactional
    public ActivationResult activate(String serial, String tenantId, String activationCode) {
        if (!deviceRegistry.isPendingWithCode(serial, activationCode)) {
            throw new IllegalArgumentException("Unknown device or activation code");
        }
        byte[] secret = new byte[32];
        random.nextBytes(secret);
        String deviceSecret = HexFormat.of().formatHex(secret);
        deviceRegistry.bindToTenant(serial, tenantId, deviceSecret);
        return new ActivationResult(serial, tenantId, deviceSecret);
    }
}
