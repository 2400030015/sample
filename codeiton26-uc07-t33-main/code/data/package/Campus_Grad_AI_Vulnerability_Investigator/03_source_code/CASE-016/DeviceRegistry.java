package com.example.training.provisioning.repository;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class DeviceRegistry {

    private final JdbcTemplate jdbcTemplate;

    public DeviceRegistry(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public boolean isPendingWithCode(String serial, String activationCode) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM devices WHERE serial = ? AND activation_code = ? AND status = 'PENDING'",
                Integer.class, serial, activationCode);
        return count != null && count == 1;
    }

    public void bindToTenant(String serial, String tenantId, String deviceSecret) {
        jdbcTemplate.update(
                "UPDATE devices SET tenant_id = ?, device_secret = ?, status = 'ACTIVE' WHERE serial = ?",
                tenantId, deviceSecret, serial);
    }
}
