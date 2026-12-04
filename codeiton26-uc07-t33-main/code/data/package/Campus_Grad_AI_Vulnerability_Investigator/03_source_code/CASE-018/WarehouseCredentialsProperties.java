package com.example.training.warehouse.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warehouse.db")
public record WarehouseCredentialsProperties(String username, String password) {
}
