package com.example.training.billing.model;

public record Invoice(long id, String organizationId, String ownerAccountId, String status) {
}
