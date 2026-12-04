package com.example.training.billing.security;

import java.util.Set;

public record Caller(String accountId, String organizationId, Set<String> roles) {
}
