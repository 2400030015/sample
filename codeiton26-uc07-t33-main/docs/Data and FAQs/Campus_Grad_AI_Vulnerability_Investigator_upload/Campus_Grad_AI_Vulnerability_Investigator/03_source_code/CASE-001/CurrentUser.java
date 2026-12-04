package com.example.training.reporting.security;

import java.util.Set;

public record CurrentUser(String userId, Set<String> roles, Set<String> teamCodes) {

    public boolean hasRole(String role) {
        return roles.contains(role);
    }

    public boolean isMemberOf(String teamCode) {
        return teamCode != null && teamCodes.contains(teamCode);
    }
}
