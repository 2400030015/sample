package com.example.training.reporting.security;

import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

@Component
public class CurrentUserResolver {

    private static final String TEAM_PREFIX = "TEAM_";

    public CurrentUser resolve() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            throw new AccessDeniedException("No authenticated principal");
        }
        Set<String> authorities = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());
        Set<String> roles = authorities.stream()
                .filter(a -> a.startsWith("ROLE_"))
                .collect(Collectors.toSet());
        Set<String> teams = authorities.stream()
                .filter(a -> a.startsWith(TEAM_PREFIX))
                .map(a -> a.substring(TEAM_PREFIX.length()))
                .collect(Collectors.toSet());
        return new CurrentUser(auth.getName(), roles, teams);
    }
}
