package com.example.training.billing.security;

import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

@Component
public class CallerFactory {

    public Caller from(Authentication authentication) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        Set<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());
        return new Caller(jwt.getSubject(), jwt.getClaimAsString("org_id"), roles);
    }
}
