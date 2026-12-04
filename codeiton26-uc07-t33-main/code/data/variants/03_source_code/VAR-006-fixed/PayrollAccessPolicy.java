package com.example.training.payroll.security;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
public class PayrollAccessPolicy {

    public static final String PAYROLL_ADMIN = "ROLE_PAYROLL_ADMIN";

    public void requirePayrollAdmin(Authentication auth) {
        boolean allowed = auth != null && auth.getAuthorities().stream()
                .anyMatch(a -> PAYROLL_ADMIN.equals(a.getAuthority()));
        if (!allowed) {
            throw new AccessDeniedException("Payroll administrator role required");
        }
    }
}
