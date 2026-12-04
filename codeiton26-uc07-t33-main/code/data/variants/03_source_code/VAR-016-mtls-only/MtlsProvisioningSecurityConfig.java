package com.example.training.provisioning.config;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class MtlsProvisioningSecurityConfig {

    @Bean
    public SecurityFilterChain provisioningChain(HttpSecurity http) throws Exception {
        http
            .securityMatcher("/api/provisioning/**")
            .authorizeHttpRequests(auth -> auth.anyRequest().hasRole("PROVISIONER"))
            .x509(x509 -> x509.subjectPrincipalRegex("CN=(.*?)(?:,|$)"))
            .csrf(csrf -> csrf.disable());
        return http.build();
    }
}
