package io.hackathon.sample.identity.config;

import java.util.Set;

public final class PortalSettings {

    public static final String DEFAULT_LANDING = "/home";

    public static final Set<String> ALLOWED_RETURN_HOSTS = Set.of(
            "portal.example.invalid",
            "help.example.invalid");

    private PortalSettings() {
    }
}
