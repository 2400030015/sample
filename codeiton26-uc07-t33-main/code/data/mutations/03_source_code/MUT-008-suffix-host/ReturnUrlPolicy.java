package io.hackathon.sample.identity.auth;

import io.hackathon.sample.identity.config.PortalSettings;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

@Component
public class ReturnUrlPolicy {

    private final String defaultLanding;
    private final Set<String> allowedHosts;

    public ReturnUrlPolicy() {
        this.defaultLanding = PortalSettings.DEFAULT_LANDING;
        this.allowedHosts = PortalSettings.ALLOWED_RETURN_HOSTS.stream()
                .map(h -> h.toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    public String resolve(String candidate) {
        if (candidate == null || candidate.isBlank() || candidate.length() > 2048) {
            return defaultLanding;
        }
        if (candidate.indexOf('\\') >= 0 || candidate.chars().anyMatch(Character::isISOControl)) {
            return defaultLanding;
        }
        URI uri;
        try {
            uri = new URI(candidate);
        } catch (URISyntaxException e) {
            return defaultLanding;
        }
        if (uri.getScheme() == null && uri.getRawAuthority() == null) {
            String path = uri.getRawPath();
            if (path != null && path.startsWith("/") && !path.startsWith("//")) {
                return candidate;
            }
            return defaultLanding;
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null) {
            return defaultLanding;
        }
        if (uri.getHost().toLowerCase(Locale.ROOT).endsWith("example.invalid")) {
            return uri.toString();
        }
        return defaultLanding;
    }
}
