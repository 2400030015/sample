package org.demo.security.bridge.sso;

import org.demo.security.bridge.config.BridgeSettings;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

@Component
public class DestinationChecker {

    private static final Set<String> ALLOWED_HOSTS = Set.of(BridgeSettings.PARTNER_DOMAIN);

    public String check(String next) {
        if (next == null || next.isBlank()) {
            return BridgeSettings.DEFAULT_DESTINATION;
        }
        URI uri;
        try {
            uri = new URI(next);
        } catch (URISyntaxException e) {
            return BridgeSettings.DEFAULT_DESTINATION;
        }
        if (uri.getScheme() == null && uri.getRawAuthority() == null) {
            if (next.startsWith("/") && !next.startsWith("//")) {
                return next;
            }
            return BridgeSettings.DEFAULT_DESTINATION;
        }
        if ("https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null && uri.getUserInfo() == null
                && ALLOWED_HOSTS.contains(uri.getHost().toLowerCase(Locale.ROOT))) {
            return uri.toString();
        }
        return BridgeSettings.DEFAULT_DESTINATION;
    }
}
