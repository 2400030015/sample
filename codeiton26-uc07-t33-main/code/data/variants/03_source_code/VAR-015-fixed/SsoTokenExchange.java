package org.demo.security.bridge.sso;

import jakarta.servlet.http.HttpSession;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import org.springframework.stereotype.Component;

@Component
public class SsoTokenExchange {

    static final String STATE_ATTRIBUTE = "bridge.expectedState";

    private final IdentityProviderClient idpClient;

    public SsoTokenExchange(IdentityProviderClient idpClient) {
        this.idpClient = idpClient;
    }

    public SsoIdentity exchange(String code, String state, HttpSession session) {
        Object expected = session.getAttribute(STATE_ATTRIBUTE);
        if (!(expected instanceof String expectedState)
                || !MessageDigest.isEqual(expectedState.getBytes(StandardCharsets.UTF_8),
                                          state.getBytes(StandardCharsets.UTF_8))) {
            throw new IllegalStateException("State mismatch");
        }
        session.removeAttribute(STATE_ATTRIBUTE);
        return idpClient.redeem(code);
    }

    public record SsoIdentity(String subject, String email, String partnerOrg) {
    }

    public interface IdentityProviderClient {
        SsoIdentity redeem(String authorizationCode);
    }
}
