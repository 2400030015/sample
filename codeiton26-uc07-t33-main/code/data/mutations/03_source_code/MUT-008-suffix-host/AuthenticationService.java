package io.hackathon.sample.identity.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Service;

@Service
public class AuthenticationService {

    private final CredentialVerifier credentialVerifier;

    public AuthenticationService(CredentialVerifier credentialVerifier) {
        this.credentialVerifier = credentialVerifier;
    }

    public boolean authenticate(String username, String password, HttpServletRequest request) {
        if (!credentialVerifier.verify(username, password)) {
            return false;
        }
        request.changeSessionId();
        HttpSession session = request.getSession(true);
        session.setAttribute("portal.user", username);
        return true;
    }

    public interface CredentialVerifier {
        boolean verify(String username, String password);
    }
}
