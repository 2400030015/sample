package io.hackathon.sample.identity.web;

import io.hackathon.sample.identity.auth.AuthenticationService;
import io.hackathon.sample.identity.auth.ReturnUrlPolicy;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class LoginController {

    private final AuthenticationService authenticationService;
    private final ReturnUrlPolicy returnUrlPolicy;

    public LoginController(AuthenticationService authenticationService, ReturnUrlPolicy returnUrlPolicy) {
        this.authenticationService = authenticationService;
        this.returnUrlPolicy = returnUrlPolicy;
    }

    @PostMapping("/login")
    public void login(@RequestParam("username") String username,
                      @RequestParam("password") String password,
                      @RequestParam(value = "returnUrl", required = false) String returnUrl,
                      HttpServletRequest request,
                      HttpServletResponse response) throws IOException {
        if (!authenticationService.authenticate(username, password, request)) {
            response.sendRedirect("/login?error");
            return;
        }
        String target = returnUrlPolicy.resolve(returnUrl);
        response.sendRedirect(target);
    }
}
