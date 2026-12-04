package org.demo.security.bridge.web;

import org.demo.security.bridge.sso.DestinationChecker;
import org.demo.security.bridge.sso.SsoTokenExchange;
import org.demo.security.bridge.sso.SsoTokenExchange.SsoIdentity;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SsoCallbackController {

    private final SsoTokenExchange tokenExchange;
    private final DestinationChecker destinationChecker;

    public SsoCallbackController(SsoTokenExchange tokenExchange, DestinationChecker destinationChecker) {
        this.tokenExchange = tokenExchange;
        this.destinationChecker = destinationChecker;
    }

    @GetMapping("/sso/callback")
    public void callback(@RequestParam("code") String code,
                         @RequestParam("state") String state,
                         @RequestParam(value = "next", required = false) String next,
                         HttpServletRequest request,
                         HttpServletResponse response) throws IOException {
        SsoIdentity identity = tokenExchange.exchange(code, state, request.getSession(true));
        request.getSession().setAttribute("bridge.identity", identity);
        String destination = destinationChecker.check(next);
        response.sendRedirect(destination);
    }
}
