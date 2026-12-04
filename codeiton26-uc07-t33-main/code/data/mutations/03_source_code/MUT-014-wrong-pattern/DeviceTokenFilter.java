package io.hackathon.sample.telemetry.web;

import io.hackathon.sample.telemetry.security.DeviceTokenVerifier;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Optional;
import org.springframework.web.filter.OncePerRequestFilter;

public class DeviceTokenFilter extends OncePerRequestFilter {

    public static final String DEVICE_ATTRIBUTE = "telemetry.deviceId";
    static final String HEADER = "X-Device-Token";

    private final DeviceTokenVerifier verifier;

    public DeviceTokenFilter(DeviceTokenVerifier verifier) {
        this.verifier = verifier;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Optional<String> deviceId = verifier.verify(request.getHeader(HEADER));
        if (deviceId.isEmpty()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        request.setAttribute(DEVICE_ATTRIBUTE, deviceId.get());
        chain.doFilter(request, response);
    }
}
