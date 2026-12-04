package io.hackathon.sample.telemetry.config;

import io.hackathon.sample.telemetry.security.DeviceTokenVerifier;
import io.hackathon.sample.telemetry.web.DeviceTokenFilter;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

@Configuration
public class IngestSecurityConfig {

    @Bean
    public DeviceTokenVerifier deviceTokenVerifier(@Value("${telemetry.token.hmac-key}") String key,
                                                   @Value("${telemetry.token.max-skew-seconds:30}") long skew) {
        return new DeviceTokenVerifier(key.getBytes(StandardCharsets.UTF_8), skew, Clock.systemUTC());
    }

    @Bean
    public FilterRegistrationBean<DeviceTokenFilter> deviceTokenFilter(DeviceTokenVerifier verifier) {
        FilterRegistrationBean<DeviceTokenFilter> registration =
                new FilterRegistrationBean<>(new DeviceTokenFilter(verifier));
        registration.addUrlPatterns("/admin/*");
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        registration.setName("deviceTokenFilter");
        return registration;
    }
}
