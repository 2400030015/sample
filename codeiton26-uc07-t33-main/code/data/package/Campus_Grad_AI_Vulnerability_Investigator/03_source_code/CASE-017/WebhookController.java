package com.example.training.notifications.web;

import com.example.training.notifications.handler.PaymentEventHandler;
import com.example.training.notifications.model.PaymentEvent;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class WebhookController {

    private final PaymentEventHandler handler;

    public WebhookController(PaymentEventHandler handler) {
        this.handler = handler;
    }

    @PostMapping("/webhooks/payment-events")
    public ResponseEntity<Void> receive(@RequestBody PaymentEvent event) {
        handler.handle(event);
        return ResponseEntity.accepted().build();
    }
}
