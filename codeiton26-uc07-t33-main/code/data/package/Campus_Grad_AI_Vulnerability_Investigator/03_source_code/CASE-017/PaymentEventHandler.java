package com.example.training.notifications.handler;

import com.example.training.notifications.model.PaymentEvent;
import com.example.training.notifications.sender.NotificationSender;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class PaymentEventHandler {

    private static final Logger log = LoggerFactory.getLogger(PaymentEventHandler.class);

    private final NotificationSender sender;

    public PaymentEventHandler(NotificationSender sender) {
        this.sender = sender;
    }

    public void handle(PaymentEvent event) {
        log.info("Received payment event {}", event);
        switch (event.getStatus()) {
            case "CAPTURED" -> sender.sendReceipt(event);
            case "DECLINED" -> sender.sendDeclineNotice(event);
            default -> log.debug("No notification for status {} on event {}", event.getStatus(), event.getEventId());
        }
    }
}
