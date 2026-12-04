package com.example.training.notifications.sender;

import com.example.training.notifications.model.PaymentEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class NotificationSender {

    private static final Logger log = LoggerFactory.getLogger(NotificationSender.class);

    private final MailGateway mailGateway;

    public NotificationSender(MailGateway mailGateway) {
        this.mailGateway = mailGateway;
    }

    public void sendReceipt(PaymentEvent event) {
        mailGateway.send(event.getCardholderEmail(), "Payment received",
                "We received your payment of " + event.getAmount() + " " + event.getCurrency() + ".");
        log.info("Receipt queued for event {}", event.getEventId());
    }

    public void sendDeclineNotice(PaymentEvent event) {
        mailGateway.send(event.getCardholderEmail(), "Payment declined",
                "Your payment of " + event.getAmount() + " " + event.getCurrency() + " was declined.");
        log.info("Decline notice queued for event {}", event.getEventId());
    }

    public interface MailGateway {
        void send(String to, String subject, String body);
    }
}
