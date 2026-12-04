package com.example.training.notifications.model;

import com.example.training.notifications.util.SensitiveDataMasker;
import java.math.BigDecimal;

public class PaymentEvent {

    private String eventId;
    private String status;
    private String cardNumber;
    private String cardholderEmail;
    private BigDecimal amount;
    private String currency;

    public String getEventId() { return eventId; }
    public void setEventId(String eventId) { this.eventId = eventId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getCardNumber() { return cardNumber; }
    public void setCardNumber(String cardNumber) { this.cardNumber = cardNumber; }
    public String getCardholderEmail() { return cardholderEmail; }
    public void setCardholderEmail(String cardholderEmail) { this.cardholderEmail = cardholderEmail; }
    public BigDecimal getAmount() { return amount; }
    public void setAmount(BigDecimal amount) { this.amount = amount; }
    public String getCurrency() { return currency; }
    public void setCurrency(String currency) { this.currency = currency; }

    @Override
    public String toString() {
        return "PaymentEvent{eventId=" + eventId
                + ", status=" + status
                + ", card=" + cardNumber
                + ", email=" + SensitiveDataMasker.maskEmail(cardholderEmail)
                + ", amount=" + amount + " " + currency + "}";
    }
}
