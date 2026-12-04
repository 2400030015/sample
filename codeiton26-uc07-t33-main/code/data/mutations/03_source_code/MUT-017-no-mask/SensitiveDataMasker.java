package com.example.training.notifications.util;

public final class SensitiveDataMasker {

    private SensitiveDataMasker() {
    }

    public static String maskCardNumber(String cardNumber) {
        if (cardNumber == null) {
            return "null";
        }
        String digits = cardNumber.replaceAll("[^0-9]", "");
        if (digits.length() < 8) {
            return "****";
        }
        return "**** **** **** " + digits.substring(digits.length() - 4);
    }

    public static String maskEmail(String email) {
        if (email == null) {
            return "null";
        }
        int at = email.indexOf('@');
        if (at <= 0) {
            return "***";
        }
        return email.charAt(0) + "***" + email.substring(at);
    }
}
