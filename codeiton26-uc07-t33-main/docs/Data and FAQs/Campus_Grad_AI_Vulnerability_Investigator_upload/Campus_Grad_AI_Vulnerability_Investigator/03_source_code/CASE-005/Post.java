package com.example.training.forum.model;

import java.time.Instant;

public record Post(long id, String author, String body, Instant createdAt) {
}
