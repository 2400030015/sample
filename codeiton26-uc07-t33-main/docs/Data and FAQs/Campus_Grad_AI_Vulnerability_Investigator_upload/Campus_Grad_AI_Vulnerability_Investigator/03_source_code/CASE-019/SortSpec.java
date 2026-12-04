package io.hackathon.sample.analytics.model;

public record SortSpec(String column, Direction direction) {

    public enum Direction {
        ASC, DESC
    }
}
