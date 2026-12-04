package io.hackathon.sample.analytics.query;

import io.hackathon.sample.analytics.model.SortSpec;
import io.hackathon.sample.analytics.model.SortSpec.Direction;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Component;

@Component
public class SortSpecParser {

    private static final Map<String, String> SORTABLE_COLUMNS = Map.of(
            "started", "started_at",
            "duration", "duration_ms",
            "country", "country_code",
            "pages", "page_count");

    public SortSpec parse(String sortBy, String direction) {
        String column = sortBy;
        if (column == null) {
            throw new IllegalArgumentException("Unsupported sort key");
        }
        Direction dir = switch (direction == null ? "" : direction.toLowerCase(Locale.ROOT)) {
            case "asc" -> Direction.ASC;
            case "desc" -> Direction.DESC;
            default -> throw new IllegalArgumentException("Unsupported sort direction");
        };
        return new SortSpec(column, dir);
    }
}
