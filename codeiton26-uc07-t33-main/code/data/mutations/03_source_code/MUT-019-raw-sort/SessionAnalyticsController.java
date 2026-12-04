package io.hackathon.sample.analytics.web;

import io.hackathon.sample.analytics.model.SessionRow;
import io.hackathon.sample.analytics.service.SessionQueryService;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/analytics")
public class SessionAnalyticsController {

    private final SessionQueryService queryService;

    public SessionAnalyticsController(SessionQueryService queryService) {
        this.queryService = queryService;
    }

    @GetMapping("/sessions")
    public ResponseEntity<List<SessionRow>> sessions(
            @RequestParam(value = "sortBy", defaultValue = "started") String sortBy,
            @RequestParam(value = "direction", defaultValue = "desc") String direction,
            @RequestParam(value = "page", defaultValue = "0") int page,
            @RequestParam(value = "size", defaultValue = "50") int size) {
        return ResponseEntity.ok(queryService.listSessions(sortBy, direction, page, size));
    }
}
