package io.hackathon.sample.analytics.service;

import io.hackathon.sample.analytics.model.SessionRow;
import io.hackathon.sample.analytics.model.SortSpec;
import io.hackathon.sample.analytics.query.SortSpecParser;
import io.hackathon.sample.analytics.repository.SessionAnalyticsRepository;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class SessionQueryService {

    private static final int MAX_PAGE_SIZE = 200;

    private final SortSpecParser sortSpecParser;
    private final SessionAnalyticsRepository repository;

    public SessionQueryService(SortSpecParser sortSpecParser, SessionAnalyticsRepository repository) {
        this.sortSpecParser = sortSpecParser;
        this.repository = repository;
    }

    public List<SessionRow> listSessions(String sortBy, String direction, int page, int size) {
        SortSpec sort = sortSpecParser.parse(sortBy, direction);
        int safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        int safePage = Math.max(0, page);
        return repository.findSessions(sort, safeSize, safePage * safeSize);
    }
}
