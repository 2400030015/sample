package com.example.training.warehouse.feed;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class UpstreamFeedClient {

    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final String feedUrl;
    private final String apiToken;

    public UpstreamFeedClient(@Value("${warehouse.feed.url}") String feedUrl,
                              @Value("${warehouse.feed.api-token}") String apiToken) {
        this.feedUrl = feedUrl;
        this.apiToken = apiToken;
    }

    public String fetchSnapshot() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(feedUrl + "/snapshot"))
                .header("Authorization", "Bearer " + apiToken)
                .timeout(Duration.ofSeconds(20))
                .GET()
                .build();
        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IllegalStateException("Feed returned HTTP " + response.statusCode());
        }
        return response.body();
    }
}
