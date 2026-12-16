package com.cve_checker.checker.source;

import com.cve_checker.checker.exception.CheckerException;
import com.cve_checker.checker.config.CheckerProperties;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Service
public class ApiHttpClient {
    private final HttpClient client;
    private final CheckerProperties properties;
    private final JsonMapper mapper = JsonMapper.builder().build();

    public ApiHttpClient(CheckerProperties properties) {
        this.properties = properties;
        this.client = HttpClient.newBuilder().connectTimeout(properties.getRequestTimeout())
                .followRedirects(HttpClient.Redirect.NORMAL).build();
    }

    public JsonNode get(URI uri, Map<String, String> headers) {
        HttpRequest.Builder builder = request(uri, headers).GET();
        return execute(builder.build());
    }

    public JsonNode post(URI uri, JsonNode body) {
        HttpRequest.Builder builder = request(uri, Map.of())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()));
        return execute(builder.build());
    }

    private HttpRequest.Builder request(URI uri, Map<String, String> headers) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri).timeout(properties.getRequestTimeout())
                .header("Accept", "application/json").header("User-Agent", "cve-checker/0.0.1");
        headers.forEach(builder::header);
        return builder;
    }

    private JsonNode execute(HttpRequest request) {
        Exception last = null;
        int attempts = Math.max(1, properties.getMaxAttempts());
        for (int attempt = 1; attempt <= attempts; attempt++) {
            try {
                HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() >= 200 && response.statusCode() < 300) {
                    return mapper.readTree(response.body());
                }
                last = new CheckerException("HTTP " + response.statusCode() + " from " + request.uri()
                        + responseBody(response.body()));
                if (!retryable(response.statusCode()) || attempt == attempts) break;
                sleep(retryDelay(response, attempt));
            } catch (IOException e) {
                last = e;
                if (attempt == attempts) break;
                sleep(Duration.ofMillis(500L * attempt * attempt));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new CheckerException("HTTP request interrupted: " + request.uri(), e);
            }
        }
        throw new CheckerException("Request failed after " + attempts + " attempt(s): " + request.uri()
                + (last == null ? "" : " (" + last.getMessage() + ")"), last);
    }

    private boolean retryable(int status) {
        return status == 429 || status == 408 || status >= 500;
    }

    private Duration retryDelay(HttpResponse<?> response, int attempt) {
        String header = response.headers().firstValue("Retry-After").orElse(null);
        if (header != null) {
            try { return Duration.ofSeconds(Math.max(0, Long.parseLong(header))); }
            catch (NumberFormatException ignored) { }
        }
        return Duration.ofMillis(Math.min(10_000, 500L * attempt * attempt));
    }

    private String responseBody(String body) {
        if (body == null || body.isBlank()) return "";
        String compact = body.replaceAll("\\s+", " ");
        return ": " + compact.substring(0, Math.min(compact.length(), 300));
    }

    private void sleep(Duration duration) {
        try {
            if (!duration.isZero() && !duration.isNegative()) Thread.sleep(duration);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CheckerException("Interrupted while waiting to retry HTTP request", e);
        }
    }
}
