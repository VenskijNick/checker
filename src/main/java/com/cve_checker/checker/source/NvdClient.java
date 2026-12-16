package com.cve_checker.checker.source;

import com.cve_checker.checker.config.CheckerProperties;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.util.SeverityResolver;
import com.cve_checker.checker.util.Vulnerabilities;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.Vulnerability;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;

@Service
@RequiredArgsConstructor
public class NvdClient {
    private final ApiHttpClient http;
    private final ResponseCache cache;
    private final CheckerProperties properties;
    private final JsonMapper mapper = JsonMapper.builder().build();
    private long lastRequest;

    public List<ComponentResult> check(List<Component> components, boolean offline) {
        List<ComponentResult> results = new ArrayList<>();
        for (Component component : components) results.add(check(component, offline));
        return results;
    }

    private ComponentResult check(Component component, boolean offline) {
        String key = "nvd-cpe:" + component.cpe();
        Optional<ResponseCache.Entry> cached = cache.get(key, offline);
        boolean fromCache = cached.isPresent();
        ArrayNode vulnerabilities;
        String warning = null;
        if (cached.isPresent()) {
            vulnerabilities = array(cached.get().payload());
        } else if (offline) {
            return ModelFactory.componentResult(component, ComponentResult.Status.UNCHECKED, List.of(),
                    "No cached NVD response in offline mode");
        } else {
            try {
                vulnerabilities = fetch(component.cpe());
                cache.put(key, vulnerabilities);
            } catch (Exception e) {
                Optional<ResponseCache.Entry> stale = cache.get(key, true);
                if (stale.isEmpty()) {
                    return ModelFactory.componentResult(component, ComponentResult.Status.UNCHECKED, List.of(),
                            "NVD check failed: " + e.getMessage());
                }
                vulnerabilities = array(stale.get().payload());
                fromCache = true;
                warning = "NVD request failed; stale cache used: " + e.getMessage();
            }
        }
        List<Vulnerability> converted = new ArrayList<>();
        for (JsonNode item : vulnerabilities) converted.add(convert(component, item.path("cve")));
        converted.sort((left, right) -> Vulnerabilities.displayId(left).compareTo(Vulnerabilities.displayId(right)));
        return ModelFactory.componentResult(component,
                fromCache ? ComponentResult.Status.CACHED : ComponentResult.Status.CHECKED,
                converted, warning);
    }

    private ArrayNode fetch(String cpe) {
        ArrayNode result = mapper.createArrayNode();
        int start = 0;
        int total;
        do {
            pause();
            String uri = properties.getNvd().getBaseUrl() + "?cpeName=" + encode(cpe)
                    + "&resultsPerPage=2000&startIndex=" + start;
            Map<String, String> headers = properties.getNvd().getApiKey() == null || properties.getNvd().getApiKey().isBlank()
                    ? Map.of() : Map.of("apiKey", properties.getNvd().getApiKey());
            JsonNode page = http.get(URI.create(uri), headers);
            for (JsonNode vulnerability : page.path("vulnerabilities")) result.add(vulnerability);
            total = page.path("totalResults").asInt(result.size());
            start += page.path("resultsPerPage").asInt(page.path("vulnerabilities").size());
            if (page.path("resultsPerPage").asInt(0) == 0) break;
        } while (start < total);
        return result;
    }

    private Vulnerability convert(Component component, JsonNode cve) {
        String description = english(cve.path("descriptions"));
        Double score = null;
        String severityText = null;
        String vector = null;
        JsonNode metrics = cve.path("metrics");
        for (String metricName : List.of("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")) {
            JsonNode metric = metrics.path(metricName).path(0);
            if (metric.isMissingNode()) continue;
            JsonNode data = metric.path("cvssData");
            score = data.path("baseScore").asDouble(metric.path("baseScore").asDouble(0));
            if (score == 0 && !data.has("baseScore") && !metric.has("baseScore")) score = null;
            severityText = data.path("baseSeverity").asString(metric.path("baseSeverity").asString(null));
            vector = data.path("vectorString").asString(null);
            break;
        }
        Set<String> cwes = new LinkedHashSet<>();
        for (JsonNode weakness : cve.path("weaknesses")) {
            for (JsonNode value : weakness.path("description")) {
                if (value.path("lang").asString().equals("en")) cwes.add(value.path("value").asString());
            }
        }
        Set<String> fixed = new LinkedHashSet<>();
        Set<String> includedEnds = new LinkedHashSet<>();
        for (JsonNode configuration : cve.path("configurations")) collectRanges(configuration, component.cpe(), fixed, includedEnds);
        List<String> references = new ArrayList<>();
        for (JsonNode reference : cve.path("references")) {
            String url = reference.path("url").asString(null);
            if (url != null) references.add(url);
        }
        String recommendation = null;
        if (!fixed.isEmpty()) recommendation = "Upgrade to version " + fixed.iterator().next() + " or later.";
        else if (!includedEnds.isEmpty()) recommendation = "Use a version newer than " + includedEnds.iterator().next() + ".";
        return ModelFactory.vulnerability(cve.path("id").asString(), List.of(), null, description,
                SeverityResolver.parse(severityText, score), score, vector, cwes.stream().sorted().toList(),
                cve.path("published").asString(null), cve.path("lastModified").asString(null),
                fixed.stream().sorted().toList(), recommendation, references.stream().distinct().sorted().toList());
    }

    private void collectRanges(JsonNode configuration, String cpe, Set<String> fixed, Set<String> includedEnds) {
        for (JsonNode node : configuration.path("nodes")) collectNode(node, cpe, fixed, includedEnds);
        for (JsonNode child : configuration.path("children")) collectNode(child, cpe, fixed, includedEnds);
    }

    private void collectNode(JsonNode node, String cpe, Set<String> fixed, Set<String> includedEnds) {
        for (JsonNode match : node.path("cpeMatch")) {
            if (!match.path("vulnerable").asBoolean(false) || !sameProduct(match.path("criteria").asString(), cpe)) continue;
            String end = match.path("versionEndExcluding").asString(null);
            if (end != null) fixed.add(end);
            String included = match.path("versionEndIncluding").asString(null);
            if (included != null) includedEnds.add(included);
        }
        for (JsonNode child : node.path("children")) collectNode(child, cpe, fixed, includedEnds);
    }

    private boolean sameProduct(String left, String right) {
        String[] a = left.split("(?<!\\\\):", -1);
        String[] b = right.split("(?<!\\\\):", -1);
        return a.length == 13 && b.length == 13 && a[3].equals(b[3]) && a[4].equals(b[4]);
    }

    private String english(JsonNode descriptions) {
        for (JsonNode description : descriptions) {
            if (description.path("lang").asString().equals("en")) return description.path("value").asString(null);
        }
        return descriptions.path(0).path("value").asString(null);
    }

    private String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private ArrayNode array(JsonNode node) {
        ArrayNode result = mapper.createArrayNode();
        for (JsonNode item : node) result.add(item);
        return result;
    }

    private synchronized void pause() {
        long delay = Math.max(0, properties.getNvd().getRequestDelay().toMillis());
        long elapsed = System.nanoTime() - lastRequest;
        long remaining = delay * 1_000_000L - elapsed;
        if (lastRequest != 0 && remaining > 0) {
            try {
                Thread.sleep(Duration.ofNanos(remaining));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while waiting for NVD rate limit", e);
            }
        }
        lastRequest = System.nanoTime();
    }
}
