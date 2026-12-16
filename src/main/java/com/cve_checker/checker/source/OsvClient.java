package com.cve_checker.checker.source;

import com.cve_checker.checker.config.CheckerProperties;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.Vulnerability;
import com.cve_checker.checker.util.Components;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.util.Vulnerabilities;
import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

@Service
@RequiredArgsConstructor
public class OsvClient {
    private final ApiHttpClient http;
    private final ResponseCache cache;
    private final CheckerProperties properties;
    private final OsvVulnerabilityMapper vulnerabilityMapper;
    private final JsonMapper mapper = JsonMapper.builder().build();

    public List<ComponentResult> check(List<Component> components, boolean offline) {
        Map<String, QueryState> states = new LinkedHashMap<>();
        List<QueryState> pending = new ArrayList<>();
        for (Component component : components) {
            QueryState state = new QueryState(component);
            states.put(Components.identity(component), state);
            Optional<ResponseCache.Entry> cached = cache.get(queryKey(component), offline);
            if (cached.isPresent()) {
                state.vulnerabilities = asArray(cached.get().payload());
                state.cached = true;
            } else if (offline) {
                state.error = "No cached OSV response in offline mode";
            } else {
                pending.add(state);
            }
        }
        int batchSize = Math.max(1, properties.getBatchSize());
        for (int start = 0; start < pending.size(); start += batchSize) {
            queryBatch(pending.subList(start, Math.min(start + batchSize, pending.size())));
        }
        Map<String, JsonNode> details = new LinkedHashMap<>();
        Map<String, String> detailErrors = new HashMap<>();
        for (QueryState state : states.values()) {
            loadDetails(state, details, detailErrors, offline);
        }
        return states.values().stream().map(state -> toResult(state, details, detailErrors)).toList();
    }

    private void loadDetails(QueryState state, Map<String, JsonNode> details,
            Map<String, String> errors, boolean offline) {
        if (state.vulnerabilities == null) return;
        for (JsonNode vulnerability : state.vulnerabilities) {
            String id = vulnerability.path("id").asString(null);
            if (id == null || details.containsKey(id)) continue;
            try {
                details.put(id, loadDetail(id, offline));
            } catch (Exception e) {
                errors.put(id, e.getMessage());
            }
        }
    }

    private void queryBatch(List<QueryState> batch) {
        ObjectNode body = mapper.createObjectNode();
        ArrayNode queries = body.putArray("queries");
        for (QueryState state : batch) queries.add(query(state.component, null));
        try {
            JsonNode response = http.post(URI.create(properties.getOsv().getBaseUrl() + "/v1/querybatch"), body);
            ArrayNode results = response.withArray("results");
            for (int i = 0; i < batch.size(); i++) {
                QueryState state = batch.get(i);
                JsonNode result = results.path(i);
                ArrayNode vulnerabilities = asArray(result.path("vulns"));
                String token = result.path("next_page_token").asString(null);
                while (token != null && !token.isBlank()) {
                    JsonNode page = http.post(URI.create(properties.getOsv().getBaseUrl() + "/v1/query"),
                            query(state.component, token));
                    for (JsonNode vulnerability : page.path("vulns")) vulnerabilities.add(vulnerability);
                    token = page.path("next_page_token").asString(null);
                }
                state.vulnerabilities = vulnerabilities;
                cache.put(queryKey(state.component), vulnerabilities);
            }
        } catch (Exception e) {
            for (QueryState state : batch) useStaleCache(state, e);
        }
    }

    private void useStaleCache(QueryState state, Exception exception) {
        Optional<ResponseCache.Entry> stale = cache.get(queryKey(state.component), true);
        if (stale.isPresent()) {
            state.vulnerabilities = asArray(stale.get().payload());
            state.cached = true;
            state.warning = "OSV request failed; stale cache used: " + exception.getMessage();
        } else {
            state.error = exception.getMessage();
        }
    }

    private ObjectNode query(Component component, String pageToken) {
        ObjectNode query = mapper.createObjectNode();
        ObjectNode packageNode = query.putObject("package");
        packageNode.put("ecosystem", component.ecosystem().apiName());
        packageNode.put("name", component.name());
        query.put("version", component.version());
        if (pageToken != null) query.put("page_token", pageToken);
        return query;
    }

    private JsonNode loadDetail(String id, boolean offline) {
        String key = "osv-vulnerability:" + id;
        Optional<ResponseCache.Entry> cached = cache.get(key, offline);
        if (cached.isPresent()) return cached.get().payload();
        if (offline) throw new IllegalStateException("No cached OSV details for " + id);
        try {
            JsonNode detail = http.get(URI.create(properties.getOsv().getBaseUrl() + "/v1/vulns/" + id), Map.of());
            cache.put(key, detail);
            return detail;
        } catch (Exception e) {
            Optional<ResponseCache.Entry> stale = cache.get(key, true);
            if (stale.isPresent()) return stale.get().payload();
            throw e;
        }
    }

    private ComponentResult toResult(QueryState state, Map<String, JsonNode> details, Map<String, String> errors) {
        if (state.vulnerabilities == null) {
            return ModelFactory.componentResult(state.component, ComponentResult.Status.UNCHECKED, List.of(),
                    "OSV check failed: " + state.error);
        }
        Map<String, Vulnerability> vulnerabilities = new LinkedHashMap<>();
        List<String> messages = new ArrayList<>();
        if (state.warning != null) messages.add(state.warning);
        for (JsonNode item : state.vulnerabilities) {
            String id = item.path("id").asString(null);
            JsonNode detail = details.get(id);
            if (detail == null) {
                messages.add("Cannot load " + id + ": " + errors.get(id));
                continue;
            }
            if (detail.path("withdrawn").asString(null) != null) continue;
            Vulnerability converted = vulnerabilityMapper.convert(state.component, detail);
            vulnerabilities.merge(Vulnerabilities.displayId(converted), converted, vulnerabilityMapper::merge);
        }
        ComponentResult.Status status = messages.size() > (state.warning == null ? 0 : 1)
                ? ComponentResult.Status.UNCHECKED
                : state.cached ? ComponentResult.Status.CACHED : ComponentResult.Status.CHECKED;
        List<Vulnerability> sorted = vulnerabilities.values().stream()
                .sorted(Comparator.comparing(Vulnerabilities::displayId)).toList();
        return ModelFactory.componentResult(state.component, status, sorted,
                messages.isEmpty() ? null : String.join("; ", messages));
    }

    private String queryKey(Component component) {
        return "osv-query:" + component.ecosystem().apiName() + ":" + component.name() + "@" + component.version();
    }

    private ArrayNode asArray(JsonNode node) {
        ArrayNode result = mapper.createArrayNode();
        if (node != null) for (JsonNode item : node) result.add(item);
        return result;
    }

    @RequiredArgsConstructor
    private static class QueryState {
        private final Component component;
        private ArrayNode vulnerabilities;
        private boolean cached;
        private String error;
        private String warning;
    }
}
