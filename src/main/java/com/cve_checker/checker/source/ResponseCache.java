package com.cve_checker.checker.source;

import com.cve_checker.checker.config.CheckerProperties;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

@Service
@RequiredArgsConstructor
public class ResponseCache {
    private final CheckerProperties properties;
    private final JsonMapper mapper = JsonMapper.builder().build();

    public Optional<Entry> get(String key, boolean allowStale) {
        Path path = path(key);
        if (!Files.isRegularFile(path)) return Optional.empty();
        try {
            JsonNode root = mapper.readTree(path.toFile());
            Instant created = Instant.parse(root.path("createdAt").asString());
            boolean stale = Duration.between(created, Instant.now()).compareTo(properties.getCache().getTtl()) > 0;
            if (stale && !allowStale) return Optional.empty();
            return Optional.of(new Entry(root.path("payload"), stale));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    public void put(String key, JsonNode payload) {
        try {
            Files.createDirectories(directory());
            ObjectNode root = mapper.createObjectNode();
            root.put("createdAt", Instant.now().toString());
            root.set("payload", payload);
            Path target = path(key);
            Path temporary = Files.createTempFile(directory(), "cache-", ".tmp");
            mapper.writeValue(temporary.toFile(), root);
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception ignored) {
            // A cache write must not discard a successful scan result.
        }
    }

    private Path directory() {
        return properties.getCache().getDirectory().resolve("responses");
    }

    private Path path(String key) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return directory().resolve(HexFormat.of().formatHex(digest.digest(key.getBytes(StandardCharsets.UTF_8))) + ".json");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public record Entry(JsonNode payload, boolean stale) {}
}
