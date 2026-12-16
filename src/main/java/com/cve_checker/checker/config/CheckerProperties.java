package com.cve_checker.checker.config;

import java.nio.file.Path;
import java.time.Duration;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Getter
@Setter
@ConfigurationProperties(prefix = "checker")
public class CheckerProperties {
    private final Osv osv = new Osv();
    private final Nvd nvd = new Nvd();
    private final Cache cache = new Cache();
    private final Maven maven = new Maven();
    private Duration requestTimeout = Duration.ofSeconds(30);
    private int maxAttempts = 3;
    private int batchSize = 100;

    @Getter
    @Setter
    public static class Osv {
        private String baseUrl = "https://api.osv.dev";
    }

    @Getter
    @Setter
    public static class Nvd {
        private String baseUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";
        private String apiKey;
        private Duration requestDelay = Duration.ofMillis(6500);
    }

    @Getter
    @Setter
    public static class Maven {
        private String centralRepository = "https://repo.maven.apache.org/maven2/";
    }

    @Getter
    @Setter
    public static class Cache {
        private Path directory = Path.of(System.getProperty("user.home"), ".cache", "checker");
        private Duration ttl = Duration.ofHours(24);
    }
}
