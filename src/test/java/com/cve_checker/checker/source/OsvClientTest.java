package com.cve_checker.checker.source;

import static org.assertj.core.api.Assertions.assertThat;

import com.cve_checker.checker.config.CheckerProperties;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.util.Vulnerabilities;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.Severity;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class OsvClientTest {
    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) server.stop(0);
    }

    @Test
    void queriesDetailsDeduplicatesAliasesAndUsesOfflineCache(@TempDir Path directory) throws Exception {
        server = HttpServer.create(new InetSocketAddress(0), 0);
        server.createContext("/v1/querybatch", exchange -> {
            String request = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            assertThat(request).contains("log4j-core").contains("2.14.1");
            respond(exchange, """
                    {"results":[{"vulns":[{"id":"GHSA-xxxx"},{"id":"CVE-2021-44228"}]}]}
                    """);
        });
        server.createContext("/v1/vulns/GHSA-xxxx", exchange -> respond(exchange, detail("GHSA-xxxx")));
        server.createContext("/v1/vulns/CVE-2021-44228", exchange -> respond(exchange, detail("CVE-2021-44228")));
        server.start();
        CheckerProperties properties = properties(directory);
        OsvClient client = new OsvClient(new ApiHttpClient(properties), new ResponseCache(properties), properties, new OsvVulnerabilityMapper());
        Component component = ModelFactory.packageComponent(Ecosystem.MAVEN,
                "org.apache.logging.log4j:log4j-core", "2.14.1", "test");
        List<ComponentResult> results = client.check(List.of(component), false);
        assertThat(results).singleElement().satisfies(result -> {
            assertThat(result.status()).isEqualTo(ComponentResult.Status.CHECKED);
            assertThat(result.vulnerabilities()).hasSize(1);
            assertThat(Vulnerabilities.displayId(result.vulnerabilities().get(0))).isEqualTo("CVE-2021-44228");
            assertThat(result.vulnerabilities().get(0).fixedVersions()).contains("2.15.0");
            assertThat(result.vulnerabilities().get(0).severity()).isEqualTo(Severity.CRITICAL);
            assertThat(result.vulnerabilities().get(0).score()).isEqualTo(9.8);
        });
        server.stop(0);
        server = null;
        OsvClient offline = new OsvClient(new ApiHttpClient(properties), new ResponseCache(properties), properties, new OsvVulnerabilityMapper());
        assertThat(offline.check(List.of(component), true)).singleElement()
                .extracting(ComponentResult::status).isEqualTo(ComponentResult.Status.CACHED);
    }

    private CheckerProperties properties(Path directory) {
        CheckerProperties properties = new CheckerProperties();
        properties.getCache().setDirectory(directory);
        properties.getOsv().setBaseUrl("http://localhost:" + server.getAddress().getPort());
        return properties;
    }

    private String detail(String id) {
        return """
                {"id":"%s","aliases":["GHSA-xxxx","CVE-2021-44228"],"summary":"Remote code execution",
                "details":"Vulnerable JNDI lookup","database_specific":{"severity":"CRITICAL"},
                "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},
                "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"2.15.0"}]}]}],
                "references":[{"type":"ADVISORY","url":"https://example.com/advisory"}]}
                """.formatted(id);
    }

    private void respond(com.sun.net.httpserver.HttpExchange exchange, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
