package com.cve_checker.checker.source;

import static org.assertj.core.api.Assertions.assertThat;

import com.cve_checker.checker.config.CheckerProperties;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.Severity;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class NvdClientTest {
    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) server.stop(0);
    }

    @Test
    void followsPaginationAndExtractsCvssCweAndFixedVersion(@TempDir Path directory) throws Exception {
        AtomicInteger requests = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress(0), 0);
        server.createContext("/rest/json/cves/2.0", exchange -> {
            int page = requests.getAndIncrement();
            assertThat(exchange.getRequestURI().getQuery()).contains("cpeName=");
            String body = page == 0
                    ? "{\"totalResults\":2,\"resultsPerPage\":1,\"vulnerabilities\":[{\"cve\":" + cve("CVE-2023-0001") + "}]}"
                    : "{\"totalResults\":2,\"resultsPerPage\":1,\"vulnerabilities\":[{\"cve\":" + cve("CVE-2023-0002") + "}]}";
            respond(exchange, body);
        });
        server.start();
        CheckerProperties properties = new CheckerProperties();
        properties.getCache().setDirectory(directory);
        properties.getNvd().setBaseUrl("http://localhost:" + server.getAddress().getPort() + "/rest/json/cves/2.0");
        properties.getNvd().setRequestDelay(Duration.ZERO);
        NvdClient client = new NvdClient(new ApiHttpClient(properties), new ResponseCache(properties), properties);
        Component component = ModelFactory.cpeComponent("nginx", "1.24.0",
                "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*", "test");
        List<ComponentResult> results = client.check(List.of(component), false);
        assertThat(requests).hasValue(2);
        assertThat(results).singleElement().satisfies(result -> {
            assertThat(result.vulnerabilities()).hasSize(2);
            assertThat(result.vulnerabilities().get(0).severity()).isEqualTo(Severity.CRITICAL);
            assertThat(result.vulnerabilities().get(0).fixedVersions()).contains("1.25.0");
            assertThat(result.vulnerabilities().get(0).cwes()).contains("CWE-787");
            assertThat(result.vulnerabilities().get(0).recommendation()).contains("1.25.0");
        });
    }

    private String cve(String id) {
        return """
                {"id":"%s","published":"2023-01-01T00:00:00.000","lastModified":"2023-01-02T00:00:00.000",
                "descriptions":[{"lang":"en","value":"Buffer overflow"}],
                "metrics":{"cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
                "weaknesses":[{"description":[{"lang":"en","value":"CWE-787"}]}],
                "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,
                "criteria":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*","versionEndExcluding":"1.25.0"}]}]}],
                "references":[{"url":"https://example.com/nginx-fix"}]}
                """.formatted(id);
    }

    private void respond(com.sun.net.httpserver.HttpExchange exchange, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
