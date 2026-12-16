package com.cve_checker.checker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.cli.CheckerCli;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.Severity;
import com.cve_checker.checker.model.Vulnerability;
import com.cve_checker.checker.report.MarkdownReportWriter;
import com.cve_checker.checker.scanner.ProjectDiscovery;
import com.cve_checker.checker.source.VulnerabilityScanner;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.DefaultApplicationArguments;

class CheckerCliTest {
    private final ProjectDiscovery discovery = mock(ProjectDiscovery.class);
    private final VulnerabilityScanner scanner = mock(VulnerabilityScanner.class);
    private final CheckerCli cli = new CheckerCli(discovery, scanner, new MarkdownReportWriter());
    private final Component component = ModelFactory.packageComponent(Ecosystem.NPM, "demo", "1.0.0", "package-lock.json");

    @Test
    void writesReportAndReturnsThresholdExitCode(@TempDir Path directory) throws Exception {
        Path report = directory.resolve("report.md");
        Vulnerability vulnerability = ModelFactory.vulnerability("GHSA-x", List.of("CVE-2024-0001"), "Bad [input]", null,
                Severity.HIGH, 8.1, null, List.of(), null, null, List.of("1.1.0"), null,
                List.of("https://example.com/fix"));
        when(discovery.discover(any(), any(), anyBoolean())).thenReturn(ModelFactory.discoveryResult(List.of(component), List.of()));
        when(scanner.check(any(), anyBoolean())).thenReturn(List.of(ModelFactory.componentResult(component,
                ComponentResult.Status.CHECKED, List.of(vulnerability), null)));
        int code = cli.run(new DefaultApplicationArguments("--project=.", "--fail-on=HIGH", "--report=" + report));
        assertThat(code).isEqualTo(1);
        String markdown = Files.readString(report);
        assertThat(markdown).contains("CVE-2024-0001", "1.1.0", "Bad \\[input\\]", "https://example.com/fix");
    }

    @Test
    void incompleteScanReturnsTwoAndStillWritesReport(@TempDir Path directory) throws Exception {
        Path report = directory.resolve("report.md");
        when(discovery.discover(any(), any(), anyBoolean())).thenReturn(ModelFactory.discoveryResult(List.of(component), List.of()));
        when(scanner.check(any(), anyBoolean())).thenReturn(List.of(ModelFactory.componentResult(component,
                ComponentResult.Status.UNCHECKED, List.of(), "network unavailable")));
        int code = cli.run(new DefaultApplicationArguments("--project=.", "--report=" + report));
        assertThat(code).isEqualTo(2);
        assertThat(Files.readString(report)).contains("Unchecked Components", "network unavailable");
    }

    @Test
    void validatesInputAndHelp() {
        assertThat(cli.run(new DefaultApplicationArguments())).isEqualTo(2);
        assertThat(cli.run(new DefaultApplicationArguments("--unknown=x"))).isEqualTo(2);
        assertThat(cli.run(new DefaultApplicationArguments("--help"))).isZero();
    }
}
