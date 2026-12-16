package com.cve_checker.checker.cli;

import com.cve_checker.checker.exception.CheckerException;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.DiscoveryResult;
import com.cve_checker.checker.model.ScanReport;
import com.cve_checker.checker.model.Severity;
import com.cve_checker.checker.report.MarkdownReportWriter;
import com.cve_checker.checker.scanner.ProjectDiscovery;
import com.cve_checker.checker.source.VulnerabilityScanner;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.ApplicationArguments;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class CheckerCli {
    private static final Set<String> OPTIONS = Set.of("infrastructure", "project", "report", "offline", "fail-on", "help");
    private final ProjectDiscovery discovery;
    private final VulnerabilityScanner vulnerabilityScanner;
    private final MarkdownReportWriter reportWriter;

    public int run(ApplicationArguments arguments) {
        try {
            validateOptions(arguments);
            if (arguments.containsOption("help")) {
                printHelp();
                return 0;
            }
            List<String> infrastructureValues = values(arguments, "infrastructure");
            if (infrastructureValues.size() > 1) throw new CheckerException("--infrastructure can be specified only once");
            Path infrastructure = infrastructureValues.isEmpty() ? null : Path.of(infrastructureValues.get(0));
            List<Path> projects = values(arguments, "project").stream().map(Path::of).toList();
            if (infrastructure == null && projects.isEmpty()) {
                throw new CheckerException("Specify --infrastructure=<file> and/or --project=<directory>");
            }
            String reportValue = values(arguments, "report").stream().findFirst().orElse("vulnerability-report.md");
            Path reportPath = Path.of(reportValue);
            boolean offline = arguments.containsOption("offline");
            Severity failOn = parseFailOn(values(arguments, "fail-on").stream().findFirst().orElse("NONE"));

            DiscoveryResult discovered = discovery.discover(infrastructure, projects, offline);
            ScanReport report = ModelFactory.scanReport(Instant.now(), offline,
                    vulnerabilityScanner.check(discovered.components(), offline), discovered.issues());
            reportWriter.write(report, reportPath);
            long vulnerabilities = report.results().stream().mapToLong(result -> result.vulnerabilities().size()).sum();
            long unchecked = report.results().stream().filter(result -> result.status() == ComponentResult.Status.UNCHECKED).count();
            System.out.println("Scanned " + report.results().size() + " component(s); found " + vulnerabilities
                    + " vulnerability record(s); unchecked: " + unchecked + ".");
            System.out.println("Report: " + reportPath.toAbsolutePath().normalize());
            boolean incomplete = unchecked > 0 || !report.issues().isEmpty();
            if (incomplete) return 2;
            if (failOn != null && report.results().stream().flatMap(result -> result.vulnerabilities().stream())
                    .anyMatch(vulnerability -> vulnerability.severity().rank() >= failOn.rank())) return 1;
            return 0;
        } catch (CheckerException | IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            System.err.println("Run checker --help for usage.");
            return 2;
        } catch (Exception e) {
            System.err.println("Unexpected error: " + e.getMessage());
            return 2;
        }
    }

    private Severity parseFailOn(String value) {
        if (value.equalsIgnoreCase("NONE")) return null;
        try {
            return Severity.valueOf(value.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new CheckerException("--fail-on must be NONE, LOW, MEDIUM, HIGH or CRITICAL");
        }
    }

    private void validateOptions(ApplicationArguments arguments) {
        for (String option : arguments.getOptionNames()) {
            if (!OPTIONS.contains(option) && !option.startsWith("checker.") && !option.startsWith("spring.")
                    && !option.startsWith("logging.")) {
                throw new CheckerException("Unknown option --" + option);
            }
        }
        if (!arguments.getNonOptionArgs().isEmpty()) {
            throw new CheckerException("Unexpected arguments: " + String.join(" ", arguments.getNonOptionArgs()));
        }
    }

    private List<String> values(ApplicationArguments arguments, String name) {
        List<String> values = arguments.getOptionValues(name);
        if (values == null) return List.of();
        if (values.stream().anyMatch(value -> value == null || value.isBlank())) {
            throw new CheckerException("--" + name + " requires a value");
        }
        return values;
    }

    private void printHelp() {
        System.out.println("""
                checker - deterministic CVE scanner

                Usage:
                  checker --infrastructure=<infrastructure.json|yaml> [--project=<directory>] [options]
                  checker --project=<directory> [--project=<another-directory>] [options]

                Options:
                  --infrastructure=<path>  JSON or YAML file with package/CPE components
                  --project=<path>         Project directory; may be repeated
                  --report=<path>          Markdown report (default: vulnerability-report.md)
                  --offline                Use cached API responses only
                  --fail-on=<level>        NONE, LOW, MEDIUM, HIGH or CRITICAL (default: NONE)
                  --help                   Show this help

                Exit codes: 0 - complete scan, 1 - fail-on threshold reached, 2 - incomplete scan or error.
                """);
    }
}
