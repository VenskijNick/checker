package com.cve_checker.checker.report;

import com.cve_checker.checker.exception.CheckerException;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.ScanIssue;
import com.cve_checker.checker.model.ScanReport;
import com.cve_checker.checker.model.Severity;
import com.cve_checker.checker.model.Vulnerability;
import com.cve_checker.checker.util.Components;
import com.cve_checker.checker.util.Vulnerabilities;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.springframework.stereotype.Service;

@Service
public class MarkdownReportWriter {
    public void write(ScanReport report, Path path) {
        String markdown = render(report);
        try {
            Path target = path.toAbsolutePath().normalize();
            if (target.getParent() != null) Files.createDirectories(target.getParent());
            Path temporary = Files.createTempFile(target.getParent(), "checker-", ".md.tmp");
            Files.writeString(temporary, markdown, StandardCharsets.UTF_8);
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception e) {
            throw new CheckerException("Cannot write report to " + path + ": " + e.getMessage(), e);
        }
    }

    public String render(ScanReport report) {
        StringBuilder out = new StringBuilder();
        out.append("# Vulnerability Scan Report\n\n");
        out.append("Generated: ").append(report.generatedAt()).append("  \n");
        out.append("Mode: ").append(report.offline() ? "offline, cache only" : "online").append("  \n");
        out.append("Sources: [OSV](https://osv.dev/) for Maven/NuGet/npm and [NVD](https://nvd.nist.gov/) for CPE.\n\n");
        Map<Severity, Integer> counts = severityCounts(report);
        long checked = report.results().stream()
                .filter(result -> result.status() != ComponentResult.Status.UNCHECKED).count();
        long unchecked = report.results().size() - checked;
        long findings = report.results().stream().mapToLong(result -> result.vulnerabilities().size()).sum();
        out.append("## Summary\n\n");
        out.append("Checked components: **").append(checked).append("**  \n");
        out.append("Unchecked components: **").append(unchecked).append("**  \n");
        out.append("Vulnerability records: **").append(findings).append("**\n\n");
        out.append("| Critical | High | Medium | Low | Unknown |\n");
        out.append("|---:|---:|---:|---:|---:|\n");
        out.append("| ").append(counts.get(Severity.CRITICAL)).append(" | ")
                .append(counts.get(Severity.HIGH)).append(" | ").append(counts.get(Severity.MEDIUM)).append(" | ")
                .append(counts.get(Severity.LOW)).append(" | ").append(counts.get(Severity.UNKNOWN)).append(" |\n\n");
        out.append("## Findings\n\n");
        boolean any = false;
        for (ComponentResult result : report.results()) {
            if (result.vulnerabilities().isEmpty()) continue;
            any = true;
            appendComponent(out, result);
        }
        if (!any) out.append("No vulnerabilities were found in checked components.\n\n");
        appendUnchecked(out, report);
        appendIssues(out, report.issues());
        return out.toString();
    }

    private void appendComponent(StringBuilder out, ComponentResult result) {
        out.append("### ").append(escape(result.component().name())).append(" @ ")
                .append(escape(result.component().version())).append("\n\n");
        out.append("Ecosystem: **").append(Components.displayEcosystem(result.component())).append("**  \n");
        if (Components.isCpe(result.component())) {
            out.append("CPE: `").append(code(result.component().cpe())).append("`  \n");
        }
        out.append("Sources:\n");
        for (String source : result.component().sources()) out.append("- `").append(code(source)).append("`\n");
        out.append("\n");
        List<Vulnerability> vulnerabilities = new ArrayList<>(result.vulnerabilities());
        vulnerabilities.sort(Comparator.comparingInt((Vulnerability value) -> value.severity().rank()).reversed()
                .thenComparing(Vulnerabilities::displayId));
        for (Vulnerability vulnerability : vulnerabilities) appendVulnerability(out, vulnerability);
    }

    private void appendVulnerability(StringBuilder out, Vulnerability vulnerability) {
        out.append("#### ").append(escape(Vulnerabilities.displayId(vulnerability))).append(" — ")
                .append(vulnerability.severity());
        if (vulnerability.score() != null) out.append(" (").append(vulnerability.score()).append("/10)");
        out.append("\n\n");
        if (!vulnerability.id().equals(Vulnerabilities.displayId(vulnerability)) || !vulnerability.aliases().isEmpty()) {
            out.append("Identifiers: `").append(code(vulnerability.id())).append("`");
            for (String alias : vulnerability.aliases()) out.append(", `").append(code(alias)).append("`");
            out.append("  \n");
        }
        if (vulnerability.vector() != null) out.append("CVSS vector: `").append(code(vulnerability.vector())).append("`  \n");
        if (!vulnerability.cwes().isEmpty()) out.append("CWE: ").append(String.join(", ", vulnerability.cwes())).append("  \n");
        if (vulnerability.published() != null) out.append("Published: ").append(vulnerability.published()).append("  \n");
        if (vulnerability.modified() != null) out.append("Modified: ").append(vulnerability.modified()).append("  \n");
        out.append("\n");
        if (vulnerability.summary() != null && !vulnerability.summary().isBlank()) {
            out.append(escape(vulnerability.summary())).append("\n\n");
        }
        if (vulnerability.details() != null && !vulnerability.details().isBlank()
                && !vulnerability.details().equals(vulnerability.summary())) {
            out.append(escape(truncate(vulnerability.details(), 1400))).append("\n\n");
        }
        out.append("**Remediation:** ").append(recommendation(vulnerability)).append("\n\n");
        if (!vulnerability.references().isEmpty()) {
            out.append("References:\n");
            int limit = Math.min(10, vulnerability.references().size());
            for (int i = 0; i < limit; i++) {
                String url = vulnerability.references().get(i);
                out.append("- [").append(url.replaceAll("[\\[\\]]", "_")).append("](")
                        .append(url.replace(" ", "%20").replace("(", "%28").replace(")", "%29")).append(")\n");
            }
            out.append("\n");
        }
    }

    private String recommendation(Vulnerability vulnerability) {
        if (!vulnerability.fixedVersions().isEmpty()) {
            List<String> versions = new ArrayList<>(vulnerability.fixedVersions());
            versions.sort(Comparator.comparing(ComparableVersion::new));
            return "Upgrade to version **" + escape(versions.get(0))
                    + "** or a newer compatible version. Run the scan again after upgrading.";
        }
        if (vulnerability.recommendation() != null) return vulnerability.recommendation();
        return "No fixed version is listed in the database. Review the vendor advisories in the references; "
                + "until a fix is installed, restrict access to the vulnerable functionality.";
    }

    private void appendUnchecked(StringBuilder out, ScanReport report) {
        List<ComponentResult> unchecked = report.results().stream()
                .filter(result -> result.status() == ComponentResult.Status.UNCHECKED).toList();
        if (unchecked.isEmpty()) return;
        out.append("## Unchecked Components\n\n");
        for (ComponentResult result : unchecked) {
            out.append("- **").append(escape(result.component().name())).append(" @ ")
                    .append(escape(result.component().version())).append("** — ")
                    .append(escape(result.message() == null ? "No reason provided" : result.message())).append("\n");
        }
        out.append("\n");
    }

    private void appendIssues(StringBuilder out, List<ScanIssue> issues) {
        if (issues.isEmpty()) return;
        out.append("## Scan Errors and Warnings\n\n");
        for (ScanIssue issue : issues) {
            out.append("- `").append(code(issue.source())).append("`");
            if (issue.component() != null) out.append(", **").append(escape(issue.component())).append("**");
            out.append(": ").append(escape(issue.message())).append("\n");
        }
        out.append("\n");
    }

    private Map<Severity, Integer> severityCounts(ScanReport report) {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity severity : Severity.values()) counts.put(severity, 0);
        for (ComponentResult result : report.results()) {
            for (Vulnerability vulnerability : result.vulnerabilities()) {
                counts.compute(vulnerability.severity(), (key, value) -> value + 1);
            }
        }
        return counts;
    }

    private String truncate(String text, int limit) {
        String normalized = text.replaceAll("\\s+", " ").trim();
        return normalized.length() <= limit ? normalized : normalized.substring(0, limit) + "…";
    }

    private String escape(String text) {
        if (text == null) return "No data";
        return truncate(text, 1600).replace("\\", "\\\\").replace("<", "&lt;").replace(">", "&gt;")
                .replace("`", "\\`").replace("[", "\\[").replace("]", "\\]").replace("|", "\\|");
    }

    private String code(String text) {
        return text == null ? "" : text.replace("`", "'").replace("\n", " ").replace("\r", " ");
    }
}
