package com.cve_checker.checker.util;

import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.ComponentResult;
import com.cve_checker.checker.model.DiscoveryResult;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.ScanIssue;
import com.cve_checker.checker.model.ScanReport;
import com.cve_checker.checker.model.Severity;
import com.cve_checker.checker.model.Vulnerability;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

public final class ModelFactory {
    private ModelFactory() {}

    public static Component packageComponent(Ecosystem ecosystem, String name, String version, String source) {
        return component(ecosystem, name.trim(), version.trim(), null, Set.of(source));
    }

    public static Component cpeComponent(String name, String version, String cpe, String source) {
        return component(null, name.trim(), version.trim(), cpe.trim(), Set.of(source));
    }

    public static Component component(Ecosystem ecosystem, String name, String version, String cpe, Set<String> sources) {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(version, "version");
        Set<String> normalized = sources == null ? Set.of() : sources;
        return new Component(ecosystem, name, version, cpe,
                Collections.unmodifiableSet(new TreeSet<>(normalized)));
    }

    public static Vulnerability vulnerability(String id, List<String> aliases, String summary, String details,
            Severity severity, Double score, String vector, List<String> cwes, String published, String modified,
            List<String> fixedVersions, String recommendation, List<String> references) {
        return new Vulnerability(id, immutable(aliases), summary, details,
                severity == null ? Severity.UNKNOWN : severity, score, vector, immutable(cwes), published, modified,
                immutable(fixedVersions), recommendation, immutable(references));
    }

    public static ComponentResult componentResult(Component component, ComponentResult.Status status,
            List<Vulnerability> vulnerabilities, String message) {
        return new ComponentResult(component, status, immutable(vulnerabilities), message);
    }

    public static DiscoveryResult discoveryResult(List<Component> components, List<ScanIssue> issues) {
        return new DiscoveryResult(immutable(components), immutable(issues));
    }

    public static DiscoveryResult emptyDiscovery() {
        return discoveryResult(List.of(), List.of());
    }

    public static ScanReport scanReport(Instant generatedAt, boolean offline,
            List<ComponentResult> results, List<ScanIssue> issues) {
        return new ScanReport(generatedAt, offline, immutable(results), immutable(issues));
    }

    private static <T> List<T> immutable(List<T> values) {
        return values == null ? List.of() : List.copyOf(values);
    }
}
