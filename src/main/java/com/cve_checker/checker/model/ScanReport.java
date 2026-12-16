package com.cve_checker.checker.model;

import java.time.Instant;
import java.util.List;

public record ScanReport(
        Instant generatedAt,
        boolean offline,
        List<ComponentResult> results,
        List<ScanIssue> issues) {
}
