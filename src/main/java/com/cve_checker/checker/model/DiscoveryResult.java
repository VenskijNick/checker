package com.cve_checker.checker.model;

import java.util.List;

public record DiscoveryResult(List<Component> components, List<ScanIssue> issues) {
}
