package com.cve_checker.checker.model;

public record ScanIssue(String source, String component, String message) {
    public static ScanIssue of(String source, String message) {
        return new ScanIssue(source, null, message);
    }

    public static ScanIssue of(String source, String component, String message) {
        return new ScanIssue(source, component, message);
    }
}
