package com.cve_checker.checker.model;

import java.util.List;

public record ComponentResult(Component component, Status status, List<Vulnerability> vulnerabilities, String message) {
    public enum Status { CHECKED, CACHED, UNCHECKED }
}
