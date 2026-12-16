package com.cve_checker.checker.util;

import com.cve_checker.checker.model.Vulnerability;

public final class Vulnerabilities {
    private Vulnerabilities() {}

    public static String displayId(Vulnerability vulnerability) {
        return vulnerability.aliases().stream()
                .filter(id -> id.startsWith("CVE-"))
                .findFirst()
                .orElse(vulnerability.id());
    }
}
