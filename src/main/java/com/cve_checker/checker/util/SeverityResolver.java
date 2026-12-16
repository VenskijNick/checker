package com.cve_checker.checker.util;

import com.cve_checker.checker.model.Severity;
import java.util.Locale;

public final class SeverityResolver {
    private static final double CRITICAL_MINIMUM = 9.0;
    private static final double HIGH_MINIMUM = 7.0;
    private static final double MEDIUM_MINIMUM = 4.0;

    private SeverityResolver() {}

    public static Severity parse(String value, Double score) {
        if (value != null) {
            try {
                return Severity.valueOf(value.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {}
        }
        if (score == null) return Severity.UNKNOWN;
        if (score >= CRITICAL_MINIMUM) return Severity.CRITICAL;
        if (score >= HIGH_MINIMUM) return Severity.HIGH;
        if (score >= MEDIUM_MINIMUM) return Severity.MEDIUM;
        if (score > 0.0) return Severity.LOW;
        return Severity.UNKNOWN;
    }
}
