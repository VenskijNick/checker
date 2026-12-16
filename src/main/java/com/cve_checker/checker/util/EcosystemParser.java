package com.cve_checker.checker.util;

import com.cve_checker.checker.model.Ecosystem;
import java.util.Locale;

public final class EcosystemParser {
    private EcosystemParser() {}

    public static Ecosystem parse(String value) {
        if (value == null) return null;
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "maven" -> Ecosystem.MAVEN;
            case "nuget" -> Ecosystem.NUGET;
            case "npm" -> Ecosystem.NPM;
            default -> throw new IllegalArgumentException(
                    "Unsupported ecosystem '" + value + "'. Use Maven, NuGet or npm.");
        };
    }
}
