package com.cve_checker.checker.util;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class CvssVectorParser {
    private static final String CVSS_3_PREFIX = "CVSS:3.";
    private static final List<String> REQUIRED_METRICS = List.of("AV", "AC", "PR", "UI", "S", "C", "I", "A");

    private CvssVectorParser() {}

    static Map<String, String> parse(String vector) {
        if (vector == null || !vector.startsWith(CVSS_3_PREFIX)) {
            throw new IllegalArgumentException("Only CVSS 3.x vectors are supported");
        }
        Map<String, String> values = new HashMap<>();
        for (String part : vector.split("/")) {
            int separator = part.indexOf(':');
            if (separator > 0) values.put(part.substring(0, separator), part.substring(separator + 1));
        }
        if (!values.keySet().containsAll(REQUIRED_METRICS)) {
            throw new IllegalArgumentException("CVSS vector is missing base metrics");
        }
        return values;
    }
}
