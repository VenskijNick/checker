package com.cve_checker.checker.model;

import java.util.Set;

public record Component(
        Ecosystem ecosystem,
        String name,
        String version,
        String cpe,
        Set<String> sources) {
}
