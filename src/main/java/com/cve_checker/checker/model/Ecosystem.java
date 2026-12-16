package com.cve_checker.checker.model;

public enum Ecosystem {
    MAVEN("Maven"),
    NUGET("NuGet"),
    NPM("npm");

    private final String apiName;

    Ecosystem(String apiName) {
        this.apiName = apiName;
    }

    public String apiName() {
        return apiName;
    }
}
