package com.cve_checker.checker.dto;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class InfrastructureEntry {
    private String name;
    private String ecosystem;
    private String version;
    private String cpe;
}
