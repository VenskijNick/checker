package com.cve_checker.checker.dto;

import java.util.List;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class InfrastructureDocument {
    private List<InfrastructureEntry> components;
}
