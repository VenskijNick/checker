package com.cve_checker.checker.scanner;

import com.cve_checker.checker.exception.CheckerException;
import com.cve_checker.checker.interfaces.DependencyScanner;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.util.Components;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import com.cve_checker.checker.model.ScanIssue;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class ProjectDiscovery {
    private final InfrastructureReader infrastructureReader;
    private final List<DependencyScanner> scanners;

    public DiscoveryResult discover(Path infrastructure, List<Path> projects, boolean offline) {
        Map<String, Component> components = new LinkedHashMap<>();
        List<ScanIssue> issues = new ArrayList<>();
        if (infrastructure != null) {
            for (Component component : infrastructureReader.read(infrastructure)) merge(components, component);
        }
        for (Path project : projects) {
            Path root = project.toAbsolutePath().normalize();
            if (!Files.isDirectory(root)) {
                throw new CheckerException("Project directory does not exist: " + root);
            }
            for (DependencyScanner scanner : scanners) {
                try {
                    DiscoveryResult result = scanner.scan(root, offline);
                    for (Component component : result.components()) merge(components, component);
                    issues.addAll(result.issues());
                } catch (Exception e) {
                    issues.add(ScanIssue.of(root.toString(), scanner.getClass().getSimpleName() + " failed: " + e.getMessage()));
                }
            }
        }
        return ModelFactory.discoveryResult(components.values().stream().toList(), issues);
    }

    private void merge(Map<String, Component> components, Component component) {
        components.merge(Components.identity(component), component, Components::merge);
    }
}
