package com.cve_checker.checker.scanner;

import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.ScanIssue;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.dataformat.yaml.YAMLMapper;

@Service
public class JavaScriptScanner extends AbstractDependencyScanner {
    private final JsonMapper json = JsonMapper.builder().build();
    private final YAMLMapper yaml = YAMLMapper.builder().build();

    @Override
    public DiscoveryResult scan(Path root, boolean offline) {
        List<Component> components = new ArrayList<>();
        List<ScanIssue> issues = new ArrayList<>();
        try {
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("package-lock.json"))) {
                readNpmLock(path, components, issues);
            }
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("pnpm-lock.yaml"))) {
                readPnpmLock(path, components, issues);
            }
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("yarn.lock"))) {
                readYarnLock(path, components, issues);
            }
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("package.json"))) {
                if (!hasLock(path.getParent())) readPackageJson(path, components, issues);
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(root.toString(), "JavaScript/TypeScript scan failed: " + e.getMessage()));
        }
        return ModelFactory.discoveryResult(components, issues);
    }

    private boolean hasLock(Path directory) {
        return Files.isRegularFile(directory.resolve("package-lock.json"))
                || Files.isRegularFile(directory.resolve("pnpm-lock.yaml"))
                || Files.isRegularFile(directory.resolve("yarn.lock"));
    }

    private void readNpmLock(Path path, List<Component> components, List<ScanIssue> issues) {
        try {
            JsonNode root = json.readTree(path.toFile());
            JsonNode packages = root.path("packages");
            for (String key : packages.propertyNames()) {
                int marker = key.lastIndexOf("node_modules/");
                if (marker < 0 || packages.path(key).path("link").asBoolean(false)) continue;
                String name = key.substring(marker + "node_modules/".length());
                String version = packages.path(key).path("version").asString(null);
                add(components, issues, Ecosystem.NPM, source(path), name, version);
            }
            readNpmV1Dependencies(root.path("dependencies"), path, components, issues);
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse package-lock.json: " + e.getMessage()));
        }
    }

    private void readNpmV1Dependencies(JsonNode dependencies, Path path,
                                       List<Component> components, List<ScanIssue> issues) {
        for (String name : dependencies.propertyNames()) {
            JsonNode dependency = dependencies.path(name);
            add(components, issues, Ecosystem.NPM, source(path), name, dependency.path("version").asString(null));
            readNpmV1Dependencies(dependency.path("dependencies"), path, components, issues);
        }
    }

    private void readPnpmLock(Path path, List<Component> components, List<ScanIssue> issues) {
        try {
            JsonNode packages = yaml.readTree(path.toFile()).path("packages");
            for (String key : packages.propertyNames()) {
                int peer = key.indexOf('(');
                if (peer > 0) key = key.substring(0, peer);
                if (key.startsWith("/")) key = key.substring(1);
                int versionSeparator = key.lastIndexOf('@');
                if (versionSeparator <= 0) versionSeparator = key.lastIndexOf('/');
                if (versionSeparator <= 0 || versionSeparator == key.length() - 1) continue;
                add(components, issues, Ecosystem.NPM, source(path), key.substring(0, versionSeparator), key.substring(versionSeparator + 1));
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse pnpm-lock.yaml: " + e.getMessage()));
        }
    }

    private void readYarnLock(Path path, List<Component> components, List<ScanIssue> issues) {
        String packageName = null;
        try {
            for (String line : Files.readAllLines(path)) {
                if (!line.startsWith(" ") && !line.startsWith("#") && line.trim().endsWith(":")) {
                    String descriptor = line.trim();
                    descriptor = descriptor.substring(0, descriptor.length() - 1).split(",")[0].trim();
                    descriptor = descriptor.replaceAll("^\"|\"$", "").replaceAll("^'|'$", "");
                    int at = descriptor.lastIndexOf('@');
                    packageName = at > 0 && !descriptor.equals("__metadata") ? descriptor.substring(0, at) : null;
                } else if (packageName != null && line.trim().matches("version\\s*:?\\s+.*")) {
                    String value = line.trim().replaceFirst("^version\\s*:?\\s+", "");
                    value = value.replaceAll("^\"|\"$", "").replaceAll("^'|'$", "");
                    if (value.startsWith("npm:")) value = value.substring(4);
                    add(components, issues, Ecosystem.NPM, source(path), packageName, value);
                    packageName = null;
                }
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse yarn.lock: " + e.getMessage()));
        }
    }

    private void readPackageJson(Path path, List<Component> components, List<ScanIssue> issues) {
        try {
            JsonNode root = json.readTree(path.toFile());
            for (String section : List.of("dependencies", "devDependencies", "optionalDependencies")) {
                JsonNode dependencies = root.path(section);
                for (String name : dependencies.propertyNames()) {
                    add(components, issues, Ecosystem.NPM, source(path), name, dependencies.path(name).asString(null));
                }
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse package.json: " + e.getMessage()));
        }
    }

}
