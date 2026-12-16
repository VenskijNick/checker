package com.cve_checker.checker.scanner;

import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.ScanIssue;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

@Service
public class GradleScanner extends AbstractDependencyScanner {
    private static final Pattern LOCK = Pattern.compile("^([^:#\\s]+):([^:#\\s]+):([^=\\s]+)=.*$");
    private static final Pattern NOTATION = Pattern.compile(
            "(?:^|[\\s(])([\\w.]*(?:implementation|api|compile|runtimeOnly|compileOnly|annotationProcessor|classpath|testImplementation|testRuntimeOnly|developmentOnly)\\w*)?\\s*(?:\\(|\\s)\\s*(?:platform|enforcedPlatform)?\\s*\\(?\\s*[\"']([\\w.-]+):([\\w.-]+):([^\"'\\s)]+)[\"']");
    private static final Pattern ALIAS_USE = Pattern.compile("\\b(?:implementation|api|compile|runtimeOnly|compileOnly|annotationProcessor|testImplementation|testRuntimeOnly)\\s*\\(?\\s*(libs\\.[\\w.-]+)");
    private static final Pattern VERSION_REF = Pattern.compile("version\\.ref\\s*=\\s*[\"']([^\"']+)[\"']");

    @Override
    public DiscoveryResult scan(Path root, boolean offline) {
        List<Component> components = new ArrayList<>();
        List<ScanIssue> issues = new ArrayList<>();
        Set<String> locked = new java.util.HashSet<>();
        try {
            for (Path lock : findFiles(root, p -> p.getFileName().toString().endsWith(".lockfile")
                    && (p.getFileName().toString().equals("gradle.lockfile")
                    || p.getParent().endsWith("gradle") || p.toString().contains("dependency-locks")))) {
                scanLock(lock, components, issues, locked);
            }
            List<Path> builds = findFiles(root, p -> {
                String name = p.getFileName().toString();
                return name.equals("build.gradle") || name.equals("build.gradle.kts")
                        || name.equals("settings.gradle") || name.equals("settings.gradle.kts");
            });
            for (Path build : builds) {
                Path catalog = build.resolveSibling("gradle").resolve("libs.versions.toml");
                if (!Files.isRegularFile(catalog)) catalog = root.resolve("gradle/libs.versions.toml");
                Map<String, String> aliases = Files.isRegularFile(catalog) ? readCatalog(catalog, issues) : Map.of();
                scanBuild(build, aliases, components, issues, locked);
            }
        } catch (IOException e) {
            issues.add(ScanIssue.of(root.toString(), "Gradle scan failed: " + e.getMessage()));
        }
        return ModelFactory.discoveryResult(components, issues);
    }

    private void scanLock(Path path, List<Component> components, List<ScanIssue> issues, Set<String> locked) {
        try {
            for (String line : Files.readAllLines(path)) {
                Matcher matcher = LOCK.matcher(line.trim());
                if (matcher.matches()) {
                    String name = matcher.group(1) + ":" + matcher.group(2);
                    locked.add(name);
                    add(components, issues, source(path), matcher.group(1), matcher.group(2), matcher.group(3), locked);
                }
            }
        } catch (IOException e) {
            issues.add(ScanIssue.of(source(path), "Cannot read Gradle lockfile: " + e.getMessage()));
        }
    }

    private void scanBuild(Path path, Map<String, String> aliases, List<Component> components, List<ScanIssue> issues,
                           Set<String> locked) {
        try {
            String text = Files.readString(path);
            Matcher notation = NOTATION.matcher(text);
            while (notation.find()) add(components, issues, source(path), notation.group(2), notation.group(3), notation.group(4), locked);
            Matcher aliasUse = ALIAS_USE.matcher(text);
            while (aliasUse.find()) {
                String alias = aliasUse.group(1);
                String coordinates = aliases.get(normalizeAlias(alias));
                if (coordinates == null) {
                    issues.add(ScanIssue.of(source(path), alias, "Version catalog entry is missing or has no exact version"));
                    continue;
                }
                String[] parts = coordinates.split(":");
                add(components, issues, source(path), parts[0], parts[1], parts[2], locked);
            }
        } catch (IOException e) {
            issues.add(ScanIssue.of(source(path), "Cannot read Gradle build file: " + e.getMessage()));
        }
    }

    private Map<String, String> readCatalog(Path path, List<ScanIssue> issues) {
        Map<String, String> versions = new HashMap<>();
        Map<String, String> aliases = new HashMap<>();
        String section = "";
        try {
            for (String line : Files.readAllLines(path)) {
                line = line.replaceAll("#.*$", "").trim();
                if (line.isEmpty()) continue;
                if (line.matches("\\[[^]]+]")) {
                    section = line.substring(1, line.length() - 1);
                    continue;
                }
                int equals = line.indexOf('=');
                if (equals < 0) continue;
                String key = line.substring(0, equals).trim();
                String value = line.substring(equals + 1).trim();
                if (section.equals("versions")) {
                    versions.put(key, unquote(value));
                } else if (section.equals("libraries")) {
                    String alias = "libs." + key;
                    String shorthand = unquote(value);
                    if (shorthand.matches("[\\w.-]+:[\\w.-]+:[^:{}]+")) {
                        aliases.put(normalizeAlias(alias), shorthand);
                        continue;
                    }
                    String module = value(value, "module");
                    if (module == null) {
                        String group = value(value, "group");
                        String name = value(value, "name");
                        if (group != null && name != null) module = group + ":" + name;
                    }
                    String version = value(value, "version");
                    Matcher ref = VERSION_REF.matcher(value);
                    if (ref.find()) version = versions.get(ref.group(1));
                    if (module != null && version != null) aliases.put(normalizeAlias(alias), module + ":" + version);
                }
            }
        } catch (IOException e) {
            issues.add(ScanIssue.of(source(path), "Cannot read Gradle version catalog: " + e.getMessage()));
        }
        return aliases;
    }

    private String value(String text, String key) {
        Matcher matcher = Pattern.compile("(?:^|[,{])\\s*" + Pattern.quote(key) + "\\s*=\\s*[\"']([^\"']+)[\"']").matcher(text);
        return matcher.find() ? matcher.group(1) : null;
    }

    private String unquote(String value) {
        return value.replaceAll("^[\"']|[\"']$", "");
    }

    private String normalizeAlias(String alias) {
        return alias.replace('-', '.').replace('_', '.');
    }

    private void add(List<Component> components, List<ScanIssue> issues, String source,
                     String group, String artifact, String version, Set<String> locked) {
        String name = group + ":" + artifact;
        if (!isExactVersion(version) && locked.contains(name)) return;
        add(components, issues, Ecosystem.MAVEN, source, name, version);
    }
}
