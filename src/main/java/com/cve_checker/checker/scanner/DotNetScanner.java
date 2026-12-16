package com.cve_checker.checker.scanner;

import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.ScanIssue;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Service
public class DotNetScanner extends AbstractDependencyScanner {
    private final JsonMapper mapper = JsonMapper.builder().build();

    @Override
    public DiscoveryResult scan(Path root, boolean offline) {
        List<Component> components = new ArrayList<>();
        List<ScanIssue> issues = new ArrayList<>();
        try {
            Map<String, String> centralVersions = new HashMap<>();
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("Directory.Packages.props"))) {
                readCentralVersions(path, centralVersions, issues);
            }
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("project.assets.json")
                    && p.getParent().getFileName().toString().equals("obj"))) {
                readAssets(path, components, issues);
            }
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("packages.lock.json"))) {
                readLock(path, components, issues);
            }
            for (Path path : findFiles(root, p -> p.getFileName().toString().equals("packages.config"))) {
                readPackagesConfig(path, components, issues);
            }
            for (Path path : findFiles(root, p -> p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".csproj"))) {
                Set<String> resolved = components.stream()
                        .filter(component -> component.sources().stream().anyMatch(source -> Path.of(source).startsWith(path.getParent())))
                        .map(Component::name).map(name -> name.toLowerCase(Locale.ROOT))
                        .collect(java.util.stream.Collectors.toSet());
                readProject(path, centralVersions, resolved, components, issues);
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(root.toString(), ".NET scan failed: " + e.getMessage()));
        }
        return ModelFactory.discoveryResult(components, issues);
    }

    private void readAssets(Path path, List<Component> components, List<ScanIssue> issues) {
        try {
            JsonNode libraries = mapper.readTree(path.toFile()).path("libraries");
            for (String key : libraries.propertyNames()) {
                if (!"package".equals(libraries.path(key).path("type").asString())) continue;
                int slash = key.lastIndexOf('/');
                if (slash > 0) add(components, issues, Ecosystem.NUGET, source(path), key.substring(0, slash), key.substring(slash + 1));
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse project.assets.json: " + e.getMessage()));
        }
    }

    private void readLock(Path path, List<Component> components, List<ScanIssue> issues) {
        try {
            JsonNode dependencies = mapper.readTree(path.toFile()).path("dependencies");
            for (String target : dependencies.propertyNames()) {
                JsonNode packages = dependencies.path(target);
                for (String name : packages.propertyNames()) {
                    String version = packages.path(name).path("resolved").asString(null);
                    if (version != null) add(components, issues, Ecosystem.NUGET, source(path), name, version);
                }
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse packages.lock.json: " + e.getMessage()));
        }
    }

    private void readCentralVersions(Path path, Map<String, String> versions, List<ScanIssue> issues) {
        try {
            Document document = readXml(path);
            for (Element element : elements(document, "PackageVersion")) {
                String name = attribute(element, "Include", "Update");
                String version = attribute(element, "Version");
                if (name != null && version != null) versions.put(name.toLowerCase(Locale.ROOT), version);
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse Directory.Packages.props: " + e.getMessage()));
        }
    }

    private void readPackagesConfig(Path path, List<Component> components, List<ScanIssue> issues) {
        try {
            for (Element element : elements(readXml(path), "package")) {
                add(components, issues, Ecosystem.NUGET, source(path), attribute(element, "id"), attribute(element, "version"));
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse packages.config: " + e.getMessage()));
        }
    }

    private void readProject(Path path, Map<String, String> centralVersions, Set<String> resolved,
                             List<Component> components, List<ScanIssue> issues) {
        try {
            Document document = readXml(path);
            Map<String, String> properties = new HashMap<>();
            for (Element group : elements(document, "PropertyGroup")) {
                NodeList children = group.getChildNodes();
                for (int i = 0; i < children.getLength(); i++) {
                    if (children.item(i) instanceof Element element) {
                        properties.put(element.getLocalName() == null ? element.getTagName() : element.getLocalName(),
                                element.getTextContent().trim());
                    }
                }
            }
            for (Element element : elements(document, "PackageReference")) {
                String name = attribute(element, "Include", "Update");
                String version = attribute(element, "Version");
                if (version == null) {
                    NodeList children = element.getElementsByTagNameNS("*", "Version");
                    if (children.getLength() == 0) children = element.getElementsByTagName("Version");
                    if (children.getLength() > 0) version = children.item(0).getTextContent().trim();
                }
                if (version != null) {
                    java.util.regex.Matcher property = java.util.regex.Pattern.compile("^\\$\\(([^)]+)\\)$").matcher(version);
                    if (property.matches()) version = properties.get(property.group(1));
                }
                if (version == null && name != null) version = centralVersions.get(name.toLowerCase(Locale.ROOT));
                if (name != null) {
                    if (!isExactVersion(version) && resolved.contains(name.toLowerCase(Locale.ROOT))) continue;
                    add(components, issues, Ecosystem.NUGET, source(path), name, version);
                }
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(path), "Cannot parse .csproj: " + e.getMessage()));
        }
    }

    private List<Element> elements(Document document, String name) {
        List<Element> result = new ArrayList<>();
        NodeList all = document.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            Element element = (Element) all.item(i);
            String local = element.getLocalName() == null ? element.getTagName() : element.getLocalName();
            if (name.equals(local)) result.add(element);
        }
        return result;
    }

    private String attribute(Element element, String... names) {
        for (String name : names) {
            if (element.hasAttribute(name) && !element.getAttribute(name).isBlank()) return element.getAttribute(name).trim();
        }
        return null;
    }

}
