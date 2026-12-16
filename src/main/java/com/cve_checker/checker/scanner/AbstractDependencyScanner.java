package com.cve_checker.checker.scanner;

import com.cve_checker.checker.interfaces.DependencyScanner;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.ScanIssue;
import com.cve_checker.checker.util.ModelFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

abstract class AbstractDependencyScanner implements DependencyScanner {
    private static final Set<String> SKIPPED = Set.of(
            ".git", ".idea", ".gradle", "node_modules", "target", "build", "dist", "bin");

    protected List<Path> findFiles(Path root, Predicate<Path> predicate) throws IOException {
        try (Stream<Path> paths = Files.walk(root)) {
            return paths.filter(Files::isRegularFile)
                    .filter(path -> path.getNameCount() < 2 || !hasSkippedDirectory(root.relativize(path)))
                    .filter(predicate)
                    .sorted()
                    .toList();
        }
    }

    private boolean hasSkippedDirectory(Path relative) {
        for (int i = 0; i < relative.getNameCount() - 1; i++) {
            if (SKIPPED.contains(relative.getName(i).toString())) return true;
        }
        return false;
    }

    protected Document readXml(Path path) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        return factory.newDocumentBuilder().parse(path.toFile());
    }

    protected String source(Path path) {
        return path.toAbsolutePath().normalize().toString();
    }

    protected boolean isExactVersion(String version) {
        return version != null && version.matches("\\d+(?:\\.\\d+)*(?:[-+][0-9A-Za-z.-]+)?");
    }

    protected void add(List<Component> components, List<ScanIssue> issues, Ecosystem ecosystem,
            String source, String name, String version) {
        if (name == null || name.isBlank()) return;
        if (!isExactVersion(version)) {
            issues.add(ScanIssue.of(source, name, "Unresolved " + ecosystem.apiName() + " version '" + version
                    + "'; use a lockfile, assets file or exact version"));
            return;
        }
        components.add(ModelFactory.packageComponent(ecosystem, name, version, source));
    }
}
