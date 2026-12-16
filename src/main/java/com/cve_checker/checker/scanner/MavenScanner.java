package com.cve_checker.checker.scanner;

import com.cve_checker.checker.config.CheckerProperties;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import com.cve_checker.checker.model.Ecosystem;
import com.cve_checker.checker.model.ScanIssue;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.apache.maven.model.Model;
import org.apache.maven.model.Parent;
import org.apache.maven.model.io.xpp3.MavenXpp3Reader;
import org.apache.maven.repository.internal.MavenRepositorySystemUtils;
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.collection.CollectRequest;
import org.eclipse.aether.collection.CollectResult;
import org.eclipse.aether.collection.DependencyCollectionException;
import org.eclipse.aether.graph.DependencyNode;
import org.eclipse.aether.installation.InstallRequest;
import org.eclipse.aether.repository.LocalRepository;
import org.eclipse.aether.repository.RemoteRepository;
import org.eclipse.aether.supplier.RepositorySystemSupplier;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class MavenScanner extends AbstractDependencyScanner {
    private final CheckerProperties properties;

    @Override
    public DiscoveryResult scan(Path root, boolean offline) {
        List<Component> components = new ArrayList<>();
        List<ScanIssue> issues = new ArrayList<>();
        List<Path> poms;
        try {
            poms = findFiles(root, p -> p.getFileName().toString().equals("pom.xml"));
        } catch (Exception e) {
            return ModelFactory.discoveryResult(List.of(), List.of(ScanIssue.of(root.toString(), "Maven scan failed: " + e.getMessage())));
        }
        if (poms.isEmpty()) return ModelFactory.emptyDiscovery();
        try {
            Path localRepository = properties.getCache().getDirectory().resolve("maven-repository");
            Files.createDirectories(localRepository);
            RepositorySystem system = new RepositorySystemSupplier().get();
            DefaultRepositorySystemSession session = MavenRepositorySystemUtils.newSession();
            Map<String, String> systemProperties = new LinkedHashMap<>();
            for (String name : System.getProperties().stringPropertyNames()) {
                systemProperties.put(name, System.getProperty(name));
            }
            session.setSystemProperties(systemProperties);
            session.setLocalRepositoryManager(system.newLocalRepositoryManager(session, new LocalRepository(localRepository.toFile())));
            session.setOffline(offline);
            session.setArtifactDescriptorPolicy(new org.eclipse.aether.util.repository.SimpleArtifactDescriptorPolicy(
                    org.eclipse.aether.resolution.ArtifactDescriptorPolicy.STRICT));
            Map<Path, Artifact> descriptors = new HashMap<>();
            Map<String, RemoteRepository> repositories = new LinkedHashMap<>();
            repositories.put("central", new RemoteRepository.Builder("central", "default", properties.getMaven().getCentralRepository()).build());
            for (Path pom : poms) {
                installPom(pom, system, session, descriptors, repositories, issues);
            }
            for (Path pom : poms) {
                Artifact descriptor = descriptors.get(pom.toAbsolutePath().normalize());
                if (descriptor != null) collect(pom, descriptor, system, session, repositories, components, issues);
            }
        } catch (Exception e) {
            issues.add(ScanIssue.of(root.toString(), "Maven dependency resolution failed: " + e.getMessage()));
        }
        return ModelFactory.discoveryResult(components, issues);
    }

    private void installPom(Path pom, RepositorySystem system, DefaultRepositorySystemSession session,
                            Map<Path, Artifact> descriptors, Map<String, RemoteRepository> repositories,
                            List<ScanIssue> issues) {
        Path normalized = pom.toAbsolutePath().normalize();
        if (descriptors.containsKey(normalized)) return;
        try {
            Model model;
            try (InputStream input = Files.newInputStream(normalized)) {
                model = new MavenXpp3Reader().read(input);
            }
            Properties values = model.getProperties();
            Parent parent = model.getParent();
            String group = resolve(parent != null && model.getGroupId() == null ? parent.getGroupId() : model.getGroupId(), values);
            String artifact = resolve(model.getArtifactId(), values);
            String version = resolve(parent != null && model.getVersion() == null ? parent.getVersion() : model.getVersion(), values);
            if (group == null || artifact == null || version == null
                    || group.contains("${") || artifact.contains("${") || version.contains("${")) {
                throw new IllegalArgumentException("Unresolved project coordinates " + group + ":" + artifact + ":" + version);
            }
            Artifact pomArtifact = new DefaultArtifact(group, artifact, "pom", version).setFile(normalized.toFile());
            descriptors.put(normalized, pomArtifact);
            if (parent != null && (parent.getRelativePath() == null || !parent.getRelativePath().isBlank())) {
                String relative = parent.getRelativePath() == null || parent.getRelativePath().isBlank()
                        ? "../pom.xml" : parent.getRelativePath();
                Path parentPom = normalized.getParent().resolve(relative).normalize();
                if (Files.isDirectory(parentPom)) parentPom = parentPom.resolve("pom.xml");
                if (Files.isRegularFile(parentPom)) {
                    installPom(parentPom, system, session, descriptors, repositories, issues);
                }
            }
            for (org.apache.maven.model.Repository repository : model.getRepositories()) {
                if (repository.getId() != null && repository.getUrl() != null) {
                    repositories.putIfAbsent(repository.getId(), new RemoteRepository.Builder(
                            repository.getId(), "default", repository.getUrl()).build());
                }
            }
            system.install(session, new InstallRequest().addArtifact(pomArtifact));
            descriptors.put(normalized, pomArtifact);
        } catch (Exception e) {
            issues.add(ScanIssue.of(source(normalized), "Cannot read/install Maven POM: " + e.getMessage()));
        }
    }

    private void collect(Path pom, Artifact descriptor, RepositorySystem system,
                         DefaultRepositorySystemSession session, Map<String, RemoteRepository> repositories,
                         List<Component> components, List<ScanIssue> issues) {
        CollectRequest request = new CollectRequest();
        request.setRoot(new org.eclipse.aether.graph.Dependency(descriptor, null));
        request.setRepositories(repositories.values().stream().toList());
        CollectResult result = null;
        try {
            result = system.collectDependencies(session, request);
        } catch (DependencyCollectionException e) {
            result = e.getResult();
            issues.add(ScanIssue.of(source(pom), "Incomplete Maven dependency resolution: " + e.getMessage()));
        }
        if (result == null || result.getRoot() == null) return;
        Set<String> visited = new HashSet<>();
        for (DependencyNode child : result.getRoot().getChildren()) {
            collectNode(child, pom, components, visited);
        }
    }

    private void collectNode(DependencyNode node, Path pom, List<Component> components, Set<String> visited) {
        if (node.getDependency() == null || "test".equals(node.getDependency().getScope())) return;
        Artifact artifact = node.getArtifact();
        String key = artifact.getGroupId() + ":" + artifact.getArtifactId() + "@" + artifact.getVersion();
        if (!visited.add(key)) return;
        components.add(ModelFactory.packageComponent(Ecosystem.MAVEN, key.split("@")[0], artifact.getVersion(), source(pom)));
        for (DependencyNode child : node.getChildren()) collectNode(child, pom, components, visited);
    }

    private String resolve(String value, Properties properties) {
        if (value == null) return null;
        String result = value.trim();
        for (int i = 0; i < 10; i++) {
            int start = result.indexOf("${");
            if (start < 0) break;
            int end = result.indexOf('}', start);
            if (end < 0) break;
            String key = result.substring(start + 2, end);
            String replacement = properties.getProperty(key, System.getProperty(key));
            if (replacement == null) break;
            result = result.substring(0, start) + replacement + result.substring(end + 1);
        }
        return result;
    }
}
