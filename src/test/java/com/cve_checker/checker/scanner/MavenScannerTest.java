package com.cve_checker.checker.scanner;

import static org.assertj.core.api.Assertions.assertThat;

import com.cve_checker.checker.config.CheckerProperties;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MavenScannerTest {
    @Test
    void resolvesParentBomAndTransitiveDependenciesWithoutMavenInstallation(@TempDir Path directory) throws Exception {
        Path repository = directory.resolve("repository");
        Path project = Files.createDirectories(directory.resolve("project"));
        Path parent = Files.createDirectories(directory.resolve("parent"));
        writePom(repository, "demo", "bom", "1.0.0", """
                <modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>bom</artifactId><version>1.0.0</version>
                <packaging>pom</packaging><dependencyManagement><dependencies><dependency>
                <groupId>demo</groupId><artifactId>library</artifactId><version>1.0.0</version>
                </dependency></dependencies></dependencyManagement>
                """);
        writePom(repository, "demo", "library-parent", "1.0.0", """
                <modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>library-parent</artifactId><version>1.0.0</version>
                <packaging>pom</packaging><profiles><profile><id>jdk8orGreater</id><activation><jdk>[1.8,)</jdk></activation></profile></profiles>
                <dependencyManagement><dependencies><dependency>
                <groupId>demo</groupId><artifactId>transitive</artifactId><version>2.0.0</version>
                </dependency></dependencies></dependencyManagement>
                """);
        writePom(repository, "demo", "library", "1.0.0", """
                <modelVersion>4.0.0</modelVersion><parent><groupId>demo</groupId><artifactId>library-parent</artifactId><version>1.0.0</version></parent>
                <artifactId>library</artifactId><dependencies><dependency><groupId>demo</groupId><artifactId>transitive</artifactId></dependency></dependencies>
                """);
        writePom(repository, "demo", "transitive", "2.0.0", """
                <modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>transitive</artifactId><version>2.0.0</version>
                """);
        Files.writeString(parent.resolve("pom.xml"), """
                <project><modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>parent</artifactId>
                <version>1.0.0</version><packaging>pom</packaging><dependencyManagement><dependencies><dependency>
                <groupId>demo</groupId><artifactId>bom</artifactId><version>1.0.0</version><type>pom</type><scope>import</scope>
                </dependency></dependencies></dependencyManagement></project>
                """);
        Files.writeString(project.resolve("pom.xml"), """
                <project><modelVersion>4.0.0</modelVersion><parent><groupId>demo</groupId><artifactId>parent</artifactId>
                <version>1.0.0</version><relativePath>../parent/pom.xml</relativePath></parent><artifactId>application</artifactId>
                <dependencies><dependency><groupId>demo</groupId><artifactId>library</artifactId></dependency></dependencies></project>
                """);
        CheckerProperties properties = new CheckerProperties();
        properties.getCache().setDirectory(directory.resolve("cache"));
        properties.getMaven().setCentralRepository(repository.toUri().toString());
        DiscoveryResult result = new MavenScanner(properties).scan(project, false);
        assertThat(result.issues()).isEmpty();
        assertThat(result.components()).extracting(Component::name).containsExactlyInAnyOrder("demo:library", "demo:transitive");
        assertThat(result.components()).extracting(Component::version).containsExactlyInAnyOrder("1.0.0", "2.0.0");
    }

    private void writePom(Path repository, String group, String artifact, String version, String content) throws Exception {
        Path directory = repository.resolve(group.replace('.', '/')).resolve(artifact).resolve(version);
        Files.createDirectories(directory);
        Files.writeString(directory.resolve(artifact + "-" + version + ".pom"), "<project>" + content + "</project>");
    }
}
