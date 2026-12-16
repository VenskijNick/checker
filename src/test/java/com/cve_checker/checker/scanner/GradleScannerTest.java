package com.cve_checker.checker.scanner;

import static org.assertj.core.api.Assertions.assertThat;

import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GradleScannerTest {
    private final GradleScanner scanner = new GradleScanner();

    @Test
    void readsBuildLockfileAndVersionCatalog(@TempDir Path directory) throws Exception {
        Files.createDirectories(directory.resolve("gradle"));
        Files.writeString(directory.resolve("gradle/libs.versions.toml"), """
                [versions]
                spring = "6.1.1"
                [libraries]
                spring-core = { module = "org.springframework:spring-core", version.ref = "spring" }
                """);
        Files.writeString(directory.resolve("build.gradle.kts"), """
                dependencies {
                    implementation("org.apache.logging.log4j:log4j-core:2.14.1")
                    implementation(libs.spring.core)
                    testImplementation("junit:junit:4.12")
                }
                """);
        Files.writeString(directory.resolve("gradle.lockfile"), """
                org.apache.commons:commons-lang3:3.12.0=compileClasspath,runtimeClasspath
                empty=line
                """);
        DiscoveryResult result = scanner.scan(directory, false);
        assertThat(result.components()).extracting(Component::name).contains(
                "org.apache.logging.log4j:log4j-core", "org.springframework:spring-core",
                "junit:junit", "org.apache.commons:commons-lang3");
        assertThat(result.issues()).isEmpty();
    }

    @Test
    void acceptsDynamicVersionResolvedByLockfile(@TempDir Path directory) throws Exception {
        Files.writeString(directory.resolve("gradle.lockfile"), "g:a:1.2.3=compileClasspath\n");
        Files.writeString(directory.resolve("build.gradle"), "dependencies { implementation 'g:a:1.+' }");
        DiscoveryResult result = scanner.scan(directory, false);
        assertThat(result.components()).singleElement().extracting(Component::version).isEqualTo("1.2.3");
        assertThat(result.issues()).isEmpty();
    }

    @Test
    void reportsDynamicVersions(@TempDir Path directory) throws Exception {
        Files.writeString(directory.resolve("build.gradle"), "dependencies { implementation 'g:a:1.+' }");
        DiscoveryResult result = scanner.scan(directory, false);
        assertThat(result.components()).isEmpty();
        assertThat(result.issues()).singleElement().asString().contains("Unresolved Gradle version");
    }
}
