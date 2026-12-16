package com.cve_checker.checker.scanner;

import static org.assertj.core.api.Assertions.assertThat;

import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JavaScriptScannerTest {
    private final JavaScriptScanner scanner = new JavaScriptScanner();

    @Test
    void readsNpmPnpmAndYarnLocks(@TempDir Path directory) throws Exception {
        Path npm = Files.createDirectories(directory.resolve("npm"));
        Files.writeString(npm.resolve("package-lock.json"), """
                {"lockfileVersion":3,"packages":{
                  "":{"name":"demo"},
                  "node_modules/lodash":{"version":"4.17.20"},
                  "node_modules/a/node_modules/@scope/pkg":{"version":"2.0.0"}
                }}
                """);
        Path pnpm = Files.createDirectories(directory.resolve("pnpm"));
        Files.writeString(pnpm.resolve("pnpm-lock.yaml"), """
                lockfileVersion: '9.0'
                packages:
                  lodash@4.17.20: {}
                  '@scope/pkg@2.0.0': {}
                """);
        Path yarn = Files.createDirectories(directory.resolve("yarn"));
        Files.writeString(yarn.resolve("yarn.lock"), """
                lodash@^4.17.20:
                  version "4.17.20"
                "@scope/pkg@^2.0.0":
                  version: "2.0.0"
                """);
        DiscoveryResult result = scanner.scan(directory, false);
        assertThat(result.components()).extracting(Component::name)
                .contains("lodash", "@scope/pkg");
        assertThat(result.components()).hasSize(6);
        assertThat(result.issues()).isEmpty();
    }

    @Test
    void packageJsonRequiresExactVersionsWithoutLock(@TempDir Path directory) throws Exception {
        Files.writeString(directory.resolve("package.json"), """
                {"dependencies":{"lodash":"4.17.20","react":"^18.0.0"}}
                """);
        DiscoveryResult result = scanner.scan(directory, false);
        assertThat(result.components()).singleElement().extracting(Component::name).isEqualTo("lodash");
        assertThat(result.issues()).singleElement().asString().contains("react");
    }
}
