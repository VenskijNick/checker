package com.cve_checker.checker.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cve_checker.checker.exception.CheckerException;
import com.cve_checker.checker.util.Components;
import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.Ecosystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class InfrastructureReaderTest {
    private final InfrastructureReader reader = new InfrastructureReader();

    @Test
    void readsJsonAndYaml(@TempDir Path directory) throws Exception {
        Path json = directory.resolve("infrastructure.json");
        Files.writeString(json, """
                {"components":[
                  {"name":"org.apache.logging.log4j:log4j-core","ecosystem":"Maven","version":"2.14.1"},
                  {"name":"nginx","version":"1.24.0","cpe":"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}
                ]}
                """);
        List<Component> components = reader.read(json);
        assertThat(components).hasSize(2);
        assertThat(components.get(0).ecosystem()).isEqualTo(Ecosystem.MAVEN);
        assertThat(Components.isCpe(components.get(1))).isTrue();

        Path yaml = directory.resolve("infrastructure.yaml");
        Files.writeString(yaml, """
                components:
                  - name: lodash
                    ecosystem: npm
                    version: 4.17.20
                """);
        assertThat(reader.read(yaml)).singleElement().extracting(Component::name).isEqualTo("lodash");
    }

    @Test
    void rejectsUnknownFieldsAndMismatchedCpe(@TempDir Path directory) throws Exception {
        Path unknown = directory.resolve("unknown.json");
        Files.writeString(unknown, "{\"components\":[{\"name\":\"a\",\"ecosystem\":\"npm\",\"version\":\"1.0.0\",\"extra\":true}]}");
        assertThatThrownBy(() -> reader.read(unknown)).isInstanceOf(CheckerException.class)
                .hasMessageContaining("Cannot parse");

        Path mismatch = directory.resolve("mismatch.json");
        Files.writeString(mismatch, "{\"components\":[{\"name\":\"nginx\",\"version\":\"1.25.0\",\"cpe\":\"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*\"}]}");
        assertThatThrownBy(() -> reader.read(mismatch)).isInstanceOf(CheckerException.class)
                .hasMessageContaining("does not match");
    }
}
