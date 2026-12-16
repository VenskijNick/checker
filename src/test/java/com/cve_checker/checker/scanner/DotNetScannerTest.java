package com.cve_checker.checker.scanner;

import static org.assertj.core.api.Assertions.assertThat;

import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.DiscoveryResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DotNetScannerTest {
    private final DotNetScanner scanner = new DotNetScanner();

    @Test
    void readsAssetsCentralVersionsPropertiesAndOldConfig(@TempDir Path directory) throws Exception {
        Files.createDirectories(directory.resolve("obj"));
        Files.writeString(directory.resolve("obj/project.assets.json"), """
                {"libraries":{"Newtonsoft.Json/12.0.1":{"type":"package"},"Microsoft.Extensions.Logging/7.0.0":{"type":"package"},"demo/1.0.0":{"type":"project"}}}
                """);
        Files.writeString(directory.resolve("Directory.Packages.props"), """
                <Project><ItemGroup><PackageVersion Include="Serilog" Version="2.12.0" /></ItemGroup></Project>
                """);
        Files.writeString(directory.resolve("app.csproj"), """
                <Project><PropertyGroup><NUnitVersion>3.13.3</NUnitVersion></PropertyGroup><ItemGroup>
                  <PackageReference Include="Serilog" />
                  <PackageReference Include="NUnit"><Version>$(NUnitVersion)</Version></PackageReference>
                  <PackageReference Include="Microsoft.Extensions.Logging" Version="[7.0.0,8.0.0)" />
                  <PackageReference Include="Unresolved.Library" Version="[1.0.0,2.0.0)" />
                </ItemGroup></Project>
                """);
        Files.writeString(directory.resolve("packages.config"), """
                <packages><package id="jQuery" version="3.6.0" /></packages>
                """);
        DiscoveryResult result = scanner.scan(directory, false);
        assertThat(result.components()).extracting(Component::name)
                .contains("Newtonsoft.Json", "Serilog", "NUnit", "jQuery");
        assertThat(result.issues()).singleElement().asString().contains("Unresolved.Library");
    }
}
