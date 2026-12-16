package com.cve_checker.checker.scanner;

import com.cve_checker.checker.dto.InfrastructureDocument;
import com.cve_checker.checker.dto.InfrastructureEntry;
import com.cve_checker.checker.exception.CheckerException;
import com.cve_checker.checker.util.EcosystemParser;
import com.cve_checker.checker.util.ModelFactory;
import com.cve_checker.checker.model.Ecosystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;
import org.springframework.stereotype.Component;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.dataformat.yaml.YAMLMapper;

@Component
@RegisterReflectionForBinding({InfrastructureDocument.class, InfrastructureEntry.class})
public class InfrastructureReader {
    private final YAMLMapper mapper = YAMLMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    public List<com.cve_checker.checker.model.Component> read(Path path) {
        String source = path.toAbsolutePath().normalize().toString();
        if (!Files.isRegularFile(path)) {
            throw new CheckerException("Infrastructure file does not exist: " + source);
        }
        InfrastructureDocument document;
        try {
            document = mapper.readValue(path.toFile(), InfrastructureDocument.class);
        } catch (Exception e) {
            throw new CheckerException("Cannot parse infrastructure file " + source + ": " + e.getMessage(), e);
        }
        if (document == null || document.getComponents() == null) {
            throw new CheckerException("Infrastructure file must contain a 'components' array: " + source);
        }
        List<com.cve_checker.checker.model.Component> result = new ArrayList<>();
        for (int i = 0; i < document.getComponents().size(); i++) {
            InfrastructureEntry entry = document.getComponents().get(i);
            result.add(convert(entry, source, i));
        }
        return result;
    }

    private com.cve_checker.checker.model.Component convert(InfrastructureEntry entry, String source, int index) {
        String location = "Component #" + (index + 1) + " in " + source;
        if (entry == null || blank(entry.getName()) || blank(entry.getVersion())) {
            throw new CheckerException(location + ": 'name' and 'version' are required");
        }
        boolean packageEntry = !blank(entry.getEcosystem());
        boolean cpeEntry = !blank(entry.getCpe());
        if (packageEntry == cpeEntry) {
            throw new CheckerException(location + ": specify exactly one of 'ecosystem' or 'cpe'");
        }
        if (packageEntry) {
            try {
                Ecosystem ecosystem = EcosystemParser.parse(entry.getEcosystem());
                return ModelFactory.packageComponent(
                        ecosystem, entry.getName(), entry.getVersion(), source);
            } catch (IllegalArgumentException e) {
                throw new CheckerException(location + ": " + e.getMessage(), e);
            }
        }
        validateCpe(entry.getCpe(), entry.getVersion(), location);
        return ModelFactory.cpeComponent(entry.getName(), entry.getVersion(), entry.getCpe(), source);
    }

    private void validateCpe(String cpe, String version, String location) {
        String[] parts = cpe.split("(?<!\\\\):", -1);
        if (parts.length != 13 || !parts[0].equals("cpe") || !parts[1].equals("2.3")) {
            throw new CheckerException(location + ": 'cpe' must be a CPE 2.3 formatted string");
        }
        if (!parts[5].equals(version)) {
            throw new CheckerException(location + ": CPE version '" + parts[5]
                    + "' does not match version '" + version + "'");
        }
    }

    private boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
