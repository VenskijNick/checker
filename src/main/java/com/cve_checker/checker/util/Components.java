package com.cve_checker.checker.util;

import com.cve_checker.checker.model.Component;
import com.cve_checker.checker.model.Ecosystem;
import java.util.Set;
import java.util.TreeSet;

public final class Components {
    private Components() {}

    public static boolean isCpe(Component component) {
        return component.cpe() != null;
    }

    public static String identity(Component component) {
        return isCpe(component)
                ? "cpe:" + component.cpe()
                : component.ecosystem().apiName() + ":" + component.name() + "@" + component.version();
    }

    public static String displayEcosystem(Component component) {
        return isCpe(component) ? "CPE 2.3" : component.ecosystem().apiName();
    }

    public static Component merge(Component left, Component right) {
        if (!identity(left).equals(identity(right))) {
            throw new IllegalArgumentException("Cannot merge different components");
        }
        Set<String> sources = new TreeSet<>(left.sources());
        sources.addAll(right.sources());
        return ModelFactory.component(left.ecosystem(), left.name(), left.version(), left.cpe(), sources);
    }

    public static Component packageComponent(Ecosystem ecosystem, String name, String version, String source) {
        return ModelFactory.packageComponent(ecosystem, name, version, source);
    }

    public static Component cpeComponent(String name, String version, String cpe, String source) {
        return ModelFactory.cpeComponent(name, version, cpe, source);
    }
}
