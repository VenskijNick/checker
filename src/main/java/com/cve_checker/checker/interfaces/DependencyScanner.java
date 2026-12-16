package com.cve_checker.checker.interfaces;

import com.cve_checker.checker.model.DiscoveryResult;
import java.nio.file.Path;

public interface DependencyScanner {
    DiscoveryResult scan(Path root, boolean offline);
}
