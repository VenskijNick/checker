package com.cve_checker.checker;

import com.cve_checker.checker.cli.CliBootstrap;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class CheckerApplication {
    public static void main(String[] args) {
        CliBootstrap.run(CheckerApplication.class, args);
    }
}
