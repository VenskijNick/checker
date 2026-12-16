package com.cve_checker.checker.cli;

import org.springframework.boot.Banner;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

public final class CliBootstrap {
    private static final int STARTUP_ERROR = 2;

    private CliBootstrap() {}

    public static void run(Class<?> applicationClass, String[] args) {
        SpringApplication application = new SpringApplication(applicationClass);
        application.setBannerMode(Banner.Mode.OFF);
        int exitCode = STARTUP_ERROR;
        try (ConfigurableApplicationContext context = application.run(args)) {
            if (Boolean.getBoolean("spring.aot.processing")) return;
            exitCode = context.getBean(CheckerCli.class).run(new DefaultApplicationArguments(args));
        } catch (SpringApplication.AbandonedRunException e) {
            throw e;
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
        }
        System.exit(exitCode);
    }
}
