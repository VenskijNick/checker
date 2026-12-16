# CVE Checker

CVE Checker is a command-line utility that checks exact versions of infrastructure applications and project libraries against the public [OSV](https://osv.dev/) and [NVD](https://nvd.nist.gov/) databases. Scanning is deterministic and does not use AI or agents. Results are saved as a Markdown report with remediation guidance.

## Running the utility

Download the native executable for your operating system and architecture. Java, Maven, and Gradle are not required at runtime.

```bash
chmod +x checker
./checker --project=/path/to/project --report=security-report.md
```

Scan an infrastructure file and a project in the same run:

```bash
./checker \
  --infrastructure=/path/to/infrastructure.json \
  --project=/path/to/project \
  --report=security-report.md
```

On Windows, use `checker.exe` with regular Windows paths. Repeat `--project` to scan multiple directories.

## Infrastructure file

JSON is the primary format:

```json
{
  "components": [
    {
      "name": "org.apache.logging.log4j:log4j-core",
      "ecosystem": "Maven",
      "version": "2.14.1"
    },
    {
      "name": "Newtonsoft.Json",
      "ecosystem": "NuGet",
      "version": "12.0.1"
    },
    {
      "name": "lodash",
      "ecosystem": "npm",
      "version": "4.17.20"
    },
    {
      "name": "nginx",
      "version": "1.24.0",
      "cpe": "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
    }
  ]
}
```

YAML with the same fields is also supported. A package requires `ecosystem`, `name`, and `version`. An infrastructure application requires `name`, `version`, and a CPE 2.3 formatted string. The version embedded in the CPE must match `version`.

## Supported projects

- **Java / Maven:** `pom.xml`, parent POMs, properties, BOMs, dependencyManagement, and transitive dependencies. Resolution is performed by the embedded Maven Resolver.
- **Java / Gradle:** `build.gradle`, `build.gradle.kts`, `gradle.lockfile`, configuration lockfiles, and `gradle/libs.versions.toml`.
- **C# / .NET:** `.csproj`, `Directory.Packages.props`, `packages.config`, `packages.lock.json`, and `obj/project.assets.json`.
- **JavaScript / TypeScript:** `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `package.json`.

A lockfile or assets file provides exact transitive versions. Without one, ranges and dynamic versions are not guessed: the utility reports a warning and exits with code `2`.

## Modes and exit codes

```bash
./checker --project=. --offline
./checker --project=. --fail-on=HIGH
```

- `--offline` uses only the local cache in `~/.cache/checker`.
- `--fail-on=LOW|MEDIUM|HIGH|CRITICAL` returns `1` when a vulnerability at the selected severity or higher is found. The default is `NONE`.
- `0` — the scan completed fully.
- `1` — the `--fail-on` threshold was reached.
- `2` — invalid input, an API failure, or unchecked components. A partial report is still written when possible.

NVD rate-limits anonymous requests. To increase the limit, obtain an NVD API key and set the `NVD_API_KEY` environment variable.

## Development

The project uses Java 21, Spring Boot, and Lombok. Lombok annotation processing is configured explicitly in `pom.xml`.

Source packages are separated by responsibility:

- `cli` — command-line argument handling and exit codes;
- `config` — typed application configuration;
- `dto` — infrastructure input DTOs;
- `exception` — application exceptions;
- `interfaces` — scanner contracts;
- `model` — domain models and enums;
- `scanner` — infrastructure and project dependency scanners;
- `source` — OSV/NVD clients, caching, and vulnerability lookup;
- `util` — static utilities;
- `report` — Markdown report generation.

## Building

Run tests and build the JAR:

```bash
./mvnw clean test
./mvnw package
```

A native build on the current operating system requires GraalVM JDK 25:

```bash
./mvnw -Pnative -DskipTests native:compile
```

The executable is written to `target/checker` or `target/checker.exe`. The `.github/workflows/native-release.yml` workflow builds separate artifacts for Windows, Linux, and macOS.
