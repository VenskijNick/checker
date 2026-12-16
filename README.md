# CVE Checker

CVE Checker is a deterministic command-line scanner for infrastructure applications and project dependencies. It checks exact component versions against the public [OSV](https://osv.dev/) and [NVD](https://nvd.nist.gov/) databases and writes an English Markdown report with remediation guidance.

No AI, agents, source-code analysis model, Java installation, Maven installation, or Gradle installation is required at runtime. The native executable performs the scan directly.

## Features

- Scan an infrastructure JSON or YAML file, one or more project directories, or both in one run.
- Discover Maven, NuGet, and npm dependencies recursively, including transitive dependencies available through resolved dependency models and lockfiles.
- Check Maven/NuGet/npm packages through OSV and infrastructure CPE components through NVD.
- Deduplicate repeated components while retaining every manifest in which they were found.
- Deduplicate related OSV/GHSA/CVE records and display a CVE alias when available.
- Report severity, CVSS score and vector, CWE identifiers, descriptions, publication/modification dates, references, and fixed versions.
- Calculate a numeric score from an OSV CVSS 3.x vector using the [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document). NVD-provided base scores are used directly.
- Cache API responses on disk, support offline scans, and fall back to stale cached data when an API is temporarily unavailable.
- Preserve partial results and clearly list unchecked components instead of treating them as vulnerability-free.
- Return CI-friendly exit codes with an optional severity threshold.
- Produce terminal output and Markdown reports in English.

## Running the utility

Download or build the native executable for your platform. Release automation covers:

- Windows x64;
- Linux x64 and arm64;
- macOS x64 and arm64 (Apple Silicon).

Example for macOS/Linux:

```bash
chmod +x checker
./checker --project=/path/to/project --report=security-report.md
```

Scan an infrastructure file and a project together:

```bash
./checker \
  --infrastructure=/path/to/infrastructure.json \
  --project=/path/to/project \
  --report=security-report.md
```

On Windows, use `checker.exe` and regular Windows paths. Repeat `--project` for multiple project roots:

```bash
./checker --project=/path/to/java-app --project=/path/to/web-app
```

### Command-line options

| Option | Description |
|---|---|
| `--infrastructure=<path>` | Path to an infrastructure JSON/YAML file. May be specified once. |
| `--project=<path>` | Project directory to scan recursively. May be repeated. |
| `--report=<path>` | Markdown output path. Default: `vulnerability-report.md` in the current directory. |
| `--offline` | Use cached responses only; no OSV/NVD network requests are made. |
| `--fail-on=<level>` | `NONE`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. Default: `NONE`. |
| `--help` | Print command usage. |

At least one of `--infrastructure` or `--project` is required.

## Infrastructure input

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

YAML with the same structure is also accepted:

```yaml
components:
  - name: lodash
    ecosystem: npm
    version: 4.17.20
  - name: nginx
    version: 1.24.0
    cpe: "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
```

Two component forms are supported:

- **OSV package:** `ecosystem`, `name`, and `version`. Supported ecosystems are `Maven`, `NuGet`, and `npm`, case-insensitive in the input file.
- **NVD infrastructure application:** `name`, `version`, and `cpe` using a CPE 2.3 formatted string.

Each component must use exactly one form. Unknown fields, missing required fields, unsupported ecosystems, malformed CPE strings, and a mismatch between `version` and the CPE version are rejected with an error.

A CPE is required for deterministic infrastructure matching: a free-form product name alone is not automatically mapped to an NVD vendor/product.

## Project scanning

Project roots are scanned recursively. Common dependency and build-output directories such as `.git`, `.idea`, `node_modules`, `target`, `build`, `dist`, and `bin` are excluded. Source files are not modified.

### Java / Maven

Recognized input: `pom.xml`.

The embedded Maven Resolver handles:

- parent POMs, including local parent paths;
- project and dependency properties;
- dependency management;
- imported BOMs;
- direct and transitive dependencies;
- Maven version and JDK profile activation using current system properties;
- Maven Central and repositories declared in POM files.

The scanner reads dependency descriptors and does not require the target project to be compiled. Invalid or unresolved descriptors are reported as scan issues.

### Java / Gradle

Recognized inputs:

- `build.gradle` and `build.gradle.kts`;
- `settings.gradle` and `settings.gradle.kts` for plugin/classpath declarations;
- `gradle.lockfile` and configuration-specific lockfiles;
- `gradle/libs.versions.toml`.

Supported declarations include common implementation/API/runtime/classpath configurations, platform declarations, direct Maven coordinates, and version-catalog aliases. Lockfiles take precedence for dynamic versions. Dynamic versions without a lockfile are reported as unresolved rather than guessed.

### C# / .NET

Recognized inputs:

- `.csproj` with `PackageReference`;
- `Directory.Packages.props` for Central Package Management;
- `packages.config`;
- `packages.lock.json`;
- `obj/project.assets.json`.

Resolved assets and lockfiles provide exact direct and transitive NuGet versions. Project properties such as `$(NUnitVersion)` are resolved when present. Ranges and unresolved variables without assets/lock data are reported as unresolved.

### JavaScript / TypeScript

TypeScript projects are scanned through their npm package manifests. Recognized inputs:

- `package-lock.json`, including current `packages` data and legacy nested dependencies;
- `pnpm-lock.yaml`;
- `yarn.lock`, including classic and Berry-style entries;
- `package.json` when no lockfile exists in the same directory.

Scoped packages and direct/transitive lockfile entries are supported. `dependencies`, `devDependencies`, and `optionalDependencies` are read from `package.json`. Without a lockfile, only exact versions are checked; ranges are reported as unresolved.

## Vulnerability lookup

### OSV

OSV is used for Maven, NuGet, and npm packages. The client supports:

- batched `/v1/querybatch` requests;
- pagination for batch and individual queries;
- vulnerability detail retrieval through `/v1/vulns/{id}`;
- request deduplication;
- response caching;
- OSV/GHSA/CVE alias merging;
- affected-package filtering;
- fixed-version extraction from affected ranges.

### NVD

NVD CVE API 2.0 is used for infrastructure components identified by CPE. The client supports:

- CPE-based CVE queries;
- result pagination;
- CVSS metrics, CWE data, descriptions, dates, and references;
- vulnerable CPE configuration ranges;
- `versionEndExcluding` and `versionEndIncluding` remediation boundaries;
- NVD rate limiting and optional API-key authentication.

Set an NVD API key through the environment when higher request limits are needed:

```bash
export NVD_API_KEY=your-local-key
```

The key is read from `NVD_API_KEY` and is not written to the report.

## Markdown report

The UTF-8 report contains:

- generation time and online/offline mode;
- OSV/NVD source links;
- checked and unchecked component counts;
- vulnerability totals grouped by Critical, High, Medium, Low, and Unknown severity;
- component name, current version, ecosystem/CPE, and all source manifests;
- CVE/GHSA/OSV identifiers, severity, score, vector, CWE, description, and dates;
- remediation guidance with the lowest applicable fixed version when available;
- vendor/advisory references;
- a separate list of unchecked components and the reasons they were not checked;
- scanner errors, unresolved versions, and partial API failures.

When no fixed version is available, the report points to the vendor advisories instead of inventing a version number.

## Cache, retries, and incomplete scans

By default, responses and the embedded Maven repository are stored under:

```text
~/.cache/checker
```

Cached API responses have a 24-hour TTL. Online scans use fresh cached responses when available. If an API request fails, stale cached data may be used and the report records this condition.

Offline mode uses cached data only. A component without a usable cached response is marked unchecked.

HTTP clients support connection/request timeouts, limited retries for temporary failures, exponential backoff, and `Retry-After`. OSV and NVD pagination are handled automatically. Independent scanners continue after another scanner fails, and a partial report is written when possible.

## CI integration and exit codes

Examples:

```bash
./checker --project=. --fail-on=HIGH
./checker --infrastructure=infrastructure.json --project=. --fail-on=CRITICAL
./checker --project=. --offline
```

| Exit code | Meaning |
|---:|---|
| `0` | The scan completed fully. Vulnerabilities may be present when `--fail-on=NONE`. |
| `1` | At least one vulnerability reached the selected `--fail-on` severity threshold. |
| `2` | Invalid input, an unresolved scanner/API error, or unchecked components made the scan incomplete. |

`LOW` also matches Medium, High, and Critical; `HIGH` also matches Critical. Incomplete scans return `2` so missing data cannot be mistaken for a clean result.

## Development

The project uses Java 21, Spring Boot, and Lombok. Lombok annotation processing is configured explicitly in `pom.xml`.

Source packages are separated by responsibility:

- `cli` — command-line handling, bootstrap, and exit codes;
- `config` — typed application configuration;
- `dto` — infrastructure input DTOs;
- `exception` — application exceptions;
- `interfaces` — scanner contracts;
- `model` — domain records and enums;
- `scanner` — infrastructure and project dependency scanners;
- `source` — OSV/NVD clients, response mapping, caching, and vulnerability lookup;
- `util` — component/model factories, parsers, severity resolution, and CVSS utilities;
- `report` — Markdown report generation.

## Building

Run tests and build the JAR:

```bash
./mvnw clean test
./mvnw package
```

Build a native executable on the current operating system with GraalVM JDK 25:

```bash
./mvnw -Pnative -DskipTests native:compile
```

The executable is written to `target/checker` or `target/checker.exe`.

The `.github/workflows/native-release.yml` workflow runs tests and builds native artifacts for the supported Windows, Linux, and macOS targets. It can be started manually or used for GitHub releases.
