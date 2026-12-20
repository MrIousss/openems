# OpenEMS SBOM Tooling — Problem, Structure & Architecture

This document describes the structure of OpenEMS release artifacts, repository dependency metadata, and generated CycloneDX SBOMs, the resulting coverage and compliance gaps, and how the Python modules in `tools/sbom/` are structured to solve them.

---

## 1. Problem Statement

OpenEMS ships three release artifacts:

1. `openems-edge.jar` — bnd executable OSGi fat JAR (~299 embedded JARs)
2. `openems-backend.jar` — bnd executable OSGi fat JAR (~100 embedded JARs)
3. `openems-ui.tar.xz` — compiled Angular/Ionic web bundle

Generating a complete, BSI TR-03183-2 v2.1.0-compliant CycloneDX SBOM for these artifacts faces three structural obstacles:

1. **Repository declarations differ from shipped artifacts:** `cnf/pom.xml` declares ~116 Maven dependencies repository-wide without distinguishing Edge vs. Backend, and excludes local vendored `@lib/*.jar` files.
2. **OSGi/bnd repackaging hides third-party libraries from generic scanners:**
   - Some `io.openems.wrapper.*` bundles strip or lack `META-INF/maven/**/pom.properties` (6 in Edge, 7 in Backend), making them invisible to Trivy.
   - Some internal `io.openems.*` bundles inline third-party `@lib/*.jar` archives directly as `.class` files via bnd `Include-Resource` / `-includeresource.*`.
3. **Compiled UI artifacts carry no package metadata, and raw Trivy SBOMs omit BSI fields:**
   - `openems-ui.tar.xz` contains only minified JS chunks and Angular's `3rdpartylicenses.txt`, so the UI SBOM must be generated from `ui/package-lock.json` and cross-checked against `3rdpartylicenses.txt`.
   - Raw Trivy SBOMs omit BSI TR-03183-2 v2.1.0 required fields (`SHA-512` hashes, `bsi:component:filename`, `executable`/`archive`/`structured` taxonomy properties, creator/supplier metadata, and deployable URIs).

Both **completeness verification (Story 5)** and **BSI TR-03183-2 enrichment (Story 6)** therefore require the same artifact, repository, and SBOM inspection primitives.

---

## 2. Structure of OpenEMS Artifacts & Repository Files

### 2.1 Fat JAR Anatomy (`openems-edge.jar`, `openems-backend.jar`)

An OpenEMS release JAR is a standard ZIP archive built by `biz.aQute.bnd`:

```text
openems-edge.jar
├── META-INF/MANIFEST.MF        # Main-Class: bnd EmbeddedLauncher
├── aQute/launcher/...          # bnd bootstrap classes
├── launcher.properties         # OSGi runbundles configuration
└── jar/                        # Embedded OSGi bundle JARs (298 in Edge, 99 in Backend)
    ├── gson-2.15.0.jar
    ├── biz.aQute.launcher-7.5.0.jar
    │   └── biz.aQute.launcher.pre.jar   # Nested JAR inside an embedded JAR (+1)
    ├── io.openems.wrapper.gson.jar
    ├── io.openems.wrapper.tribuo.jar
    ├── io.openems.wrapper.retrofit2.jar
    ├── io.openems.edge.common.jar
    └── io.openems.edge.controller.generic.jsonlogic.jar
```

Each embedded `.jar` contains `META-INF/MANIFEST.MF`, `.class` files, and optionally one or more `META-INF/maven/<groupId>/<artifactId>/pom.properties` files (some wrappers place them under `OSGI-OPT/src/META-INF/maven/`).

> **Manifest format note:** Per the JAR specification, `MANIFEST.MF` wraps lines longer than 72 bytes onto continuation lines prefixed with a single leading space (`" "`). Signed JARs append per-entry digest sections after the first blank line; only the main section before the first blank line contains bundle headers.

#### Embedded JAR Categories

| Category | Example (`openems-edge.jar`) | Characteristics | Trivy Detection |
| --- | --- | --- | --- |
| **External JAR** (`external`) | `jar/gson-2.15.0.jar`, nested `biz.aQute.launcher.pre.jar` | Standard third-party JAR with `pom.properties` | Detected (`56/56` Edge, `53/53` Backend) |
| **OSGi Fragment Wrapper** (`wrapper`) | `jar/io.openems.wrapper.gson.jar` | `Bundle-Version: 0`, `Fragment-Host: com.google.gson`, no `pom.properties`; attaches to host bundle at runtime | Not emitted separately (host JAR is emitted) |
| **Multi-/Single-JAR Wrapper with POM** (`wrapper`) | `jar/io.openems.wrapper.tribuo.jar` | Repackaged by bnd with 1–8 `pom.properties` preserved | Detected; emits 1 SBOM component per `pom.properties` sharing the same `FilePath` |
| **Stripped Wrapper without POM** (`wrapper`) | `jar/io.openems.wrapper.retrofit2.jar` | Repackaged by bnd without `pom.properties`; only bnd's `MANIFEST.MF` remains (no Maven `groupId`) | **Missed** (`6` Edge, `7` Backend) |
| **Pure Internal Bundle** (`internal`) | `jar/io.openems.edge.common.jar` | `Bundle-SymbolicName: io.openems.*`, only `io/openems/**` classes | Skipped (first-party code) |
| **Internal Bundle with Inlined 3rd-Party Classes** (`internal`) | `jar/io.openems.edge.controller.generic.jsonlogic.jar` | `io.openems.*` bundle containing non-`io/openems/` `.class` packages unzipped from `@lib/*.jar` or vendored source | **Missed** (`5` in Edge) |

### 2.2 Repository Metadata Files

The repository supplies the upstream coordinates and hashes missing from stripped JARs and UI SBOMs:

- **`io.openems.wrapper/bnd.bnd`** — `-buildpath` maps each wrapped Maven artifact to its exact `groupId:artifactId;version='...'`.
- **`io.openems.wrapper/<name>.bnd`** — declares `Bundle-License`, `Bundle-Version`, `Bundle-DocURL`, `Fragment-Host`, and `Include-Resource: @<artifact>-<ver>.jar` (or `@lib/<name>.jar`). Matching the included JAR stem against `-buildpath` (with `cnf/pom.xml` as fallback) recovers the upstream Maven PURL. `OSGI-OPT/src=...` entries are source JARs and are skipped.
- **`cnf/pom.xml`** — repository-wide Maven `<dependency>` list (`groupId`, `artifactId`, `version`).
- **`io.openems.*/bnd.bnd`** — internal bundles declaring `Include-Resource` or `-includeresource.*` with `@lib/*.jar`. Local vendored JARs are only read if their resolved path stays inside `repo_root`.

### 2.3 UI Archive & Lockfile (`openems-ui.tar.xz`, `ui/package-lock.json`)

- **`openems-ui.tar.xz`** contains minified JavaScript chunks and Angular's `openems-ui/3rdpartylicenses.txt`, which lists every third-party package bundled into the production build (`Package: <name>` / `License: <spdx>`).
- **`ui/package-lock.json`** (lockfile v3) contains the full dependency tree under `packages`. Entries with `"dev": true` or `"devOptional": true` are development-only and excluded. Runtime entries (`163` packages) carry:
  - `version`, `license`, `resolved` (download URI — BSI §5.2.4)
  - `integrity` (Base64 SRI string such as `sha512-...`, which decodes to the hex `SHA-512` hash — BSI §5.2.2).

---

## 3. CycloneDX JSON SBOM Structure & BSI TR-03183-2 Mapping

Trivy generates CycloneDX JSON (`specVersion: "1.7"`, convertible losslessly to `1.6` via `cyclonedx convert`):

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "serialNumber": "urn:uuid:...",
  "metadata": { "timestamp": "...", "tools": {}, "component": {} },
  "components": [
    {
      "bom-ref": "pkg:maven/com.google.code.gson/gson@2.15.0",
      "type": "library",
      "group": "com.google.code.gson",
      "name": "gson",
      "version": "2.15.0",
      "hashes": [{ "alg": "SHA-1", "content": "..." }],
      "licenses": [{ "license": { "id": "Apache-2.0" } }],
      "purl": "pkg:maven/com.google.code.gson/gson@2.15.0",
      "properties": [
        { "name": "aquasecurity:trivy:FilePath", "value": "openems-edge.jar/jar/gson-2.15.0.jar" }
      ]
    }
  ],
  "dependencies": [ ... ],
  "vulnerabilities": []
}
```

### BSI TR-03183-2 v2.1.0 Taxonomy Properties

For Java JAR components, `EmbeddedJar.bsi_properties` derives the required BSI CycloneDX property taxonomy values:

- `bsi:component:filename` — embedded JAR filename (e.g. `gson-2.15.0.jar`)
- `bsi:component:executable` — `"executable"` if the JAR contains `.class` files, else `"non-executable"`
- `bsi:component:archive` — `"archive"`
- `bsi:component:structured` — `"structured"`

---

## 4. Solution Architecture & Module Separation

The tooling under `tools/sbom/` separates **shared SBOM primitives**, **Java/OSGi JAR logic**, **Angular/UI logic**, and **verification reporting** into four focused, standard-library-only modules:

```mermaid
flowchart TB
    COMMON["sbom_common.py\n(Shared: hashing, CycloneDX JSON,\nPURL & version helpers)"]
    JAR["jar_scanner.py\n(Java/OSGi: fat JAR walk, MANIFEST/POM,\n.bnd & pom.xml scan, JAR <-> SBOM match)"]
    UI["ui_scanner.py\n(UI/npm: tar.xz 3rdpartylicenses.txt,\npackage-lock.json SHA-512, UI check)"]
    VERIFY["verify_sbom.py\n(Story 5: CLI, VerificationReport,\nMarkdown & JSON output)"]
    BSI["Story 6 (BSI Enrichment)\n(Reuses sbom_common + jar_scanner + ui_scanner)"]

    JAR --> COMMON
    UI --> COMMON
    VERIFY --> COMMON
    VERIFY --> JAR
    VERIFY --> UI
    BSI -.-> COMMON
    BSI -.-> JAR
    BSI -.-> UI
```

| Module | Responsibility |
| --- | --- |
| [`sbom_common.py`](sbom_common.py) | `SbomComponent`, `compute_hashes` (`SHA-1`/`SHA-256`/`SHA-512`), `load_sbom_document` (preserves `raw` dicts for in-place enrichment), `parse_purl`, `build_maven_purl`, `build_npm_purl`, `versions_compatible`. |
| [`jar_scanner.py`](jar_scanner.py) | `EmbeddedJar`, `JarSbomMatches`, `extract_embedded_jars`, `parse_manifest`, `parse_pom_properties`, `classify_jar`, `find_inlined_packages`, `parse_bnd_file`, `scan_java_repo_metadata`, `match_jars_to_sbom`. |
| [`ui_scanner.py`](ui_scanner.py) | `is_tar_artifact`, `scan_ui_tarball`, `scan_ui_lockfile`, `verify_ui_tarball`. |
| [`verify_sbom.py`](verify_sbom.py) | Story 5 CLI, `VerificationReport`, `verify_sbom`, Markdown/JSON formatters. |

---

## 5. JAR ↔ SBOM Matching Strategy

`jar_scanner.match_jars_to_sbom()` links embedded JARs to CycloneDX components bidirectionally (`jar_matches` for verification, `component_matches` for BSI enrichment) in two passes:

1. **Pass 1 — Direct Matching (strongest signal first):**
   1. **Exact relative file path** (`aquasecurity:trivy:FilePath`, `syft:location:*:path`, or `bsi:component:filename`, after stripping the `<artifact_filename>/` prefix). Supports 1-to-many multi-POM wrappers such as `tribuo` (1 JAR → 8 components).
   2. **Cryptographic hash** (`SHA-512` → `SHA-256` → `SHA-1`).
   3. **Embedded Maven `groupId:artifactId`** (skipped if the candidate component's explicit `FilePath` points to a different JAR).
   4. **`Bundle-SymbolicName` / filename stem fallback** (likewise skipped on conflicting `FilePath`).
2. **Pass 2 — OSGi `Fragment-Host` Resolution:**
   - Any unmatched JAR declaring `Fragment-Host` whose host `Bundle-SymbolicName` matched in Pass 1 is marked as `fragment_covered` (e.g. `io.openems.wrapper.gson` → `com.google.gson`).
3. **Reverse Check (`unmatched_components`):**
   - Flags SBOM components that did not match any embedded JAR in the artifact.
4. **Version Consistency:**
   - Compares artifact version vs. SBOM version with `versions_compatible()` (normalizing OSGi `.` vs. Maven `-`/`_` qualifiers, e.g. `33.8.0.jre` == `33.8.0-jre`).
