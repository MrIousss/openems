# OpenEMS SBOM Generation & Completeness Verification

This directory contains the tooling for generating CycloneDX SBOMs for OpenEMS artifacts and verifying their completeness against the actual embedded OSGi bundles and JARs inside `openems-edge.jar` and `openems-backend.jar` (SCRUM-10).

## Files

- `ARCHITECTURE.md` — Technical documentation of OpenEMS fat JAR/UI/repo structures, CycloneDX SBOM format, BSI TR-03183-2 mapping, and matching strategy.
- `sbom_common.py` — Shared stdlib-only primitives: CycloneDX JSON loading (preserving `raw` dicts), `SHA-1`/`SHA-256`/`SHA-512` hashing, PURL & version helpers.
- `jar_scanner.py` — Java/OSGi fat JAR inspection, `MANIFEST.MF`/`pom.properties`/`.bnd`/`cnf/pom.xml` scanning, inlined class detection, and bidirectional JAR ↔ SBOM matching.
- `ui_scanner.py` — Angular/npm UI archive (`3rdpartylicenses.txt`) and `ui/package-lock.json` (`SHA-512` + `resolved` URI) scanning and verification.
- `verify_sbom.py` — Completeness verification CLI and Markdown/JSON report formatter composing `sbom_common`, `jar_scanner`, and `ui_scanner`.
- `test_sbom_scanner.py` & `test_verify_sbom.py` — Unit tests (`unittest`).
- `run_local_sbom.sh` — Local/offline wrapper mirroring `.github/workflows/sbom.yml`.
- `../../.github/workflows/sbom.yml` — GitHub Actions workflow (`release: [published]` + `workflow_dispatch`) that builds Edge/Backend JARs, generates CycloneDX SBOMs with Trivy, verifies completeness, publishes the verification summary, and attaches the SBOMs to releases.

---

## Testing Offline / Locally (Without Pushing to GitHub)

You do **not** need to push branches or trigger GitHub Actions to generate, inspect, and verify SBOMs.

### Prerequisites

- **Python 3.10+** (standard library only; no `pip install` needed)
- **Trivy** (`brew install trivy`)
  - For **offline** Java JAR scanning, Trivy needs its Java DB (`~/.cache/trivy/java-db/`) populated once while online (run any `trivy rootfs build/openems-edge.jar` once, or pass `--online` to `run_local_sbom.sh`). After that, `--offline-scan --skip-java-db-update` works completely offline.
- Built release JARs in `build/openems-edge.jar` and `build/openems-backend.jar` (generated via `./gradlew buildEdge buildBackend`, or downloaded from a GitHub Release).

### Option A: Run the Local Pipeline Script (Fastest, 100% Offline)

```bash
# Uses existing build/openems-edge.jar & build/openems-backend.jar, 100% offline
./tools/sbom/run_local_sbom.sh

# Rebuild the JARs first, then generate and verify SBOMs offline
./tools/sbom/run_local_sbom.sh --build

# Fail with exit code 1 if any discrepancies exist (strict CI check mode)
./tools/sbom/run_local_sbom.sh --fail-on-discrepancies

# Also require internal io.openems.* bundles to appear in the SBOM
./tools/sbom/run_local_sbom.sh --include-internal --fail-on-discrepancies
```

Generated files in `build/sbom/`:

- `build/sbom/openems-edge.cdx.json` — Edge CycloneDX SBOM
- `build/sbom/openems-backend.cdx.json` — Backend CycloneDX SBOM
- `build/sbom/openems-ui.cdx.json` — UI CycloneDX SBOM (from `ui/package-lock.json`)
- `build/sbom/verify-edge.md` & `build/sbom/verify-edge.json` — Edge verification reports
- `build/sbom/verify-backend.md` & `build/sbom/verify-backend.json` — Backend verification reports
- `build/sbom/verify-ui.md` & `build/sbom/verify-ui.json` — UI verification reports (when `build/openems-ui.tar.xz` exists)

### Running `verify_sbom.py` Directly

```bash
python3 tools/sbom/verify_sbom.py \
  --artifact build/openems-edge.jar \
  --sbom build/sbom/openems-edge.cdx.json \
  --repo-root . \
  --markdown-output build/sbom/verify-edge.md \
  --json-output build/sbom/verify-edge.json
```

Exit codes:
- `0` — SBOM is complete (or `--no-fail` was passed)
- `1` — Discrepancies detected (missing external JARs, missing wrapper bundles, internal bundles with inlined third-party packages, version mismatches, extra/unmatched SBOM entries, missing bundled UI packages, or missing internal bundles when `--include-internal` is set)
- `2` — Invalid input file or CLI usage error

### Inspecting the Generated SBOMs Locally

```bash
# Count components and inspect specVersion
jq '{bomFormat, specVersion, components: (.components | length), dependencies: (.dependencies | length)}' \
  build/sbom/openems-edge.cdx.json

# List all component PURLs sorted
jq -r '.components[].purl' build/sbom/openems-edge.cdx.json | sort

# Search for a specific library (e.g. gson, log4j, influxdb)
jq '.components[] | select(.purl | test("influxdb"; "i"))' build/sbom/openems-edge.cdx.json

# Optional: Convert Trivy's CycloneDX 1.7 output to CycloneDX 1.6 and validate
cyclonedx convert --input-file build/sbom/openems-edge.cdx.json --output-file build/sbom/openems-edge.v16.cdx.json --output-version v1_6
cyclonedx validate --input-file build/sbom/openems-edge.v16.cdx.json --input-version v1_6
```

### Running the Unit Tests

```bash
python3 -m unittest discover -s tools/sbom -p 'test_*.py' -v
```

### Option B: Run `.github/workflows/sbom.yml` Locally with `act` (Docker)

If you want to test the actual GitHub Actions YAML execution locally without pushing, install [`act`](https://github.com/nektos/act) (`brew install act`) with Docker running:

```bash
# Dry-run / validate workflow graph without executing containers
act workflow_dispatch -W .github/workflows/sbom.yml -P ubuntu-latest=catthehacker/ubuntu:act-latest -n

# Execute the workflow locally using existing build/openems-*.jar and host Trivy cache (macOS)
# (On Linux, replace ${HOME}/Library/Caches/trivy with ${HOME}/.cache/trivy)
act workflow_dispatch \
  -W .github/workflows/sbom.yml \
  -P ubuntu-latest=catthehacker/ubuntu:act-latest \
  --pull=false \
  --bind \
  --input skip_build=true \
  --env TRIVY_SKIP_JAVA_DB_UPDATE=true \
  --env TRIVY_OFFLINE_SCAN=true \
  --container-options "-v ${HOME}/Library/Caches/trivy:/root/.cache/trivy"
```

> **Notes:**
> - On the very first run, omit `--pull=false` so Docker pulls `catthehacker/ubuntu:act-latest` once.
> - `--bind` mounts your working tree directly so `build/sbom/` outputs land right on your host.
> - `skip_build=true` skips the Gradle build inside Docker; omit it to test the full Java 25 + Gradle build inside the container.
> - The `Upload SBOMs and verification reports` step is automatically skipped under `act` (`if: ${{ !env.ACT }}`) because `act` does not support `actions/upload-artifact@v7`'s `mime_type` field, and `Attach SBOMs to GitHub Release` is skipped during `workflow_dispatch`.

---

## Reusing the Scanners for BSI TR-03183-2 Enrichment (Story 6)

BSI TR-03183-2 v2.1.0 enrichment/validation scripts can import `sbom_common`, `jar_scanner`, and `ui_scanner` directly (see [`ARCHITECTURE.md`](ARCHITECTURE.md) for the exact JAR/UI/SBOM structures):

```python
from pathlib import Path
from jar_scanner import extract_embedded_jars, match_jars_to_sbom, scan_java_repo_metadata
from sbom_common import load_sbom_document
from ui_scanner import scan_ui_lockfile

java_repo = scan_java_repo_metadata(Path("."))
jars = extract_embedded_jars(Path("build/openems-edge.jar"))
raw_sbom, comps = load_sbom_document(Path("build/sbom/openems-edge.cdx.json"), "openems-edge.jar")
matches = match_jars_to_sbom(jars, comps)

for comp in comps:
    matched_jars = matches.component_matches.get(comp.index)
    if matched_jars:
        jar = matched_jars[0]
        comp.raw.setdefault("hashes", []).append({"alg": "SHA-512", "content": jar.hashes["SHA-512"]})
        comp.raw.setdefault("properties", []).extend({"name": k, "value": v} for k, v in jar.bsi_properties.items())

# Missing Java wrappers: java_repo["wrappers"][jar.bsn] -> upstream_purls, license, doc_url
# UI lockfile SHA-512 & deployable URIs: scan_ui_lockfile(Path("."))["@angular/core@22.2.5"]
```

---

## How `verify_sbom.py` Works

1. **Recursive Artifact Inspection:** Opens the fat JAR (`openems-edge.jar` / `openems-backend.jar`) as a ZIP archive and recursively extracts metadata for every embedded `.jar` (including nested JARs such as `jar/biz.aQute.launcher-7.5.0.jar/biz.aQute.launcher.pre.jar`):
   - Relative path inside the fat JAR
   - `SHA-1`, `SHA-256`, and `SHA-512` hashes
   - `META-INF/MANIFEST.MF` (`Bundle-SymbolicName`, `Bundle-Version`, `Bundle-Vendor`, `Bundle-License`, `Bundle-DocURL`, `Fragment-Host`)
   - All embedded Maven `pom.properties` (`groupId`, `artifactId`, `version`)
2. **Classification:** Classifies each embedded JAR consistently with `../../report.md`:
   - `external` — third-party libraries
   - `wrapper` — `io.openems.wrapper.*` bundles
   - `internal` — OpenEMS first-party `io.openems.*` bundles
3. **Multi-Strategy Matching:** Matches each embedded JAR against CycloneDX `components[]` via:
   1. Exact relative file path (`aquasecurity:trivy:FilePath`, `syft:location:*:path`, `bsi:component:filename`) — supports multi-module shaded JARs (e.g. `tribuo`, `pax-logging-log4j2`, `fastexcel`)
   2. Exact `SHA-512` / `SHA-256` / `SHA-1` hash
   3. Embedded Maven `groupId:artifactId` (when not conflicting with another component's explicit file path)
   4. `Bundle-SymbolicName` / filename stem fallback
   5. OSGi `Fragment-Host` resolution (marks fragment wrappers like `io.openems.wrapper.gson` as covered when their upstream host bundle `com.google.gson` is present and matched in the SBOM)
4. **Discrepancy Checks:** Reports missing external JARs, missing wrapper bundles, internal `io.openems.*` bundles containing inlined non-OpenEMS `.class` packages (e.g., via bnd `-includeresource: @lib/*.jar`), version mismatches, extra/unmatched SBOM components, and (optionally with `--include-internal`) missing internal OpenEMS bundles.

---

## Verification Result — Latest Release Build

### Test Metadata

| Item | Value |
| --- | --- |
| Verification Date | `2026-12-14` |
| Repository Baseline | `develop` (`f7e71260c7`, post-`2026.11.0`, `2027.1.0-SNAPSHOT`) |
| Artifacts Tested | `build/openems-edge.jar`, `build/openems-backend.jar` (built `2026-12-07`) |
| SBOM Generator | Trivy `0.76.2` (`trivy rootfs --offline-scan --skip-java-db-update --format cyclonedx`) |
| SBOM Format | CycloneDX `1.7` |

### Summary

| Artifact | External JARs | OpenEMS Wrappers | Inlined 3rd-Party in Internal Bundles | Version Mismatches | Extra SBOM Entries | Internal Bundles (info) |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `openems-edge.jar` | `56 / 56` (`100.0%`) | `16 / 22` (`72.7%`) | `4` | `0` | `0` | `1 / 221` (`0.5%`) |
| `openems-backend.jar` | `53 / 53` (`100.0%`) | `10 / 17` (`58.8%`) | `0` | `0` | `0` | `0 / 30` (`0.0%`) |

| UI Artifact | Bundled Packages (`3rdpartylicenses.txt`) | Missing in `openems-ui.cdx.json` | Result |
| --- | --- | ---: | --- |
| `openems-ui.tar.xz` | `43 / 43` (`100.0%`) | `0` | **PASS** |

### Reported Discrepancies

#### `openems-edge.jar` — 6 Missing Wrapper Bundles

| Embedded Path | Bundle-SymbolicName | Version | Reason |
| --- | --- | --- | --- |
| `jar/io.openems.wrapper.jenetics.jar` | `io.openems.wrapper.jenetics` | `9.1.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.kotlinx-coroutines-core-jvm.jar` | `io.openems.wrapper.kotlinx-coroutines-core-jvm` | `1.11.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit-adapter-rxjava3.jar` | `io.openems.wrapper.retrofit-adapter-rxjava3` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit-converter-gson.jar` | `io.openems.wrapper.retrofit-converter-gson` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit-converter-scalars.jar` | `io.openems.wrapper.retrofit-converter-scalars` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit2.jar` | `io.openems.wrapper.retrofit2` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |

#### `openems-edge.jar` — 4 Internal Bundles with Inlined Third-Party Packages

| Embedded Path | Bundle-SymbolicName | Inlined Packages | Class Files | Source |
| --- | --- | --- | ---: | --- |
| `jar/io.openems.edge.bridge.onewire.jar` | `io.openems.edge.bridge.onewire` | `com.dalsemi`, `gnu.io` | `205` | `@lib/RXTXcomm.jar` + vendored OneWireAPI |
| `jar/io.openems.edge.controller.generic.jsonlogic.jar` | `io.openems.edge.controller.generic.jsonlogic` | `io.github.meiskalt7` | `45` | `@lib/json-logic-java-1.0.0.jar` |
| `jar/io.openems.edge.io.revpi.jar` | `io.openems.edge.io.revpi` | `org.clehne` | `1` | `@lib/librevpi-dio-java.jar` |
| `jar/io.openems.edge.katek.edcom.jar` | `io.openems.edge.katek.edcom` | `com.ed` | `33` | Vendored Katek EDCOM (`LGPL-3.0`) |

#### `openems-backend.jar` — 7 Missing Wrapper Bundles

| Embedded Path | Bundle-SymbolicName | Version | Reason |
| --- | --- | --- | --- |
| `jar/io.openems.wrapper.auth0-java-jwt.jar` | `io.openems.wrapper.auth0-java-jwt` | `4.6.2` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.auth0-jwks-rsa.jar` | `io.openems.wrapper.auth0-jwks-rsa` | `0.24.2` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.kotlinx-coroutines-core-jvm.jar` | `io.openems.wrapper.kotlinx-coroutines-core-jvm` | `1.11.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit-adapter-rxjava3.jar` | `io.openems.wrapper.retrofit-adapter-rxjava3` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit-converter-gson.jar` | `io.openems.wrapper.retrofit-converter-gson` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit-converter-scalars.jar` | `io.openems.wrapper.retrofit-converter-scalars` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |
| `jar/io.openems.wrapper.retrofit2.jar` | `io.openems.wrapper.retrofit2` | `3.0.0` | Repackaged without `pom.properties`; not resolved by Trivy |

### Key Conclusions

1. **100% coverage of standard external third-party JARs:** Every non-wrapper third-party JAR (including nested JARs like `biz.aQute.launcher.pre.jar` and multi-artifact shaded JARs like `pax-logging-log4j2` and `tribuo`) is accurately captured in Trivy's CycloneDX SBOM with zero version mismatches and zero extra/phantom entries.
2. **OSGi Fragment wrappers are covered:** `io.openems.wrapper.gson`, `io.openems.wrapper.io.reactivex.rxjava3.rxjava`, and `io.openems.wrapper.paho-mqttv5` attach via `Fragment-Host` to their upstream JARs, which are already present in the SBOM.
3. **Actionable gap identified:** The only missing third-party components are the **6 Edge** and **7 Backend** repackaged `io.openems.wrapper.*` bundles listed above (stripped of `META-INF/maven/**/pom.properties`). Once the wrapper-enrichment step adds their upstream Maven PURLs, `verify_sbom.py` can be switched to strict gating (removing `--no-fail`) to guarantee 100% third-party completeness on every release.
