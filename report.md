# SBOM Tool Evaluation Report — OpenEMS

## 1. Executive Summary
Evaluating SBOM generation tools against freshly built release artifacts (`openems-edge.jar`, `openems-backend.jar`, and OpenEMS UI): **Syft**, **Trivy**, **cdxgen**, **`@cyclonedx/cyclonedx-npm`**, and the **CycloneDX Gradle Plugin** (plus architectural assessment of the Maven plugin) are compared here.

---
## 2. Scope, Criteria & Terminology
**Targets:** 
  - `openems-edge.jar` (contains `22` `io.openems.wrapper.*` bundles), 
  - `openems-backend.jar` (`17` `io.openems.wrapper.*` bundles), and 
  - OpenEMS UI (`ui/package-lock.json` / `ui/target/`).
**Criteria:** 
- Detected external components
- `purl` coverage
- dependency graph completeness
- wrapper library recognition
- CycloneDX `1.6` compliance
- BSI TR-03183-2 v2.1.0 field readiness
- runtime
- license compatibility
- maintenance status

### Key Terminology
- **`purl` (Package URL):** Standardized package identifier (`pkg:<type>/<namespace>/<name>@<version>`, e.g., `pkg:maven/com.google.code.gson/gson@2.15.0`) required by vulnerability databases (OSV, GHSA, NVD) to match components to CVEs.
- **Wrappers (`io.openems.wrapper.*`):** Third-party Java libraries repackaged as OSGi bundles via `io.openems.wrapper`. Repackaging can cause SBOM tools to miss libraries or emit non-upstream `io.openems.wrapper.*` identifiers that CVE databases do not recognize.
- **Component Classification (External / Internal / WrapOnly):** Because CycloneDX / Syft does not include a built-in `internal` flag, components are classified by `purl` namespace: `io.openems.wrapper.*` → **WrapOnly**; other `openems` identifiers (e.g., `pkg:maven/io.openems.edge.*`, `openems-ui`) → **Internal**; all other third-party libraries → **External**.

---

## 3. Test Environment & Reproducibility

|Item|Value|
|---|---|
|OpenEMS Commit|`2d267f3383` (`develop`)|
|Evaluation Date|`2026-12-07`|
|Java / Node.js / npm|`openjdk 27.0.1.0.3` / `Node v24.22.3` / `npm 11.19.1`|
|Syft|`1.57.2`|
|Trivy|`0.76.2`|
|cdxgen|`npx @cyclonedx/cdxgen` (latest)|
|`@cyclonedx/cyclonedx-npm`|`npx @cyclonedx/cyclonedx-npm` (latest, with `--ignore-npm-errors`)|
|CycloneDX Gradle Plugin|`org.cyclonedx.bom` `3.6.1`|
|CycloneDX CLI (Validator)|`0.33.1`|

---

## 4. Tool Comparison Results

<table> <thead> <tr> <th align="left">Tool</th> <th align="left">Artifact</th> <th align="center">Spec</th> <th align="center">1.6 Valid</th> <th align="right">External</th> <th align="right">Internal</th> <th align="right">WrapOnly</th> <th align="right">With PURL</th> <th align="right">Dep Graph</th> <th align="center">Wrappers (Up / Wrap / Miss)</th> <th align="right">Runtime</th> </tr> </thead> <tbody> <tr> <td><strong>Syft</strong></td> <td><code>openems-edge.jar</code></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>84</code></td> <td align="right"><code>223</code></td> <td align="right"><code>13</code></td> <td align="right"><code>319</code></td> <td align="right"><code>9</code></td> <td align="center"><code>15</code> / <code>6</code> / <code>1</code></td> <td align="right"><code>2.57s</code></td> </tr> <tr> <td></td> <td><code>openems-backend.jar</code></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>65</code></td> <td align="right"><code>32</code></td> <td align="right"><code>9</code></td> <td align="right"><code>105</code></td> <td align="right"><code>5</code></td> <td align="center"><code>9</code> / <code>7</code> / <code>1</code></td> <td align="right"><code>1.60s</code></td> </tr> <tr> <td></td> <td><code>ui/package-lock.json</code></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>164</code></td> <td align="right"><code>1</code></td> <td align="right"><code>0</code></td> <td align="right"><code>164</code></td> <td align="right"><code>65</code></td> <td align="center">—</td> <td align="right"><code>0.92s</code></td> </tr> <tr style="border-top: 3px solid currentColor;"> <td><strong>cdxgen</strong></td> <td><code>openems-edge.jar</code> <em>(unpacked)</em></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>67</code></td> <td align="right"><code>1</code></td> <td align="right"><code>8</code></td> <td align="right"><code>76</code></td> <td align="right"><code>0</code></td> <td align="center"><code>14</code> / <code>7</code> / <code>1</code></td> <td align="right"><code>41.12s</code></td> </tr> <tr> <td></td> <td><code>openems-backend.jar</code> <em>(unpacked)</em></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>59</code></td> <td align="right"><code>0</code></td> <td align="right"><code>6</code></td> <td align="right"><code>65</code></td> <td align="right"><code>0</code></td> <td align="center"><code>8</code> / <code>6</code> / <code>3</code></td> <td align="right"><code>7.22s</code></td> </tr> <tr> <td></td> <td><code>ui</code></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>124</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>124</code></td> <td align="right"><code>125</code></td> <td align="center">—</td> <td align="right"><code>13.73s</code></td> </tr> <tr style="border-top: 3px solid currentColor;"> <td><strong>Trivy</strong></td> <td><code>openems-edge.jar</code> <em>(<code>rootfs</code>)</em></td> <td align="center"><code>1.7</code></td> <td align="center">No*</td> <td align="right"><code>84</code></td> <td align="right"><code>1</code></td> <td align="right"><code>0</code></td> <td align="right"><code>85</code></td> <td align="right"><code>86</code></td> <td align="center"><code>15</code> / <code>0</code> / <code>7</code></td> <td align="right"><code>1.11s</code></td> </tr> <tr> <td></td> <td><code>openems-backend.jar</code> <em>(<code>rootfs</code>)</em></td> <td align="center"><code>1.7</code></td> <td align="center">No*</td> <td align="right"><code>65</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>65</code></td> <td align="right"><code>66</code></td> <td align="center"><code>9</code> / <code>0</code> / <code>8</code></td> <td align="right"><code>0.49s</code></td> </tr> <tr> <td></td> <td><code>ui/package-lock.json</code> <em>(<code>fs</code>)</em></td> <td align="center"><code>1.7</code></td> <td align="center">No*</td> <td align="right"><code>164</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>163</code></td> <td align="right"><code>164</code></td> <td align="center">—</td> <td align="right"><code>0.05s</code></td> </tr> <tr style="border-top: 3px solid currentColor;"> <td><strong><code>@cyclonedx/cyclonedx-npm</code></strong></td> <td><code>ui/package.json</code> <em>(<code>--ignore-npm-errors</code>)</em></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>130</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>130</code></td> <td align="right"><code>142</code></td> <td align="center">—</td> <td align="right"><code>1.09s</code></td> </tr> <tr style="border-top: 3px solid currentColor;"> <td><strong>CycloneDX Gradle Plugin</strong></td> <td>Root project <em>(<code>:cyclonedxBom</code>)</em></td> <td align="center"><code>1.6</code></td> <td align="center">Yes</td> <td align="right"><code>38</code>**</td> <td align="right"><code>250</code></td> <td align="right"><code>0</code></td> <td align="right"><code>288</code></td> <td align="right"><code>289</code></td> <td align="center"><code>0</code> / <code>0</code> / all</td> <td align="right"><code>54.00s</code></td> </tr> </tbody> </table>

_*Trivy `0.76.2` emits CycloneDX `1.7` (no CLI flag for `1.6`). Conversion via `cyclonedx convert --output-version v1_6` was verified to pass `v1_6` schema validation without losing any components or dependencies._ _**All `38` external entries found by `org.cyclonedx.bom` `3.6.1` are Checkstyle (`11.1.0`) and JaCoCo (`0.8.15`) build-tool dependencies; `0` OpenEMS bnd runtime dependencies were detected._

### Tool-Specific Observations
- **UI Artifact Limitation (`ui/target/` vs. `ui/package-lock.json`):** The compiled Angular release bundle (`ui/target/` / `openems-ui.tar.xz`) contains only minified JavaScript chunks and assets without `package.json` or `package-lock.json` metadata (`0` detectable components). UI SBOMs must therefore be generated from `ui/package-lock.json` with `devDependencies` excluded.
- **Trivy:** Requires `trivy rootfs` (plus a one-time ~965 MiB `trivy-java-db` download, cacheable in CI) because `trivy fs` skips `.jar` files. Produces clean third-party-only Java SBOMs and full dependency graphs across all three artifacts. Unresolved wrapper JARs are omitted from the SBOM (logged under `--debug`).
- **Syft:** Matches Trivy's exact external component counts (`84` / `65` / `164`) and produces native CycloneDX `1.6` without an external Java DB. However, it inflates raw totals with `223` / `32` internal `io.openems.*` bundles (not tracked by CVE databases) and generates minimal Java dependency graphs (`9` / `5`).
- **cdxgen:** Returns `0` components on single fat JARs unless unpacked first, is significantly slower (`41.12s` Edge), generates `0` Java dependency graph entries, detects fewer external Java components (`67` Edge / `59` Backend), and leaks UI `devDependencies` (`eslint-plugin`, `jasmine`, `jasminewd2`) labeled `scope: required` despite `--required-only`.
- **`@cyclonedx/cyclonedx-npm`:** Fails by default on OpenEMS UI (`npm error code ELSPROBLEMS`) due to an upstream peer-dependency mismatch (`@ngx-formly/core@10.0.1` vs. `@ngx-formly/ionic@8.0.0`; see `important-mismatch-information.md`). With `--ignore-npm-errors`, it produces a clean runtime-only CycloneDX `1.6` UI SBOM (`130` components, `142` dependency entries) in `1.09s`, but covers UI only.
- **CycloneDX Gradle / Maven Plugins:** Empirical testing of `org.cyclonedx.bom` `3.6.1` confirmed that Gradle only sees standard Gradle plugin configurations (Checkstyle and JaCoCo — even reporting Checkstyle's older `guava:33.5.0-jre` and `commons-lang3:3.8.1` instead of Edge's `33.8.0-jre` and `3.22.0`) and detects **0** `biz.aQute.bnd` runtime dependencies. Similarly, `cnf/pom.xml` mixes all ~114 repository dependencies in one file without separating Edge vs. Backend and omits local wrapper JARs (`io.openems.wrapper/lib/Java-WebSocket.jar`).

---

## 5. Wrapper Library Recognition (`io.openems.wrapper.*`)
Classification of all `22` Edge and `17` Backend wrapper bundles:
- **`UPSTREAM`:** Resolved to a real upstream Maven Central `purl` (CVE-scannable).
- **`WRAPPER`:** Listed only under a non-upstream `io.openems.wrapper.*` identifier (not matched by CVE databases).
- **`MISS`:** Not present in the SBOM.

### Summary

|Tool|Edge: Upstream|Edge: WrapperOnly|Edge: Missed|Backend: Upstream|Backend: WrapperOnly|Backend: Missed|
|---|---|---|---|---|---|---|
|**Syft**|`15`|`6`|`1`|`9`|`7`|`1`|
|**cdxgen**|`14`|`7`|`1`|`8`|`6`|`3`|
|**Trivy**|`15`|`0`|`7`|`9`|`0`|`8`|

### Per-Wrapper Breakdown

|Wrapper (`io.openems.wrapper.*`)|Artifacts|Syft|cdxgen|Trivy|
|---|---|---|---|---|
|`Java-WebSocket`|Edge, Backend|`UPSTREAM`|`WRAPPER`|`UPSTREAM`|
|`aXMLRPC`|Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`auth0-java-jwt`|Backend|`WRAPPER`|`MISS`|`MISS`|
|`auth0-jwks-rsa`|Backend|`WRAPPER`|`MISS`|`MISS`|
|`eu.chargetime.ocpp`|Edge|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`fastexcel`|Edge, Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`gson`|Edge, Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`influxdb-client-core`|Edge, Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`influxdb-client-java`|Edge, Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`influxdb-client-utils`|Edge, Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`influxdb-flux-dsl`|Edge, Backend|`MISS`|`MISS`|`MISS`|
|`io.reactivex.rxjava3.rxjava`|Edge, Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`javaluator`|Edge|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`javax.activation`|Edge|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`jenetics`|Edge|`WRAPPER`|`WRAPPER`|`MISS`|
|`kotlinx-coroutines-core-jvm`|Edge, Backend|`WRAPPER`|`WRAPPER`|`MISS`|
|`olcut`|Edge|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`opczip`|Edge, Backend|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`paho-mqttv5`|Edge|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`retrofit-adapter-rxjava3`|Edge, Backend|`WRAPPER`|`WRAPPER`|`MISS`|
|`retrofit-converter-gson`|Edge, Backend|`WRAPPER`|`WRAPPER`|`MISS`|
|`retrofit-converter-scalars`|Edge, Backend|`WRAPPER`|`WRAPPER`|`MISS`|
|`retrofit2`|Edge, Backend|`WRAPPER`|`WRAPPER`|`MISS`|
|`sdnotify`|Edge|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|
|`tribuo`|Edge|`UPSTREAM`|`UPSTREAM`|`UPSTREAM`|

---

## 6. BSI TR-03183-2 v2.1.0 Readiness (Syft vs. Trivy)

Component-level fields (`ExtVer` through `BSI File`) are evaluated on **External** third-party components only so internal `io.openems.*` bundles do not inflate coverage.

<table> <thead> <tr> <th align="left">Tool</th> <th align="left">Artifact</th> <th align="right">Ext</th> <th align="right">Int</th> <th align="right">Wrap</th> <th align="center">Time</th> <th align="center">Creator</th> <th align="center">NoVuln</th> <th align="right">ExtVer</th> <th align="right">ExtPURL</th> <th align="right">ExtLic</th> <th align="right">ExtSupp</th> <th align="right">ExtHash</th> <th align="right">SHA-512</th> <th align="right">BSI File</th> <th align="right">Deps</th> </tr> </thead> <tbody> <tr> <td><strong>Syft</strong></td> <td><code>edge</code></td> <td align="right"><code>84</code></td> <td align="right"><code>223</code></td> <td align="right"><code>13</code></td> <td align="center">Yes</td> <td align="center">No</td> <td align="center">Yes</td> <td align="right"><code>84</code></td> <td align="right"><code>84</code></td> <td align="right"><code>67</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>9</code></td> </tr> <tr> <td></td> <td><code>backend</code></td> <td align="right"><code>65</code></td> <td align="right"><code>32</code></td> <td align="right"><code>9</code></td> <td align="center">Yes</td> <td align="center">No</td> <td align="center">Yes</td> <td align="right"><code>65</code></td> <td align="right"><code>65</code></td> <td align="right"><code>60</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>5</code></td> </tr> <tr> <td></td> <td><code>ui</code></td> <td align="right"><code>164</code></td> <td align="right"><code>1</code></td> <td align="right"><code>0</code></td> <td align="center">Yes</td> <td align="center">No</td> <td align="center">Yes</td> <td align="right"><code>163</code></td> <td align="right"><code>163</code></td> <td align="right"><code>163</code></td> <td align="right"><code>0</code></td> <td align="right"><code>1</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>65</code></td> </tr> <tr style="border-top: 3px solid currentColor;"> <td><strong>Trivy</strong></td> <td><code>edge</code></td> <td align="right"><code>84</code></td> <td align="right"><code>1</code></td> <td align="right"><code>0</code></td> <td align="center">Yes</td> <td align="center">No</td> <td align="center">Yes</td> <td align="right"><code>84</code></td> <td align="right"><code>84</code></td> <td align="right"><code>61</code></td> <td align="right"><code>0</code></td> <td align="right"><code>84</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>86</code></td> </tr> <tr> <td></td> <td><code>backend</code></td> <td align="right"><code>65</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="center">Yes</td> <td align="center">No</td> <td align="center">Yes</td> <td align="right"><code>65</code></td> <td align="right"><code>65</code></td> <td align="right"><code>56</code></td> <td align="right"><code>0</code></td> <td align="right"><code>65</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>66</code></td> </tr> <tr> <td></td> <td><code>ui</code></td> <td align="right"><code>164</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="center">Yes</td> <td align="center">No</td> <td align="center">Yes</td> <td align="right"><code>163</code></td> <td align="right"><code>163</code></td> <td align="right"><code>163</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>0</code></td> <td align="right"><code>164</code></td> </tr> </tbody> </table>

- On external components, Syft and Trivy achieve identical `ExtVer` and `ExtPURL` coverage (`84/84`, `65/65`, `163/164`) and comparable license coverage (`67` vs. `61` Edge, `60` vs. `56` Backend, `163` vs. `163` UI).
- Neither tool satisfies BSI TR-03183-2 v2.1.0 out of the box: both require post-processing in Story 6 for SBOM creator contact metadata (`metadata.authors`/`supplier`), component `supplier`/`publisher`, per-component `SHA-512` hashes, and `bsi:component:filename` properties.
- **Trivy advantage:** `dependencies[]` is mandatory under BSI TR-03183-2 v2.1.0 and is already complete in Trivy (`86` / `66` / `164`), whereas Syft leaves Java dependencies sparse (`9` / `5`).

---

## 7. License & Maintenance Status

|Tool|Repository|License (SPDX)|OpenEMS-Compatible|Latest Release & Date|Stars|Maintenance Status|
|---|---|---|---|---|---|---|
|**Trivy**|`aquasecurity/trivy`|`Apache-2.0`|Yes|`v0.77.0` (`2026-12-01`)|`40,073`|Very active (last push `2026-12-07`, 366 open issues)|
|**Syft**|`anchore/syft`|`Apache-2.0`|Yes|`v1.57.2` (`2026-11-16`)|`10,035`|Active (last push `2026-12-04`, 797 open issues)|
|**cdxgen**|`cdxgen/cdxgen`|`Apache-2.0`|Yes|`v13.9.0` (`2026-11-27`)|`1,149`|Active (last push `2026-12-05`, 452 open issues)|
|**`@cyclonedx/cyclonedx-npm`**|`CycloneDX/cyclonedx-node-npm`|`Apache-2.0`|Yes|`v7.0.1` (`2026-11-13`)|`154`|Active (last push `2026-12-05`, 26 open issues)|
|**CycloneDX Gradle Plugin**|`CycloneDX/cyclonedx-gradle-plugin`|`Apache-2.0`|Yes|`3.6.1` (`2026-11-13`)|`244`|Active (last push `2026-11-24`, 103 open issues)|

All candidates use `Apache-2.0`, which is compatible with OpenEMS's `EPL-2.0` and `AGPL-3.0` licenses.

---

## 8. Final Recommendation & Next Steps

### Direct Comparison: Syft vs. Trivy
Because both tools resolve the exact same upstream Maven wrappers (`15/22` Edge, `9/17` Backend) and miss `influxdb-flux-dsl`, both require the same wrapper-enrichment and completeness verification step (Stories 2–5). Syft's non-upstream `io.openems.wrapper.*` entries therefore do not eliminate that implementation effort.

| Criterion                           | Syft                                                              | Trivy                                                                                             |
| ----------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| **External third-party components** | `84` Edge / `65` Backend / `164` UI                               | `84` Edge / `65` Backend / `164` UI                                                               |
| **Dependency graph**                | Minimal on Java (`9` Edge / `5` Backend / `65` UI)                | Complete across all 3 artifacts (`86` Edge / `66` Backend / `164` UI)                             |
| **CycloneDX `1.6`**                 | Native `1.6`                                                      | Emits `1.7`; requires lossless `cyclonedx convert --output-version v1_6` if `1.7` is not accepted |
| **External DB / CI setup**          | None                                                              | Requires `trivy-java-db` (~965 MiB), mitigated via GitHub Actions caching                         |
| **Runtime (cached)**                | `2.57s` / `1.60s` / `0.92s`                                       | `1.11s` / `0.49s` / `0.05s`                                                                       |
| **Internal `io.openems.*` bundles** | Included (`223` Edge / `32` Backend; not needed for CVE scanning) | Excluded (third-party libraries only, matching Story 2 scope)                                     |
| **Toolchain reuse**                 | SBOM generation only                                              | Covers SBOM generation (Stories 2–4), CVE scanning (Story 7), and Docker images (Story 14)        |

### Decision Proposal
- **Primary Choice:** **Trivy** (`trivy rootfs` for Java JARs, `trivy fs` for UI `package-lock.json`, combined with `cyclonedx convert --output-version v1_6` if strict CycloneDX 1.6 is enforced).
- **Fallback Option:** **Syft** (optionally paired with `@cyclonedx/cyclonedx-npm --omit dev --ignore-npm-errors` for UI) if avoiding CI caching of `trivy-java-db` or avoiding CycloneDX `1.7 → 1.6` conversion is prioritized over Java dependency graphs.
