# OpenEMS SBOM Verification — Execution Guide

## Scope

- **Story 5 (Verification — implemented here):** Compares generated CycloneDX SBOMs against the actual built release artifacts (`openems-edge.jar`, `openems-backend.jar`, `openems-ui.tar.xz`) and reports all discrepancies (missing external JARs, missing wrapper bundles with repo-resolved upstream PURLs, internal bundles with inlined third-party classes, version mismatches, and unmatched SBOM entries). **It does not modify or enrich the SBOM.**
- **Story 6 (BSI TR-03183-2 Fulfillment — separate step):** Can reuse [`sbom_common.py`](sbom_common.py), [`jar_scanner.py`](jar_scanner.py), and [`ui_scanner.py`](ui_scanner.py) directly to add missing wrappers, `SHA-512` hashes, BSI taxonomy properties, licenses, and deployable URIs. See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the artifact/SBOM structure and module design.

---

## 1. Run the Full Local Pipeline (Offline)

Generates CycloneDX SBOMs with Trivy and verifies Edge, Backend, and UI (if `build/openems-ui.tar.xz` exists):

```bash
# Uses existing build/openems-edge.jar and build/openems-backend.jar
./tools/sbom/run_local_sbom.sh

# Rebuild the JARs first, then generate and verify SBOMs
./tools/sbom/run_local_sbom.sh --build

# Strict mode: exit with code 1 if discrepancies exist
./tools/sbom/run_local_sbom.sh --fail-on-discrepancies

# Also require internal io.openems.* bundles in the SBOM
./tools/sbom/run_local_sbom.sh --include-internal --fail-on-discrepancies
```

Output reports are written to `build/sbom/`:
- `verify-edge.md` / `verify-edge.json`
- `verify-backend.md` / `verify-backend.json`
- `verify-ui.md` / `verify-ui.json` *(when `build/openems-ui.tar.xz` is present)*

---

## 2. Verify a Single Artifact Directly

### Edge JAR
```bash
python3 tools/sbom/verify_sbom.py \
  --artifact build/openems-edge.jar \
  --sbom build/sbom/openems-edge.cdx.json \
  --repo-root . \
  --markdown-output build/sbom/verify-edge.md \
  --json-output build/sbom/verify-edge.json \
  --no-fail
```

### Backend JAR
```bash
python3 tools/sbom/verify_sbom.py \
  --artifact build/openems-backend.jar \
  --sbom build/sbom/openems-backend.cdx.json \
  --repo-root . \
  --markdown-output build/sbom/verify-backend.md \
  --json-output build/sbom/verify-backend.json \
  --no-fail
```

### UI Archive
```bash
python3 tools/sbom/verify_sbom.py \
  --artifact build/openems-ui.tar.xz \
  --sbom build/sbom/openems-ui.cdx.json \
  --markdown-output build/sbom/verify-ui.md \
  --json-output build/sbom/verify-ui.json \
  --no-fail
```

### Exit Codes
- `0` — Complete (or `--no-fail` was passed)
- `1` — Discrepancies detected
- `2` — Missing file, invalid archive/JSON/XML, or CLI usage error

---

## 3. Run the Unit Tests

```bash
python3 -m unittest discover -s tools/sbom -p 'test_*.py' -v
```
