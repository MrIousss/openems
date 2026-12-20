#!/usr/bin/env bash
# Run the OpenEMS SBOM generation and completeness verification pipeline locally.
# Mirrors .github/workflows/sbom.yml without needing GitHub Actions or a git push.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

BUILD_JARS=false
OFFLINE=true
FAIL_ON_DISCREPANCIES=false
INCLUDE_INTERNAL=false
OUTPUT_DIR="build/sbom"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Generate CycloneDX SBOMs for OpenEMS Edge, Backend, and UI locally using Trivy
and verify Edge/Backend SBOM completeness against the embedded JARs.

Options:
  --build                   Rebuild build/openems-edge.jar and build/openems-backend.jar first
  --online                  Allow Trivy to update its local Java DB (default: offline)
  --fail-on-discrepancies   Exit with code 1 if verification finds discrepancies
  --include-internal        Also require internal io.openems.* bundles in the SBOM
  --output-dir DIR          Output directory for SBOMs and reports (default: build/sbom)
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build)
      BUILD_JARS=true
      shift
      ;;
    --online)
      OFFLINE=false
      shift
      ;;
    --fail-on-discrepancies)
      FAIL_ON_DISCREPANCIES=true
      shift
      ;;
    --include-internal)
      INCLUDE_INTERNAL=true
      shift
      ;;
    --output-dir)
      if [[ $# -lt 2 ]]; then
        echo "Error: --output-dir requires an argument." >&2
        exit 2
      fi
      OUTPUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

for cmd in trivy python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "Error: required command '${cmd}' not found in PATH." >&2
    exit 2
  fi
done

if [[ "${BUILD_JARS}" == "true" ]]; then
  echo "==> Building openems-edge.jar and openems-backend.jar..."
  ./gradlew buildEdge buildBackend --console=plain --warn
fi

for jar in build/openems-edge.jar build/openems-backend.jar; do
  if [[ ! -f "${jar}" ]]; then
    echo "Error: ${jar} not found. Run with --build or execute './gradlew buildEdge buildBackend'." >&2
    exit 2
  fi
done

mkdir -p "${OUTPUT_DIR}"

TRIVY_ROOTFS_FLAGS=(--format cyclonedx --skip-version-check)
TRIVY_FS_FLAGS=(--format cyclonedx --skip-version-check)
if [[ "${OFFLINE}" == "true" ]]; then
  TRIVY_ROOTFS_FLAGS+=(--offline-scan --skip-java-db-update)
  TRIVY_FS_FLAGS+=(--offline-scan)
fi

echo "==> Generating CycloneDX SBOMs in ${OUTPUT_DIR}/..."
trivy rootfs "${TRIVY_ROOTFS_FLAGS[@]}" --output "${OUTPUT_DIR}/openems-edge.cdx.json" build/openems-edge.jar
trivy rootfs "${TRIVY_ROOTFS_FLAGS[@]}" --output "${OUTPUT_DIR}/openems-backend.cdx.json" build/openems-backend.jar
trivy fs "${TRIVY_FS_FLAGS[@]}" --output "${OUTPUT_DIR}/openems-ui.cdx.json" ui/package-lock.json

VERIFY_FLAGS=()
if [[ "${FAIL_ON_DISCREPANCIES}" != "true" ]]; then
  VERIFY_FLAGS+=(--no-fail)
fi
if [[ "${INCLUDE_INTERNAL}" == "true" ]]; then
  VERIFY_FLAGS+=(--include-internal)
fi

FAILED=0

echo "==> Verifying Edge SBOM completeness..."
python3 tools/sbom/verify_sbom.py \
  --artifact build/openems-edge.jar \
  --sbom "${OUTPUT_DIR}/openems-edge.cdx.json" \
  --repo-root . \
  --markdown-output "${OUTPUT_DIR}/verify-edge.md" \
  --json-output "${OUTPUT_DIR}/verify-edge.json" \
  ${VERIFY_FLAGS[@]+"${VERIFY_FLAGS[@]}"} || FAILED=1

echo "==> Verifying Backend SBOM completeness..."
python3 tools/sbom/verify_sbom.py \
  --artifact build/openems-backend.jar \
  --sbom "${OUTPUT_DIR}/openems-backend.cdx.json" \
  --repo-root . \
  --markdown-output "${OUTPUT_DIR}/verify-backend.md" \
  --json-output "${OUTPUT_DIR}/verify-backend.json" \
  ${VERIFY_FLAGS[@]+"${VERIFY_FLAGS[@]}"} || FAILED=1

if [[ -f build/openems-ui.tar.xz ]]; then
  echo "==> Verifying UI SBOM completeness against build/openems-ui.tar.xz..."
  python3 tools/sbom/verify_sbom.py \
    --artifact build/openems-ui.tar.xz \
    --sbom "${OUTPUT_DIR}/openems-ui.cdx.json" \
    --markdown-output "${OUTPUT_DIR}/verify-ui.md" \
    --json-output "${OUTPUT_DIR}/verify-ui.json" \
    ${VERIFY_FLAGS[@]+"${VERIFY_FLAGS[@]}"} || FAILED=1
fi

echo "==> Done. Generated files in ${OUTPUT_DIR}/:"
ls -lh "${OUTPUT_DIR}/"
exit "${FAILED}"
