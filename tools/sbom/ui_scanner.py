"""OpenEMS UI (Angular / npm) archive and lockfile scanner.

Handles all UI-specific SBOM tasks cleanly separated from Java/OSGi JAR logic:
  - Inspecting built ``openems-ui.tar.xz`` archives via Angular's ``3rdpartylicenses.txt``
  - Scanning ``ui/package-lock.json`` for runtime npm packages, decoded ``SHA-512``
    hashes (from SRI ``integrity``), licenses, and deployable ``resolved`` URIs
  - Verifying UI CycloneDX SBOM completeness against bundled UI packages

See ``ARCHITECTURE.md`` §2.3 for background. Requires only the Python 3
standard library.
"""

from __future__ import annotations

import base64
import json
import os
import re
import tarfile
from pathlib import Path
from typing import Any

from sbom_common import build_npm_purl, load_sbom

TAR_EXTENSIONS = (".tar.xz", ".tar.gz", ".tgz", ".tar")
_SRI_ALGORITHM_MAP = {
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
}


def is_tar_artifact(path: Path) -> bool:
    """Return True if ``path`` has a supported tar archive extension."""
    return any(path.name.endswith(ext) for ext in TAR_EXTENSIONS)


def decode_sri_integrity(integrity: str | None) -> dict[str, str]:
    """Decode an npm Subresource Integrity string (e.g. ``sha512-<base64>``) into hex digests."""
    if not integrity:
        return {}
    hashes: dict[str, str] = {}
    for token in integrity.split():
        if "-" not in token:
            continue
        alg_raw, b64_value = token.split("-", 1)
        alg = _SRI_ALGORITHM_MAP.get(alg_raw.lower())
        if not alg:
            continue
        try:
            hashes[alg] = base64.b64decode(b64_value, validate=True).hex()
        except ValueError:
            continue
    return hashes


def scan_ui_tarball(artifact_path: Path) -> dict[str, str | None]:
    """Parse ``3rdpartylicenses.txt`` inside a UI tar archive into ``{package_name: license}``.

    Raises ``ValueError`` if ``3rdpartylicenses.txt`` is missing from the archive.
    See ``ARCHITECTURE.md`` §2.3.
    """
    with tarfile.open(artifact_path) as tf:
        lic_member = None
        for member in tf.getmembers():
            if member.isfile() and os.path.basename(member.name) == "3rdpartylicenses.txt":
                lic_member = member
                break
        if lic_member is None:
            raise ValueError(f"3rdpartylicenses.txt not found inside {artifact_path}")
        file_handle = tf.extractfile(lic_member)
        if file_handle is None:
            raise ValueError(f"3rdpartylicenses.txt not found inside {artifact_path}")
        content = file_handle.read().decode("utf-8", errors="replace")

    packages: dict[str, str | None] = {}
    current_pkg: str | None = None
    for line in content.splitlines():
        pkg_match = re.match(r"^Package:\s*(.+?)\s*$", line)
        if pkg_match:
            current_pkg = pkg_match.group(1)
            packages.setdefault(current_pkg, None)
            continue
        if current_pkg is not None and packages[current_pkg] is None:
            lic_match = re.match(r"^License:\s*(.+?)\s*$", line)
            if lic_match:
                packages[current_pkg] = lic_match.group(1).strip('"')

    return dict(sorted(packages.items()))


def scan_ui_lockfile(repo_root: Path) -> dict[str, dict[str, Any]]:
    """Scan ``ui/package-lock.json`` (v3) for runtime npm packages.

    Excludes ``dev: true`` and ``devOptional: true`` entries. Returns a dict
    keyed by ``"<name>@<version>"`` containing ``name``, ``version``, ``purl``,
    ``license``, ``resolved`` (deployable URI), and decoded ``hashes`` (hex SHA-512).
    """
    lock_path = repo_root / "ui" / "package-lock.json"
    if not lock_path.is_file():
        return {}

    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    packages_map = lock_data.get("packages") or {}
    runtime_packages: dict[str, dict[str, Any]] = {}

    for pkg_path, entry in packages_map.items():
        if not pkg_path or not isinstance(entry, dict):
            continue
        if entry.get("dev") or entry.get("devOptional"):
            continue

        marker = "node_modules/"
        marker_idx = pkg_path.rfind(marker)
        if marker_idx == -1:
            continue

        name = entry.get("name") or pkg_path[marker_idx + len(marker) :]
        version = str(entry.get("version") or "")
        if not name or not version:
            continue

        key = f"{name}@{version}"
        if key not in runtime_packages:
            runtime_packages[key] = {
                "name": name,
                "version": version,
                "purl": build_npm_purl(name, version),
                "license": entry.get("license"),
                "resolved": entry.get("resolved"),
                "hashes": decode_sri_integrity(entry.get("integrity")),
            }

    return runtime_packages


def verify_ui_tarball(artifact_path: Path, sbom_path: Path) -> dict[str, Any]:
    """Compare packages in a UI archive's ``3rdpartylicenses.txt`` against a CycloneDX UI SBOM."""
    spec_version, sbom_components = load_sbom(sbom_path, artifact_path.name)
    sbom_names = {
        f"{comp.group}/{comp.name}" if comp.group else comp.name
        for comp in sbom_components
    }
    bundled_packages = list(scan_ui_tarball(artifact_path).keys())
    missing = [pkg for pkg in bundled_packages if pkg not in sbom_names]

    return {
        "artifact": str(artifact_path),
        "sbom": str(sbom_path),
        "sbom_spec_version": spec_version,
        "total_sbom_components": len(sbom_components),
        "total_bundled_packages": len(bundled_packages),
        "matched_bundled_packages": len(bundled_packages) - len(missing),
        "missing_bundled_packages": missing,
        "has_discrepancies": bool(missing),
    }
