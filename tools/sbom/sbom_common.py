"""Shared CycloneDX SBOM, hashing, PURL, and version utilities.

This module contains the artifact-agnostic building blocks reused by:
  - ``jar_scanner.py`` (Java/OSGi Edge & Backend JARs)
  - ``ui_scanner.py`` (Angular/npm UI archives & lockfiles)
  - ``verify_sbom.py`` (Story 5 completeness verification)
  - Story 6 BSI TR-03183-2 enrichment scripts

See ``ARCHITECTURE.md`` (sections 3 & 4) for the CycloneDX JSON schema and
module layout. Requires only the Python 3 standard library.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SbomComponent:
    """Normalized view of one entry in a CycloneDX ``components[]`` array.

    Keeps a direct reference to the underlying ``raw`` JSON dictionary so
    enrichment pipelines (e.g. BSI TR-03183-2) can add hashes or properties
    in place without losing unknown CycloneDX fields.
    """

    index: int
    group: str
    name: str
    version: str
    purl: str
    hashes: dict[str, str]
    file_paths: list[str]
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def label(self) -> str:
        """Human-readable identifier, preferring PURL over group:name@version."""
        if self.purl:
            return self.purl
        prefix = f"{self.group}:" if self.group else ""
        suffix = f"@{self.version}" if self.version else ""
        return f"{prefix}{self.name}{suffix}"


def compute_hashes(data: bytes) -> dict[str, str]:
    """Return lowercase hex SHA-1, SHA-256, and SHA-512 digests for ``data``.

    SHA-1/SHA-256 are used to match Trivy/Syft SBOM entries; SHA-512 is
    required by BSI TR-03183-2 v2.1.0 §5.2.2.
    """
    return {
        "SHA-1": hashlib.sha1(data).hexdigest(),
        "SHA-256": hashlib.sha256(data).hexdigest(),
        "SHA-512": hashlib.sha512(data).hexdigest(),
    }


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Extract ``(group, name, version)`` from a Package URL (PURL).

    Handles scoped npm packages (e.g. ``pkg:npm/%40angular/core@22.2.5``) and
    Maven coordinates (e.g. ``pkg:maven/com.google.code.gson/gson@2.15.0``).
    Returns empty strings for non-PURL inputs.
    """
    if not purl.startswith("pkg:"):
        return "", "", ""

    # Strip optional qualifiers (?...) and subpath (#...) before parsing.
    core = purl.split("?", 1)[0].split("#", 1)[0]
    if "/" not in core:
        return "", "", ""
    rest = core.split("/", 1)[1]

    # Only treat '@' as a version separator when it appears after the last '/'
    # so scoped npm names like '@angular/core' without a version stay intact.
    last_slash = rest.rfind("/")
    last_at = rest.rfind("@")
    if last_at > last_slash:
        version = rest[last_at + 1 :]
        rest = rest[:last_at]
    else:
        version = ""

    if "/" in rest:
        group, name = rest.rsplit("/", 1)
    else:
        group, name = "", rest

    return (
        urllib.parse.unquote(group),
        urllib.parse.unquote(name),
        urllib.parse.unquote(version),
    )


def build_maven_purl(group: str, artifact: str, version: str = "") -> str:
    """Construct a canonical Maven Package URL (``pkg:maven/...``)."""
    encoded_group = urllib.parse.quote(group, safe=".-_")
    encoded_artifact = urllib.parse.quote(artifact, safe=".-_")
    version_part = f"@{urllib.parse.quote(version, safe='.-_+')}" if version else ""
    return f"pkg:maven/{encoded_group}/{encoded_artifact}{version_part}"


def build_npm_purl(name: str, version: str = "") -> str:
    """Construct a canonical npm Package URL (``pkg:npm/...``), encoding ``@scope``."""
    version_part = f"@{urllib.parse.quote(version, safe='.-_+')}" if version else ""
    if name.startswith("@") and "/" in name:
        scope, package_name = name.split("/", 1)
        encoded_scope = urllib.parse.quote(scope, safe="")
        encoded_pkg = urllib.parse.quote(package_name, safe=".-_")
        return f"pkg:npm/{encoded_scope}/{encoded_pkg}{version_part}"
    return f"pkg:npm/{urllib.parse.quote(name, safe='.-_')}{version_part}"


def versions_compatible(artifact_version: str, sbom_version: str) -> bool:
    """Compare two version strings while tolerating OSGi vs. Maven qualifier separators.

    OSGi requires dot-separated qualifiers (``33.8.0.jre``), whereas Maven uses
    hyphens or underscores (``33.8.0-jre``). See ``ARCHITECTURE.md`` §5.
    """
    if not artifact_version or not sbom_version or artifact_version == "unknown":
        return True
    norm_a = re.sub(r"[-_]", ".", artifact_version.strip())
    norm_b = re.sub(r"[-_]", ".", sbom_version.strip())
    return norm_a == norm_b or norm_a.startswith(norm_b + ".") or norm_b.startswith(norm_a + ".")


def _extract_component_hashes(raw_component: dict[str, Any]) -> dict[str, str]:
    """Normalize CycloneDX ``hashes[]`` into ``{"SHA-1": "<hex>", ...}``."""
    hashes: dict[str, str] = {}
    for entry in raw_component.get("hashes") or []:
        if not isinstance(entry, dict):
            continue
        alg = entry.get("alg")
        content = entry.get("content")
        if alg and content:
            normalized_alg = str(alg).upper().replace("_", "-")
            hashes[normalized_alg] = str(content).lower()
    return hashes


def _extract_component_paths(raw_component: dict[str, Any], artifact_prefix: str) -> list[str]:
    """Extract normalized, deduplicated archive-relative file paths from SBOM properties.

    Supports Trivy (``aquasecurity:trivy:FilePath``), Syft (``syft:location:*:path``),
    and BSI (``bsi:component:filename``). Strips any leading ``<artifact_filename>/``
    prefix so paths align with entries inside the artifact ZIP.
    """
    seen: set[str] = set()
    paths: list[str] = []
    for prop in raw_component.get("properties") or []:
        if not isinstance(prop, dict) or not prop.get("value"):
            continue
        prop_name = str(prop.get("name", ""))
        is_known_path_prop = prop_name in ("aquasecurity:trivy:FilePath", "bsi:component:filename") or (
            prop_name.startswith("syft:location:") and prop_name.endswith(":path")
        )
        if not is_known_path_prop:
            continue

        cleaned = re.sub(r"^(?:\./)+", "", str(prop["value"]).strip()).lstrip("/")
        if artifact_prefix:
            cleaned = cleaned.removeprefix(artifact_prefix)
        if cleaned not in seen:
            seen.add(cleaned)
            paths.append(cleaned)
    return paths


def load_sbom_document(
    sbom_path: Path,
    artifact_filename: str = "",
) -> tuple[dict[str, Any], list[SbomComponent]]:
    """Load a CycloneDX JSON file and return ``(raw_sbom_dict, components)``.

    Raises ``ValueError`` if the file is not a JSON object with
    ``bomFormat == "CycloneDX"``. See ``ARCHITECTURE.md`` §3.
    """
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        found = data.get("bomFormat") if isinstance(data, dict) else type(data).__name__
        raise ValueError(f"Expected CycloneDX JSON object in {sbom_path}, got {found!r}")

    artifact_prefix = f"{artifact_filename}/" if artifact_filename else ""
    components: list[SbomComponent] = []

    for index, raw_comp in enumerate(data.get("components", [])):
        if not isinstance(raw_comp, dict):
            continue
        purl = str(raw_comp.get("purl") or "")
        purl_group, purl_name, purl_version = parse_purl(purl)

        components.append(
            SbomComponent(
                index=index,
                group=str(raw_comp.get("group") or purl_group),
                name=str(raw_comp.get("name") or purl_name),
                version=str(raw_comp.get("version") or purl_version),
                purl=purl,
                hashes=_extract_component_hashes(raw_comp),
                file_paths=_extract_component_paths(raw_comp, artifact_prefix),
                raw=raw_comp,
            )
        )

    return data, components


def load_sbom(sbom_path: Path, artifact_filename: str = "") -> tuple[str, list[SbomComponent]]:
    """Load a CycloneDX JSON file and return ``(spec_version, components)``."""
    raw_data, components = load_sbom_document(sbom_path, artifact_filename)
    return str(raw_data.get("specVersion", "unknown")), components
