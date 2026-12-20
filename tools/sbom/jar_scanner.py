"""Java / OSGi fat JAR scanner, repository metadata parser, and JAR <-> SBOM matcher.

Handles all OpenEMS Java/OSGi specifics:
  - Recursive inspection of bnd fat JARs (``openems-edge.jar``, ``openems-backend.jar``)
  - ``META-INF/MANIFEST.MF`` unfolding and Maven ``pom.properties`` extraction
  - Classification of external JARs, ``io.openems.wrapper.*`` bundles, and internal bundles
  - Detection of third-party ``.class`` packages inlined into internal bundles
  - Repository lookup via ``io.openems.wrapper/bnd.bnd``, ``*.bnd``, and ``cnf/pom.xml``
  - Bidirectional JAR <-> CycloneDX component matching with OSGi ``Fragment-Host`` support

See ``ARCHITECTURE.md`` (sections 2.1, 2.2, and 5) for artifact anatomy and
matching rules. Requires only the Python 3 standard library.
"""

from __future__ import annotations

import io
import os
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sbom_common import SbomComponent, build_maven_purl, compute_hashes

VERSION_RE = re.compile(r"-(\d+(?:\.\d+)+(?:[._-][A-Za-z0-9._-]+)?)$")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class EmbeddedJar:
    """Metadata extracted from one ``.jar`` embedded inside an OpenEMS fat JAR."""

    path: str
    filename: str
    category: str  # "external" | "wrapper" | "internal"
    hashes: dict[str, str]
    bsn: str | None = None
    bundle_version: str | None = None
    bundle_vendor: str | None = None
    bundle_license: str | None = None
    bundle_doc_url: str | None = None
    fragment_host: str | None = None
    maven_gavs: list[tuple[str, str, str]] = field(default_factory=list)
    inlined_packages: list[str] = field(default_factory=list)
    inlined_class_count: int = 0
    has_class_files: bool = False

    @property
    def version(self) -> str:
        """Best-effort component version (single Maven POM -> OSGi manifest -> filename)."""
        if len(self.maven_gavs) == 1 and self.maven_gavs[0][2]:
            return self.maven_gavs[0][2]
        if self.bundle_version:
            return self.bundle_version
        match = VERSION_RE.search(self.filename.removesuffix(".jar"))
        return match.group(1) if match else "unknown"

    @property
    def bsi_properties(self) -> dict[str, str]:
        """BSI TR-03183-2 v2.1.0 CycloneDX Property Taxonomy values (see ``ARCHITECTURE.md`` §3)."""
        return {
            "bsi:component:filename": self.filename,
            "bsi:component:executable": "executable" if self.has_class_files else "non-executable",
            "bsi:component:archive": "archive",
            "bsi:component:structured": "structured",
        }


@dataclass
class JarSbomMatches:
    """Bidirectional matching result between embedded JARs and SBOM components."""

    jar_matches: dict[str, list[tuple[SbomComponent, str, str]]]  # jar.path -> [(comp, reason, expected_ver)]
    component_matches: dict[int, list[EmbeddedJar]]  # comp.index -> [EmbeddedJar]
    fragment_covered: dict[str, str]  # fragment jar.path -> matched host BSN
    unmatched_jars: list[EmbeddedJar]
    unmatched_components: list[SbomComponent]


# ---------------------------------------------------------------------------
# Fat JAR inspection (see ARCHITECTURE.md §2.1)
# ---------------------------------------------------------------------------


def parse_manifest(raw: bytes) -> dict[str, str]:
    """Parse main headers of ``META-INF/MANIFEST.MF``.

    Unfolds 72-byte continuation lines (leading space) and stops at the first
    blank line so per-entry signature blocks in signed JARs cannot overwrite
    bundle headers.
    """
    unfolded_lines: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            if unfolded_lines:
                break
            continue
        if line.startswith(" ") and unfolded_lines:
            unfolded_lines[-1] += line[1:]
        else:
            unfolded_lines.append(line)

    headers: dict[str, str] = {}
    for line in unfolded_lines:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()
    return headers


def parse_pom_properties(raw: bytes) -> tuple[str, str, str] | None:
    """Extract ``(groupId, artifactId, version)`` from a Maven ``pom.properties`` file."""
    props: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        props[key.strip()] = value.strip()

    group_id = props.get("groupId", "")
    artifact_id = props.get("artifactId", "")
    version = props.get("version", "")
    if group_id and artifact_id:
        return (group_id, artifact_id, version)
    return None


def extract_pom_gavs(zf: zipfile.ZipFile) -> list[tuple[str, str, str]]:
    """Extract all unique Maven GAV tuples from ``pom.properties`` entries in a JAR."""
    gavs: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for entry_name in sorted(zf.namelist()):
        if not entry_name.endswith("pom.properties"):
            continue
        gav = parse_pom_properties(zf.read(entry_name))
        if gav and gav not in seen:
            seen.add(gav)
            gavs.append(gav)
    return gavs


def classify_jar(filename: str, bsn: str | None) -> str:
    """Classify an embedded JAR as ``'wrapper'``, ``'internal'``, or ``'external'``."""
    names = [name for name in (filename, bsn) if name]
    if any(name.startswith("io.openems.wrapper.") for name in names):
        return "wrapper"
    if any(name.startswith("io.openems.") for name in names):
        return "internal"
    return "external"


def find_inlined_packages(entries: list[str]) -> tuple[list[str], int]:
    """Find non-``io.openems`` Java ``.class`` packages inlined inside an internal bundle.

    Some OpenEMS bundles unpack third-party ``@lib/*.jar`` files directly into
    their class hierarchy (see ``ARCHITECTURE.md`` §2.1). Returns
    ``(sorted_package_prefixes, total_inlined_class_count)``.
    """
    packages: set[str] = set()
    class_count = 0
    for entry_name in entries:
        if not entry_name.endswith(".class"):
            continue
        if entry_name.startswith(("io/openems/", "META-INF/")) or entry_name == "module-info.class":
            continue
        parts = entry_name.split("/")[:-1]
        if not parts:
            continue
        class_count += 1
        # Keep 3 segments for io.github.<org> / io.gitlab.<org>, otherwise 2 (e.g. com.dalsemi).
        depth = 3 if len(parts) >= 3 and parts[1] in ("github", "gitlab") else min(2, len(parts))
        packages.add(".".join(parts[:depth]))
    return sorted(packages), class_count


def _inspect_single_jar(full_path: str, data: bytes, inner_zf: zipfile.ZipFile | None) -> EmbeddedJar:
    """Parse manifest, Maven POMs, and inlined classes from one embedded JAR."""
    filename = os.path.basename(full_path)
    bsn: str | None = None
    bundle_ver: str | None = None
    vendor: str | None = None
    lic: str | None = None
    doc_url: str | None = None
    frag_host: str | None = None
    gavs: list[tuple[str, str, str]] = []
    inlined_pkgs: list[str] = []
    inlined_count = 0
    has_classes = False

    if inner_zf is not None:
        names = inner_zf.namelist()
        has_classes = any(name.endswith(".class") for name in names)

        if "META-INF/MANIFEST.MF" in names:
            manifest = parse_manifest(inner_zf.read("META-INF/MANIFEST.MF"))
            bsn = manifest.get("Bundle-SymbolicName", "").split(";", 1)[0].strip() or None
            bundle_ver = manifest.get("Bundle-Version") or None
            vendor = manifest.get("Bundle-Vendor") or None
            lic = manifest.get("Bundle-License") or None
            doc_url = manifest.get("Bundle-DocURL") or None
            frag_host = manifest.get("Fragment-Host", "").split(";", 1)[0].strip() or None

        gavs = extract_pom_gavs(inner_zf)
        category = classify_jar(filename, bsn)
        if category == "internal":
            inlined_pkgs, inlined_count = find_inlined_packages(names)
    else:
        category = classify_jar(filename, bsn)

    return EmbeddedJar(
        path=full_path,
        filename=filename,
        category=category,
        hashes=compute_hashes(data),
        bsn=bsn,
        bundle_version=bundle_ver,
        bundle_vendor=vendor,
        bundle_license=lic,
        bundle_doc_url=doc_url,
        fragment_host=frag_host,
        maven_gavs=gavs,
        inlined_packages=inlined_pkgs,
        inlined_class_count=inlined_count,
        has_class_files=has_classes,
    )


def extract_embedded_jars(artifact_path: Path) -> list[EmbeddedJar]:
    """Recursively inspect every ``.jar`` inside an OpenEMS fat JAR (including nested JARs)."""
    results: list[EmbeddedJar] = []

    def walk_zip(zf: zipfile.ZipFile, prefix: str) -> None:
        jar_entries = sorted(name for name in zf.namelist() if name.endswith(".jar"))
        for entry_name in jar_entries:
            full_path = f"{prefix}/{entry_name}" if prefix else entry_name
            data = zf.read(entry_name)
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as inner_zf:
                    jar_info = _inspect_single_jar(full_path, data, inner_zf)
                    walk_zip(inner_zf, full_path)  # Discover nested JARs (e.g. biz.aQute.launcher.pre.jar).
            except zipfile.BadZipFile:
                jar_info = _inspect_single_jar(full_path, data, None)
            results.append(jar_info)

    with zipfile.ZipFile(artifact_path) as root_zf:
        walk_zip(root_zf, "")
    return results


# ---------------------------------------------------------------------------
# Java repository metadata scanning (see ARCHITECTURE.md §2.2)
# ---------------------------------------------------------------------------


def parse_bnd_file(path: Path) -> dict[str, str]:
    """Parse a bnd properties file, unfolding backslash continuations and skipping ``#`` comments."""
    entries: dict[str, str] = {}
    current_key: str | None = None
    buffer: list[str] = []

    def flush() -> None:
        nonlocal current_key, buffer
        if current_key is not None:
            entries[current_key] = " ".join(part for part in buffer if part)
        current_key = None
        buffer = []

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            flush()
            continue
        if line.startswith("#"):
            continue

        if current_key is not None:
            continued = line.endswith("\\")
            buffer.append(line[:-1].rstrip() if continued else line)
            if not continued:
                flush()
            continue

        match = re.match(r"^([A-Za-z0-9_.-]+)\s*[:=]\s*(.*)$", line)
        if not match:
            continue
        current_key = match.group(1)
        value = match.group(2).strip()
        continued = value.endswith("\\")
        buffer = [value[:-1].rstrip() if continued else value]
        if not continued:
            flush()

    flush()
    return entries


def _extract_inlined_jar_refs(bnd_props: dict[str, str]) -> list[str]:
    """Extract runtime ``@*.jar`` references from ``Include-Resource`` / ``-includeresource*`` headers."""
    refs: list[str] = []
    seen: set[str] = set()
    for key, value in bnd_props.items():
        lower_key = key.lower()
        if lower_key != "include-resource" and not lower_key.startswith("-includeresource"):
            continue
        for clause in value.split(","):
            target = clause.split(";", 1)[0].strip()
            # Skip source-archive mappings such as OSGI-OPT/src=@lib/Java-WebSocket-sources.jar.
            if "=" in target:
                lhs, rhs = target.split("=", 1)
                if lhs.strip().startswith("OSGI-OPT/"):
                    continue
                target = rhs.strip()
            if target.startswith("@") and target.endswith(".jar"):
                jar_ref = target[1:]
                if jar_ref not in seen:
                    seen.add(jar_ref)
                    refs.append(jar_ref)
    return refs


def _inspect_vendored_jar(bundle_dir: Path, rel_jar: str, repo_root: Path) -> dict[str, Any]:
    """Inspect a local ``@lib/*.jar`` file if its resolved path stays inside ``repo_root``."""
    resolved_root = repo_root.resolve()
    rel_path = Path(rel_jar)
    if rel_path.is_absolute():
        return {"path": rel_jar, "hashes": {}, "maven_gavs": []}

    jar_path = (bundle_dir / rel_path).resolve()
    if not jar_path.is_relative_to(resolved_root):
        return {"path": rel_jar, "hashes": {}, "maven_gavs": []}

    repo_rel = jar_path.relative_to(resolved_root).as_posix()
    if not jar_path.is_file():
        return {"path": repo_rel, "hashes": {}, "maven_gavs": []}

    data = jar_path.read_bytes()
    gavs: list[tuple[str, str, str]] = []
    try:
        with zipfile.ZipFile(jar_path) as zf:
            gavs = extract_pom_gavs(zf)
    except zipfile.BadZipFile:
        pass

    return {"path": repo_rel, "hashes": compute_hashes(data), "maven_gavs": gavs}


def scan_pom_dependencies(repo_root: Path) -> list[tuple[str, str, str]]:
    """Parse all ``<dependency>`` declarations from ``cnf/pom.xml``.

    Raises ``ValueError`` if ``cnf/pom.xml`` contains malformed XML.
    """
    pom_path = repo_root / "cnf" / "pom.xml"
    if not pom_path.is_file():
        return []

    try:
        root = ET.fromstring(pom_path.read_text(encoding="utf-8"))
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML in {pom_path}: {exc}") from exc

    ns_match = re.match(r"^\{(.+)\}", root.tag)
    ns = f"{{{ns_match.group(1)}}}" if ns_match else ""

    dependencies: list[tuple[str, str, str]] = []
    for dep in root.findall(f".//{ns}dependency"):
        group_id = (dep.findtext(f"{ns}groupId") or "").strip()
        artifact_id = (dep.findtext(f"{ns}artifactId") or "").strip()
        version = (dep.findtext(f"{ns}version") or "").strip()
        if group_id and artifact_id:
            dependencies.append((group_id, artifact_id, version))
    return dependencies


def _build_maven_artifact_index(
    wrapper_dir: Path,
    pom_deps: list[tuple[str, str, str]],
) -> dict[str, tuple[str, str, str]]:
    """Index Maven coordinates by lowercase ``artifactId`` (wrapper ``-buildpath`` takes priority)."""
    by_artifact: dict[str, tuple[str, str, str]] = {}

    root_bnd = wrapper_dir / "bnd.bnd"
    if root_bnd.is_file():
        buildpath = parse_bnd_file(root_bnd).get("-buildpath", "")
        for clause in buildpath.split(","):
            parts = [part.strip() for part in clause.split(";") if part.strip()]
            if not parts or ":" not in parts[0]:
                continue
            group_id, artifact_id = (segment.strip() for segment in parts[0].split(":", 1))
            version = ""
            for param in parts[1:]:
                if param.startswith("version="):
                    version = param.split("=", 1)[1].strip().strip("'\"")
                    break
            by_artifact.setdefault(artifact_id.lower(), (group_id, artifact_id, version))

    for group_id, artifact_id, version in pom_deps:
        by_artifact.setdefault(artifact_id.lower(), (group_id, artifact_id, version))
    return by_artifact


def _scan_wrappers(
    wrapper_dir: Path,
    repo_root: Path,
    by_artifact: dict[str, tuple[str, str, str]],
) -> dict[str, dict[str, Any]]:
    """Parse every ``io.openems.wrapper/<name>.bnd`` file and resolve upstream Maven PURLs."""
    wrappers: dict[str, dict[str, Any]] = {}
    if not wrapper_dir.is_dir():
        return wrappers

    for bnd_path in sorted(wrapper_dir.glob("*.bnd")):
        if bnd_path.name == "bnd.bnd":
            continue
        props = parse_bnd_file(bnd_path)
        explicit_bsn = props.get("Bundle-SymbolicName", "").split(";", 1)[0].strip()
        bsn = explicit_bsn or f"io.openems.wrapper.{bnd_path.stem}"

        upstream_purls: list[str] = []
        vendored_libs: list[dict[str, Any]] = []
        for jar_ref in _extract_inlined_jar_refs(props):
            if "/" in jar_ref:
                vendored = _inspect_vendored_jar(wrapper_dir, jar_ref, repo_root)
                vendored_libs.append(vendored)
                for gav in vendored["maven_gavs"]:
                    upstream_purls.append(build_maven_purl(*gav))
            else:
                artifact_stem = VERSION_RE.sub("", Path(jar_ref).stem).lower()
                resolved_gav = by_artifact.get(artifact_stem)
                if resolved_gav:
                    upstream_purls.append(build_maven_purl(*resolved_gav))

        wrappers[bsn] = {
            "bsn": bsn,
            "version": props.get("Bundle-Version") or None,
            "license": props.get("Bundle-License") or None,
            "doc_url": props.get("Bundle-DocURL") or None,
            "fragment_host": props.get("Fragment-Host", "").split(";", 1)[0].strip() or None,
            "upstream_purls": list(dict.fromkeys(upstream_purls)),
            "vendored_libs": vendored_libs,
        }
    return wrappers


def _scan_internal_bundle_libs(repo_root: Path) -> dict[str, list[dict[str, Any]]]:
    """Find internal ``io.openems.*`` bundles whose ``bnd.bnd`` inlines local ``@lib/*.jar`` files."""
    internal_libs: dict[str, list[dict[str, Any]]] = {}
    for bundle_dir in sorted(repo_root.glob("io.openems.*")):
        if not bundle_dir.is_dir() or bundle_dir.name == "io.openems.wrapper":
            continue
        bnd_path = bundle_dir / "bnd.bnd"
        if not bnd_path.is_file():
            continue
        jar_refs = _extract_inlined_jar_refs(parse_bnd_file(bnd_path))
        if jar_refs:
            internal_libs[bundle_dir.name] = [
                _inspect_vendored_jar(bundle_dir, ref, repo_root) for ref in jar_refs
            ]
    return internal_libs


def scan_java_repo_metadata(repo_root: Path) -> dict[str, Any]:
    """Scan Java/OSGi dependency metadata from ``cnf/pom.xml``, wrappers, and internal bundles."""
    pom_deps = scan_pom_dependencies(repo_root)
    wrapper_dir = repo_root / "io.openems.wrapper"
    by_artifact = _build_maven_artifact_index(wrapper_dir, pom_deps)
    return {
        "pom_dependencies": pom_deps,
        "wrappers": _scan_wrappers(wrapper_dir, repo_root, by_artifact),
        "internal_libs": _scan_internal_bundle_libs(repo_root),
    }


# ---------------------------------------------------------------------------
# Bidirectional JAR <-> SBOM matching (see ARCHITECTURE.md §5)
# ---------------------------------------------------------------------------


def _dedupe_component_hits(hits: list[tuple[SbomComponent, str]]) -> list[tuple[SbomComponent, str]]:
    """Deduplicate ``(component, match_reason)`` hits by ``component.index`` preserving order."""
    seen_indices: set[int] = set()
    unique: list[tuple[SbomComponent, str]] = []
    for comp, reason in hits:
        if comp.index not in seen_indices:
            seen_indices.add(comp.index)
            unique.append((comp, reason))
    return unique


def _conflicts_with_explicit_path(comp: SbomComponent, jar_path: str) -> bool:
    """Return True if ``comp`` explicitly reports a file path pointing to a different JAR."""
    if not comp.file_paths:
        return False
    jar_basename = os.path.basename(jar_path)
    comp_basenames = {os.path.basename(path) for path in comp.file_paths}
    return jar_path not in comp.file_paths and jar_basename not in comp_basenames


def match_jars_to_sbom(
    embedded_jars: list[EmbeddedJar],
    sbom_components: list[SbomComponent],
) -> JarSbomMatches:
    """Bidirectionally match embedded JARs against CycloneDX SBOM components.

    Pass 1 matches by strongest available signal: exact file path -> cryptographic
    hash (SHA-512/SHA-256/SHA-1) -> Maven groupId:artifactId -> BSN/filename stem.
    Pass 2 resolves OSGi ``Fragment-Host`` wrappers against matched host bundles.
    See ``ARCHITECTURE.md`` §5.
    """
    by_path: dict[str, list[SbomComponent]] = {}
    by_hash: dict[tuple[str, str], list[SbomComponent]] = {}
    by_ga: dict[tuple[str, str], list[SbomComponent]] = {}
    by_name: dict[str, list[SbomComponent]] = {}

    for comp in sbom_components:
        for path in comp.file_paths:
            by_path.setdefault(path, []).append(comp)
        for alg, digest in comp.hashes.items():
            by_hash.setdefault((alg, digest), []).append(comp)
        if comp.group and comp.name:
            by_ga.setdefault((comp.group.lower(), comp.name.lower()), []).append(comp)
        if comp.name:
            by_name.setdefault(comp.name.lower(), []).append(comp)

    def match_single_jar(jar: EmbeddedJar) -> list[tuple[SbomComponent, str]]:
        # 1. Exact relative file path (supports 1-to-many multi-POM wrappers like tribuo).
        if jar.path in by_path:
            return _dedupe_component_hits([(comp, "file_path") for comp in by_path[jar.path]])

        # 2. Cryptographic hash (strongest first).
        for alg in ("SHA-512", "SHA-256", "SHA-1"):
            digest = jar.hashes.get(alg)
            if digest and (alg, digest) in by_hash:
                return _dedupe_component_hits([(comp, alg.lower()) for comp in by_hash[(alg, digest)]])

        # 3. Embedded Maven groupId:artifactId.
        gav_hits: list[tuple[SbomComponent, str]] = []
        for group_id, artifact_id, _ in jar.maven_gavs:
            for comp in by_ga.get((group_id.lower(), artifact_id.lower()), []):
                if not _conflicts_with_explicit_path(comp, jar.path):
                    gav_hits.append((comp, "maven_gav"))
        if gav_hits:
            return _dedupe_component_hits(gav_hits)

        # 4. OSGi Bundle-SymbolicName or version-stripped filename stem fallback.
        stem = VERSION_RE.sub("", jar.filename.removesuffix(".jar")).lower()
        candidates = list(dict.fromkeys(([jar.bsn.lower()] if jar.bsn else []) + [stem]))
        for candidate in candidates:
            eligible = [
                (comp, "name_fallback")
                for comp in by_name.get(candidate, [])
                if not _conflicts_with_explicit_path(comp, jar.path)
            ]
            if eligible:
                return _dedupe_component_hits(eligible)
        return []

    jar_matches: dict[str, list[tuple[SbomComponent, str, str]]] = {}
    component_matches: dict[int, list[EmbeddedJar]] = {}
    matched_hosts: set[str] = set()
    unmatched_pass1: list[EmbeddedJar] = []

    # Pass 1: Direct matching.
    for jar in embedded_jars:
        hits = match_single_jar(jar)
        if not hits:
            unmatched_pass1.append(jar)
            continue
        if jar.bsn:
            matched_hosts.add(jar.bsn)

        gav_versions = {(g.lower(), a.lower()): v for g, a, v in jar.maven_gavs if v}
        resolved_hits: list[tuple[SbomComponent, str, str]] = []
        for comp, reason in hits:
            expected_version = gav_versions.get(
                (comp.group.lower(), comp.name.lower()),
                jar.version if len(jar.maven_gavs) <= 1 else "",
            )
            resolved_hits.append((comp, reason, expected_version))
            component_matches.setdefault(comp.index, []).append(jar)
        jar_matches[jar.path] = resolved_hits

    # Pass 2: OSGi Fragment-Host resolution (e.g. io.openems.wrapper.gson -> com.google.gson).
    fragment_covered: dict[str, str] = {}
    unmatched_jars: list[EmbeddedJar] = []
    for jar in unmatched_pass1:
        if jar.fragment_host and jar.fragment_host in matched_hosts:
            fragment_covered[jar.path] = jar.fragment_host
        else:
            unmatched_jars.append(jar)

    # Reverse check: SBOM components not linked to any embedded JAR.
    jar_filenames = {jar.filename for jar in embedded_jars}
    unmatched_components: list[SbomComponent] = []
    for comp in sbom_components:
        if comp.index in component_matches:
            continue
        if any(os.path.basename(fp) in jar_filenames for fp in comp.file_paths):
            continue
        unmatched_components.append(comp)

    return JarSbomMatches(
        jar_matches=jar_matches,
        component_matches=component_matches,
        fragment_covered=fragment_covered,
        unmatched_jars=unmatched_jars,
        unmatched_components=unmatched_components,
    )
