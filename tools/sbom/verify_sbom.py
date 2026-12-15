#!/usr/bin/env python3
"""Verify CycloneDX JSON SBOM completeness against an OpenEMS fat JAR.

Pipeline:
  1. Recursively unpack all embedded OSGi bundles/JARs from the artifact.
  2. Parse the CycloneDX JSON SBOM components.
  3. Match each embedded JAR to SBOM components (path -> hash -> Maven GAV -> name)
     and resolve OSGi Fragment-Host wrappers.
  4. Report missing external JARs, missing wrappers, internal bundles with inlined
     third-party classes, version mismatches, and unmatched SBOM entries.

Requires only the Python 3 standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.parse
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

VERSION_RE = re.compile(r"-(\d+(?:\.\d+)+(?:[._-][A-Za-z0-9._-]+)?)$")


# ---------------------------------------------------------------------------
# 1. Data models
# ---------------------------------------------------------------------------


@dataclass
class EmbeddedJar:
    """Metadata extracted from a single .jar embedded inside the fat JAR."""

    path: str
    filename: str
    category: str  # "external" | "wrapper" | "internal"
    hashes: dict[str, str]
    bsn: str | None = None
    bundle_version: str | None = None
    fragment_host: str | None = None
    maven_gavs: list[tuple[str, str, str]] = field(default_factory=list)  # (group, artifact, version)
    inlined_packages: list[str] = field(default_factory=list)
    inlined_class_count: int = 0

    @property
    def version(self) -> str:
        if len(self.maven_gavs) == 1 and self.maven_gavs[0][2]:
            return self.maven_gavs[0][2]
        if self.bundle_version:
            return self.bundle_version
        match = VERSION_RE.search(self.filename.removesuffix(".jar"))
        return match.group(1) if match else "unknown"


@dataclass
class SbomComponent:
    """Normalized entry from CycloneDX components[]."""

    index: int
    group: str
    name: str
    version: str
    purl: str
    hashes: dict[str, str]
    file_paths: list[str]

    @property
    def label(self) -> str:
        if self.purl:
            return self.purl
        prefix = f"{self.group}:" if self.group else ""
        suffix = f"@{self.version}" if self.version else ""
        return f"{prefix}{self.name}{suffix}"


@dataclass
class VerificationReport:
    artifact: str
    sbom: str
    sbom_spec_version: str
    include_internal: bool
    total_embedded_jars: int
    total_external_jars: int
    total_wrapper_jars: int
    total_internal_jars: int
    total_sbom_components: int
    matched_external_jars: int
    matched_wrapper_jars: int
    matched_internal_jars: int
    missing_external: list[dict[str, Any]]
    missing_wrappers: list[dict[str, Any]]
    missing_internal: list[dict[str, Any]]
    inlined_third_party: list[dict[str, Any]]
    version_mismatches: list[dict[str, Any]]
    extra_sbom_components: list[dict[str, Any]]

    @property
    def has_discrepancies(self) -> bool:
        return bool(
            self.missing_external
            or self.missing_wrappers
            or self.inlined_third_party
            or self.version_mismatches
            or self.extra_sbom_components
            or (self.include_internal and self.missing_internal)
        )


# ---------------------------------------------------------------------------
# 2. Artifact inspection (JAR / ZIP)
# ---------------------------------------------------------------------------


def parse_manifest(raw: bytes) -> dict[str, str]:
    """Parse META-INF/MANIFEST.MF, unfolding 72-byte continuation lines."""
    lines: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if line.startswith(" ") and lines:
            lines[-1] += line[1:]
        else:
            lines.append(line)
    return {k.strip(): v.strip() for line in lines if ":" in line for k, v in [line.split(":", 1)]}


def parse_pom_properties(raw: bytes) -> tuple[str, str, str] | None:
    """Extract (groupId, artifactId, version) from a Maven pom.properties file."""
    props = {
        k.strip(): v.strip()
        for line in raw.decode("utf-8", errors="replace").splitlines()
        if "=" in line and not line.lstrip().startswith("#")
        for k, v in [line.split("=", 1)]
    }
    g, a, v = props.get("groupId", ""), props.get("artifactId", ""), props.get("version", "")
    return (g, a, v) if g and a else None


def classify_jar(filename: str, bsn: str | None) -> str:
    """Classify an embedded JAR as 'wrapper', 'internal', or 'external'."""
    names = [n for n in (filename, bsn) if n]
    if any(n.startswith("io.openems.wrapper.") for n in names):
        return "wrapper"
    return "internal" if any(n.startswith("io.openems.") for n in names) else "external"


def find_inlined_packages(entries: list[str]) -> tuple[list[str], int]:
    """Find non-io.openems .class packages inlined inside an internal bundle."""
    pkgs: set[str] = set()
    count = 0
    for name in entries:
        if not name.endswith(".class") or name.startswith(("io/openems/", "META-INF/")) or name == "module-info.class":
            continue
        parts = name.split("/")[:-1]
        if not parts:
            continue
        count += 1
        # Keep 3 segments for io.github.<org> / io.gitlab.<org>, otherwise 2 (e.g. com.dalsemi).
        depth = 3 if len(parts) >= 3 and parts[1] in ("github", "gitlab") else min(2, len(parts))
        pkgs.add(".".join(parts[:depth]))
    return sorted(pkgs), count


def extract_embedded_jars(artifact_path: Path) -> list[EmbeddedJar]:
    """Recursively inspect every .jar inside a fat JAR (including nested JARs)."""
    results: list[EmbeddedJar] = []

    def walk_zip(zf: zipfile.ZipFile, prefix: str) -> None:
        for entry in sorted(n for n in zf.namelist() if n.endswith(".jar")):
            full_path = f"{prefix}/{entry}" if prefix else entry
            data = zf.read(entry)
            filename = os.path.basename(entry)
            bsn = bundle_ver = frag_host = None
            gavs: list[tuple[str, str, str]] = []
            inlined_pkgs: list[str] = []
            inlined_count = 0

            try:
                with zipfile.ZipFile(io.BytesIO(data)) as inner:
                    names = inner.namelist()
                    if "META-INF/MANIFEST.MF" in names:
                        mf = parse_manifest(inner.read("META-INF/MANIFEST.MF"))
                        bsn = mf.get("Bundle-SymbolicName", "").split(";", 1)[0].strip() or None
                        bundle_ver = mf.get("Bundle-Version")
                        frag_host = mf.get("Fragment-Host", "").split(";", 1)[0].strip() or None

                    # Some wrappers store pom.properties under OSGI-OPT/src/META-INF/maven/.
                    gavs = list(dict.fromkeys(
                        gav for p in sorted(n for n in names if n.endswith("pom.properties"))
                        if (gav := parse_pom_properties(inner.read(p)))
                    ))

                    category = classify_jar(filename, bsn)
                    if category == "internal":
                        inlined_pkgs, inlined_count = find_inlined_packages(names)

                    walk_zip(inner, full_path)  # Also discover nested JARs (e.g. launcher.pre.jar).
            except zipfile.BadZipFile:
                category = classify_jar(filename, bsn)

            results.append(EmbeddedJar(
                path=full_path,
                filename=filename,
                category=category,
                hashes={"SHA-1": hashlib.sha1(data).hexdigest(), "SHA-256": hashlib.sha256(data).hexdigest()},
                bsn=bsn,
                bundle_version=bundle_ver,
                fragment_host=frag_host,
                maven_gavs=gavs,
                inlined_packages=inlined_pkgs,
                inlined_class_count=inlined_count,
            ))

    with zipfile.ZipFile(artifact_path) as root_zf:
        walk_zip(root_zf, "")
    return results


# ---------------------------------------------------------------------------
# 3. SBOM loading & matching
# ---------------------------------------------------------------------------


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Extract (group, name, version) from a Package URL."""
    if not purl.startswith("pkg:"):
        return "", "", ""
    core = purl.split("?", 1)[0].split("#", 1)[0]
    rest = core.split("/", 1)[1] if "/" in core else ""
    last_slash = rest.rfind("/")
    last_at = rest.rfind("@")
    if last_at > last_slash:
        rest, ver = rest[:last_at], rest[last_at + 1 :]
    else:
        ver = ""
    group, name = rest.rsplit("/", 1) if "/" in rest else ("", rest)
    return urllib.parse.unquote(group), urllib.parse.unquote(name), urllib.parse.unquote(ver)


def load_sbom(sbom_path: Path, artifact_filename: str) -> tuple[str, list[SbomComponent]]:
    """Load CycloneDX JSON components and normalize tool-specific file path properties."""
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    if data.get("bomFormat") != "CycloneDX":
        raise ValueError(f"Expected bomFormat='CycloneDX' in {sbom_path}, got {data.get('bomFormat')!r}")

    prefix = f"{artifact_filename}/"
    components: list[SbomComponent] = []
    for idx, c in enumerate(data.get("components", [])):
        if not isinstance(c, dict):
            continue
        purl = str(c.get("purl") or "")
        pg, pn, pv = parse_purl(purl)
        hashes = {
            str(h["alg"]).upper().replace("_", "-"): str(h["content"]).lower()
            for h in c.get("hashes") or [] if h.get("alg") and h.get("content")
        }
        paths = [
            re.sub(r"^(?:\./)+", "", str(p["value"]).strip()).lstrip("/").removeprefix(prefix)
            for p in c.get("properties") or []
            if p.get("value") and (
                p.get("name") in ("aquasecurity:trivy:FilePath", "bsi:component:filename")
                or (str(p.get("name", "")).startswith("syft:location:") and str(p.get("name", "")).endswith(":path"))
            )
        ]
        components.append(SbomComponent(
            idx, str(c.get("group") or pg), str(c.get("name") or pn), str(c.get("version") or pv), purl, hashes, paths
        ))
    return str(data.get("specVersion", "unknown")), components


def versions_compatible(a: str, b: str) -> bool:
    """Compare versions while tolerating OSGi qualifier formatting (e.g. 33.8.0-jre vs 33.8.0.jre)."""
    if not a or not b or a == "unknown":
        return True
    na, nb = re.sub(r"[-_]", ".", a.strip()), re.sub(r"[-_]", ".", b.strip())
    return na == nb or na.startswith(nb + ".") or nb.startswith(na + ".")


def verify_sbom(artifact_path: Path, sbom_path: Path, include_internal: bool = False) -> VerificationReport:
    """Compare all embedded JARs in artifact_path against sbom_path."""
    embedded_jars = extract_embedded_jars(artifact_path)
    spec_version, sbom_components = load_sbom(sbom_path, artifact_path.name)

    # Index SBOM components for fast lookup across all matching strategies.
    by_path: dict[str, list[SbomComponent]] = {}
    by_hash: dict[tuple[str, str], list[SbomComponent]] = {}
    by_ga: dict[tuple[str, str], list[SbomComponent]] = {}
    by_name: dict[str, list[SbomComponent]] = {}
    for comp in sbom_components:
        for p in comp.file_paths:
            by_path.setdefault(p, []).append(comp)
        for alg, digest in comp.hashes.items():
            by_hash.setdefault((alg, digest), []).append(comp)
        if comp.group and comp.name:
            by_ga.setdefault((comp.group.lower(), comp.name.lower()), []).append(comp)
        if comp.name:
            by_name.setdefault(comp.name.lower(), []).append(comp)

    def conflicts_with_path(comp: SbomComponent, jar_path: str) -> bool:
        """True if an SBOM component explicitly points to a different JAR."""
        if not comp.file_paths:
            return False
        base = os.path.basename(jar_path)
        return jar_path not in comp.file_paths and base not in {os.path.basename(p) for p in comp.file_paths}

    def match_jar(jar: EmbeddedJar) -> list[tuple[SbomComponent, str]]:
        """Try matching strategies from strongest to weakest signal."""
        if hits := by_path.get(jar.path):
            return [(c, "file_path") for c in hits]
        for alg in ("SHA-256", "SHA-1"):
            if hits := by_hash.get((alg, jar.hashes[alg])):
                return [(c, alg.lower()) for c in hits]
        gav_hits = [
            (c, "maven_gav")
            for g, a, _ in jar.maven_gavs
            for c in by_ga.get((g.lower(), a.lower()), [])
            if not conflicts_with_path(c, jar.path)
        ]
        if gav_hits:
            return gav_hits
        stem = VERSION_RE.sub("", jar.filename.removesuffix(".jar")).lower()
        for cand in dict.fromkeys(([jar.bsn.lower()] if jar.bsn else []) + [stem]):
            eligible = [c for c in by_name.get(cand, []) if not conflicts_with_path(c, jar.path)]
            if eligible:
                return [(c, "name_fallback") for c in eligible]
        return []

    matched_comp_ids: set[int] = set()
    matched_hosts: set[str] = set()
    unmatched: list[EmbeddedJar] = []
    version_mismatches: list[dict[str, Any]] = []
    totals = {"external": 0, "wrapper": 0, "internal": 0}
    matched = {"external": 0, "wrapper": 0, "internal": 0}

    # Pass 1: Direct matching + version consistency check + inlined third-party check on internal bundles.
    inlined_third_party: list[dict[str, Any]] = []
    for jar in embedded_jars:
        totals[jar.category] += 1
        if jar.category == "internal" and jar.inlined_packages:
            inlined_third_party.append({
                "path": jar.path,
                "bundle_symbolic_name": jar.bsn,
                "packages": jar.inlined_packages,
                "class_count": jar.inlined_class_count,
            })
        hits = match_jar(jar)
        if not hits:
            unmatched.append(jar)
            continue

        matched[jar.category] += 1
        if jar.bsn:
            matched_hosts.add(jar.bsn)

        gav_versions = {(g.lower(), a.lower()): v for g, a, v in jar.maven_gavs if v}
        for comp, reason in hits:
            matched_comp_ids.add(comp.index)
            expected = gav_versions.get((comp.group.lower(), comp.name.lower()), jar.version if len(jar.maven_gavs) <= 1 else "")
            if expected and comp.version and not versions_compatible(expected, comp.version):
                version_mismatches.append({
                    "jar_path": jar.path,
                    "jar_category": jar.category,
                    "artifact_version": expected,
                    "sbom_component": comp.label,
                    "sbom_version": comp.version,
                    "match_reason": reason,
                })

    # Pass 2: Resolve OSGi Fragment-Host wrappers (e.g. io.openems.wrapper.gson -> com.google.gson).
    missing: dict[str, list[dict[str, Any]]] = {"external": [], "wrapper": [], "internal": []}
    for jar in unmatched:
        if jar.fragment_host and jar.fragment_host in matched_hosts:
            matched[jar.category] += 1
            continue
        missing[jar.category].append({
            "path": jar.path,
            "filename": jar.filename,
            "bundle_symbolic_name": jar.bsn,
            "fragment_host": jar.fragment_host,
            "version": jar.version,
            "maven_gavs": [f"{g}:{a}:{v}" for g, a, v in jar.maven_gavs],
            "sha1": jar.hashes["SHA-1"],
        })

    # Reverse check: SBOM components that did not match any embedded JAR.
    jar_filenames = {j.filename for j in embedded_jars}
    extra_sbom = [
        {"component": c.label, "group": c.group, "name": c.name, "version": c.version, "file_paths": c.file_paths}
        for c in sbom_components
        if c.index not in matched_comp_ids and not any(os.path.basename(fp) in jar_filenames for fp in c.file_paths)
    ]

    return VerificationReport(
        artifact=str(artifact_path), sbom=str(sbom_path), sbom_spec_version=spec_version,
        include_internal=include_internal, total_embedded_jars=len(embedded_jars),
        total_external_jars=totals["external"], total_wrapper_jars=totals["wrapper"],
        total_internal_jars=totals["internal"], total_sbom_components=len(sbom_components),
        matched_external_jars=matched["external"], matched_wrapper_jars=matched["wrapper"],
        matched_internal_jars=matched["internal"], missing_external=missing["external"],
        missing_wrappers=missing["wrapper"], missing_internal=missing["internal"],
        inlined_third_party=inlined_third_party, version_mismatches=version_mismatches,
        extra_sbom_components=extra_sbom,
    )


# ---------------------------------------------------------------------------
# 4. Markdown report formatting & CLI
# ---------------------------------------------------------------------------


def pct(part: int, total: int) -> str:
    return "100.0%" if total == 0 else f"{(part / total) * 100:.1f}%"


def md_table(title: str, headers: list[str], rows: list[list[str]], align: list[str] | None = None) -> list[str]:
    if not rows:
        return []
    sep = align or ["---"] * len(headers)
    return ["", f"### {title}", "", "| " + " | ".join(headers) + " |", "| " + " | ".join(sep) + " |", *("| " + " | ".join(r) + " |" for r in rows)]


def format_markdown(r: VerificationReport) -> str:
    """Render a VerificationReport as a GitHub-flavored Markdown summary."""
    status = "FAIL (discrepancies found)" if r.has_discrepancies else "PASS (complete)"
    tp_t, tp_m = r.total_external_jars + r.total_wrapper_jars, r.matched_external_jars + r.matched_wrapper_jars
    tp_miss = len(r.missing_external) + len(r.missing_wrappers)
    all_m, all_miss = tp_m + r.matched_internal_jars, tp_miss + len(r.missing_internal)

    lines = [
        f"## SBOM Completeness Verification: `{os.path.basename(r.artifact)}`",
        "",
        f"- **Artifact:** `{r.artifact}`",
        f"- **SBOM:** `{os.path.basename(r.sbom)}` (CycloneDX `{r.sbom_spec_version}`, `{r.total_sbom_components}` components)",
        f"- **Internal bundles required:** `{'yes' if r.include_internal else 'no (third-party + wrappers only)'}`",
        f"- **Result:** **{status}**",
    ]
    lines += md_table(
        "Coverage Summary",
        ["Category", "Embedded in Artifact", "Matched in SBOM", "Missing", "Coverage"],
        [
            ["External third-party JARs", str(r.total_external_jars), str(r.matched_external_jars), str(len(r.missing_external)), pct(r.matched_external_jars, r.total_external_jars)],
            ["OpenEMS wrapper bundles (`io.openems.wrapper.*`)", str(r.total_wrapper_jars), str(r.matched_wrapper_jars), str(len(r.missing_wrappers)), pct(r.matched_wrapper_jars, r.total_wrapper_jars)],
            ["**All third-party (External + Wrappers)**", f"**{tp_t}**", f"**{tp_m}**", f"**{tp_miss}**", f"**{pct(tp_m, tp_t)}**"],
            ["Internal OpenEMS bundles (`io.openems.*`)", str(r.total_internal_jars), str(r.matched_internal_jars), str(len(r.missing_internal)), pct(r.matched_internal_jars, r.total_internal_jars)],
            ["**Total embedded JARs**", f"**{r.total_embedded_jars}**", f"**{all_m}**", f"**{all_miss}**", f"**{pct(all_m, r.total_embedded_jars)}**"],
        ],
        ["---", "---:", "---:", "---:", "---:"],
    )
    lines += [
        "", "### Discrepancy Counts", "",
        f"- Missing external third-party JARs: **{len(r.missing_external)}**",
        f"- Missing wrapper bundles: **{len(r.missing_wrappers)}**",
        f"- Internal bundles with inlined third-party packages: **{len(r.inlined_third_party)}**",
        f"- Version mismatches: **{len(r.version_mismatches)}**",
        f"- Extra / unmatched SBOM components: **{len(r.extra_sbom_components)}**",
        f"- Missing internal OpenEMS bundles ({'checked' if r.include_internal else 'informational'}): **{len(r.missing_internal)}**",
    ]

    def missing_rows(items: list[dict[str, Any]]) -> list[list[str]]:
        return [
            [
                f"`{i['path']}`",
                f"`{i['bundle_symbolic_name']}`" if i["bundle_symbolic_name"] else "—",
                f"`{i['version']}`",
                ", ".join(f"`{g}`" for g in i["maven_gavs"]) or "—",
            ]
            for i in items
        ]

    lines += md_table("Missing External Third-Party JARs", ["Embedded Path", "Bundle-SymbolicName", "Version", "Maven GAVs"], missing_rows(r.missing_external))
    lines += md_table("Missing OpenEMS Wrapper Bundles", ["Embedded Path", "Bundle-SymbolicName", "Version", "Embedded Maven GAVs"], missing_rows(r.missing_wrappers))
    lines += md_table(
        "Internal Bundles with Inlined Third-Party Packages",
        ["Embedded Path", "Bundle-SymbolicName", "Inlined Packages", "Class Files"],
        [[f"`{i['path']}`", f"`{i['bundle_symbolic_name']}`" if i["bundle_symbolic_name"] else "—", ", ".join(f"`{p}`" for p in i["packages"]), str(i["class_count"])] for i in r.inlined_third_party],
    )
    lines += md_table("Version Mismatches", ["Embedded Path", "Artifact Version", "SBOM Component", "SBOM Version", "Match Strategy"], [[f"`{m['jar_path']}`", f"`{m['artifact_version']}`", f"`{m['sbom_component']}`", f"`{m['sbom_version']}`", f"`{m['match_reason']}`"] for m in r.version_mismatches])
    lines += md_table("Extra / Unmatched SBOM Components", ["SBOM Component", "Version", "Reported File Paths"], [[f"`{c['component']}`", f"`{c['version']}`", ", ".join(f"`{p}`" for p in c["file_paths"]) or "—"] for c in r.extra_sbom_components])
    if r.include_internal:
        lines += md_table(f"Missing Internal OpenEMS Bundles ({len(r.missing_internal)})", ["Embedded Path", "Bundle-SymbolicName", "Version"], [[f"`{i['path']}`", f"`{i['bundle_symbolic_name']}`" if i["bundle_symbolic_name"] else "—", f"`{i['version']}`"] for i in r.missing_internal])
    return "\n".join(lines) + "\n"


def verify_ui_tarball(artifact_path: Path, sbom_path: Path) -> dict[str, Any]:
    """Compare packages in a UI archive's 3rdpartylicenses.txt against a CycloneDX UI SBOM."""
    spec_version, sbom_components = load_sbom(sbom_path, artifact_path.name)
    sbom_names = {f"{c.group}/{c.name}" if c.group else c.name for c in sbom_components}

    with tarfile.open(artifact_path) as tf:
        lic_member = next((m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) == "3rdpartylicenses.txt"), None)
        if not lic_member or not (fh := tf.extractfile(lic_member)):
            raise ValueError(f"3rdpartylicenses.txt not found inside {artifact_path}")
        txt = fh.read().decode("utf-8", errors="replace")

    bundled_pkgs = sorted(set(re.findall(r"^Package:\s*(.+?)\s*$", txt, re.MULTILINE)))
    missing = [p for p in bundled_pkgs if p not in sbom_names]
    return {
        "artifact": str(artifact_path),
        "sbom": str(sbom_path),
        "sbom_spec_version": spec_version,
        "total_sbom_components": len(sbom_components),
        "total_bundled_packages": len(bundled_pkgs),
        "matched_bundled_packages": len(bundled_pkgs) - len(missing),
        "missing_bundled_packages": missing,
        "has_discrepancies": bool(missing),
    }


def format_ui_markdown(r: dict[str, Any]) -> str:
    status = "FAIL (discrepancies found)" if r["has_discrepancies"] else "PASS (complete)"
    lines = [
        f"## SBOM Completeness Verification: `{os.path.basename(r['artifact'])}`",
        "",
        f"- **Artifact:** `{r['artifact']}` (via `3rdpartylicenses.txt`)",
        f"- **SBOM:** `{os.path.basename(r['sbom'])}` (CycloneDX `{r['sbom_spec_version']}`, `{r['total_sbom_components']}` components)",
        f"- **Bundled packages matched:** `{r['matched_bundled_packages']} / {r['total_bundled_packages']}` ({pct(r['matched_bundled_packages'], r['total_bundled_packages'])})",
        f"- **Result:** **{status}**",
    ]
    lines += md_table("Missing Bundled UI Packages", ["Package"], [[f"`{p}`"] for p in r["missing_bundled_packages"]])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify CycloneDX JSON SBOM completeness against an OpenEMS JAR or UI tar archive.")
    parser.add_argument("--artifact", required=True, type=Path, help="Path to built fat JAR or UI .tar.xz archive.")
    parser.add_argument("--sbom", required=True, type=Path, help="Path to CycloneDX JSON SBOM.")
    parser.add_argument("--include-internal", action="store_true", help="Also fail on missing io.openems.* bundles (JARs only).")
    parser.add_argument("--markdown-output", type=Path, help="Optional Markdown report output path.")
    parser.add_argument("--json-output", type=Path, help="Optional JSON report output path.")
    parser.add_argument("--no-fail", action="store_true", help="Exit 0 even when discrepancies are found.")
    args = parser.parse_args(argv)

    for label, path in (("artifact", args.artifact), ("SBOM file", args.sbom)):
        if not path.is_file():
            print(f"Error: {label} not found: {path}", file=sys.stderr)
            return 2

    is_tar = any(args.artifact.name.endswith(ext) for ext in (".tar.xz", ".tar.gz", ".tgz", ".tar"))
    try:
        if is_tar:
            ui_report = verify_ui_tarball(args.artifact, args.sbom)
            markdown = format_ui_markdown(ui_report)
            payload: dict[str, Any] = ui_report
            has_discrepancies = ui_report["has_discrepancies"]
        else:
            report = verify_sbom(args.artifact, args.sbom, include_internal=args.include_internal)
            markdown = format_markdown(report)
            payload = asdict(report)
            has_discrepancies = report.has_discrepancies
    except (zipfile.BadZipFile, tarfile.TarError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(markdown)
    if args.markdown_output:
        args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_output.write_text(markdown, encoding="utf-8")
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return 1 if (has_discrepancies and not args.no_fail) else 0


if __name__ == "__main__":
    sys.exit(main())
